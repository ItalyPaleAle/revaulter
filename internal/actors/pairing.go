package actors

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync/atomic"
	"time"

	"github.com/italypaleale/francis/actor"
	"github.com/italypaleale/francis/builtin/signal"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	// actorTypePairing holds a user's device pairing session, keyed by user ID
	// A user has at most one session, so creating one replaces the previous one
	actorTypePairing = "revaulter.pairing"
	// pairingActorCleanupAlarm deletes a session once its retention ends
	pairingActorCleanupAlarm = "cleanup"
	// pairingActorIdleTimeout is how long an idle pairing actor stays in memory
	pairingActorIdleTimeout = time.Minute
	// pairingRetention keeps an expired session so both clients can still read its final status
	pairingRetention = 10 * time.Minute
	// maxPairingUserIDLength caps client-supplied user IDs
	maxPairingUserIDLength = 128
)

// Methods of the revaulter.pairing actor
const (
	pairingMethodCreate   = "create"
	pairingMethodHello    = "hello"
	pairingMethodNonce    = "nonce"
	pairingMethodComplete = "complete"
	pairingMethodCancel   = "cancel"
	pairingMethodGet      = "get"
)

var (
	ErrPairingSessionNotFound         = errors.New("pairing session not found")
	ErrPairingSessionState            = errors.New("pairing session is expired or not in the expected state")
	ErrPairingSourceCredentialDeleted = errors.New("source credential was deleted")
	ErrPairingPollSuperseded          = errors.New("pairing status poll superseded by a newer connection")
)

// PairingPollSide identifies which side of a pairing session is long-polling
type PairingPollSide string

const (
	PairingPollInitiator PairingPollSide = "initiator"
	PairingPollDevice    PairingPollSide = "device"
)

type pairingPollEntry struct {
	token  uint64
	cancel context.CancelFunc
}

var nextPairingPollToken uint64

// PairingSession relays pairing messages between a signed-in client and a new device
type PairingSession struct {
	// Base64url of protocolv2.PairingSessionIDSize random bytes
	// It's the new device's only credential for the session
	SessionID string
	UserID    string
	// One of the protocolv2.PairingStatus* values (PairingStatusExpired is never stored)
	Status string
	// Base URL from the pairing payload
	Server string
	// User's wrapped-key epoch when the pairing session was opened
	UserWrappedKeyEpoch int64
	// Set once the new device sends its hello
	Hello *protocolv2.PairingHello
	// Set once the existing client accepts the hello
	Nonce    string
	NonceMAC string
	// Anchor signatures over the protocolv2.PairingNonceSignaturePayload, which the server verified
	NonceSignatureEs384   string
	NonceSignatureMldsa87 string
	// The user's anchor public keys the signatures were verified with, relayed to the new device
	AnchorEs384PublicKey   string
	AnchorMldsa87PublicKey string
	CreatedAt              time.Time
	ExpiresAt              time.Time
	// Database record ID of the added device credential once completed
	CompletedRecordID string
	// Token of the signal fired on the session's next change, which long-polls wait on
	ChangeSignal string
}

// IsOpen reports whether the session is in progress at now
func (p PairingSession) IsOpen(now time.Time) bool {
	switch p.Status {
	case protocolv2.PairingStatusCreated, protocolv2.PairingStatusHello, protocolv2.PairingStatusNonce:
		return !now.After(p.ExpiresAt)
	default:
		return false
	}
}

// IsTerminalPairingStatus reports whether a reported status is final
func IsTerminalPairingStatus(status string) bool {
	switch status {
	case protocolv2.PairingStatusCompleted, protocolv2.PairingStatusCanceled, protocolv2.PairingStatusExpired:
		return true
	default:
		return false
	}
}

// ReportedStatus returns the status shown to clients, which is PairingStatusExpired for a session that expired in progress
func (p PairingSession) ReportedStatus(now time.Time) string {
	switch p.Status {
	case protocolv2.PairingStatusCompleted, protocolv2.PairingStatusCanceled:
		return p.Status
	}

	if !p.IsOpen(now) {
		return protocolv2.PairingStatusExpired
	}

	return p.Status
}

// pairingErrorCode is the result code of a failed revaulter.pairing operation
// Codes travel in the response rather than as errors, so they reach callers the same way from other replicas
type pairingErrorCode string

const (
	pairingErrNotFound pairingErrorCode = "not-found"
	pairingErrState    pairingErrorCode = "state"
	// #nosec G101 -- not a credential
	pairingErrCredentialExists pairingErrorCode = "credential-exists"
	pairingErrEpochChanged     pairingErrorCode = "epoch-changed"
	pairingErrUserNotFound     pairingErrorCode = "user-not-found"
	// #nosec G101 -- not a credential
	pairingErrSourceCredentialDeleted pairingErrorCode = "source-credential-deleted"
)

type pairingCreateReq struct {
	Session PairingSession
	// Optional audit event written with the session
	Audit *db.AuditEventInput
}

type pairingHelloReq struct {
	SessionID string
	Hello     protocolv2.PairingHello
	Audit     *db.AuditEventInput
}

// PairingNonce is what the existing client sends once it accepted the hello, with the anchor public keys the server verified its signatures with
type PairingNonce struct {
	Nonce                  string
	NonceMAC               string
	SignatureEs384         string
	SignatureMldsa87       string
	AnchorEs384PublicKey   string
	AnchorMldsa87PublicKey string
}

type pairingNonceReq struct {
	SessionID string
	Nonce     PairingNonce
}

type pairingCompleteReq struct {
	SessionID string
	// Optional credential ID of the session completing pairing, re-checked inside the transaction
	SourceCredentialID string
	// Must be the device credential from the session's hello
	Credential db.AddCredentialInput
	Audit      *db.AuditEventInput
}

type pairingCancelReq struct {
	SessionID string
	Audit     *db.AuditEventInput
}

type pairingGetRes struct {
	Found   bool
	Session PairingSession
}

type pairingRes struct {
	Error   pairingErrorCode
	Session PairingSession
}

// pairingActor implements the revaulter.pairing actor
type pairingActor struct {
	host   *Host
	log    *slog.Logger
	client actor.Client[PairingSession]
}

// newPairingActor is the factory for revaulter.pairing actors
func (h *Host) newPairingActor(actorID string, service *actor.Service) actor.Actor {
	return &pairingActor{
		host: h,
		log: h.log.With(
			slog.String("actorType", actorTypePairing),
			slog.String("actorId", actorID),
		),
		client: wrapActorClient(
			actorTypePairing, actorID,
			actor.NewActorClient[PairingSession](actorTypePairing, actorID, service),
		),
	}
}

// Invoke implements actor.ActorInvoke
func (a *pairingActor) Invoke(ctx context.Context, method string, data actor.Envelope) (any, error) {
	switch method {
	case pairingMethodCreate:
		var in pairingCreateReq
		err := decodeActorEnvelope(data, &in)
		if err != nil {
			return nil, err
		}
		return a.create(ctx, in)

	case pairingMethodHello:
		var in pairingHelloReq
		err := decodeActorEnvelope(data, &in)
		if err != nil {
			return nil, err
		}
		return a.hello(ctx, in)

	case pairingMethodNonce:
		var in pairingNonceReq
		err := decodeActorEnvelope(data, &in)
		if err != nil {
			return nil, err
		}
		return a.nonce(ctx, in)

	case pairingMethodComplete:
		var in pairingCompleteReq
		err := decodeActorEnvelope(data, &in)
		if err != nil {
			return nil, err
		}
		return a.complete(ctx, in)

	case pairingMethodCancel:
		var in pairingCancelReq
		err := decodeActorEnvelope(data, &in)
		if err != nil {
			return nil, err
		}
		return a.cancel(ctx, in)

	default:
		return nil, fmt.Errorf("unsupported method '%s'", method)
	}
}

// Peek implements actor.ActorPeek
func (a *pairingActor) Peek(ctx context.Context, method string, _ actor.Envelope) (any, error) {
	if method != pairingMethodGet {
		return nil, fmt.Errorf("unsupported method '%s'", method)
	}

	st, err := a.client.GetState(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to load state: %w", err)
	}
	if st.SessionID == "" {
		return pairingGetRes{}, nil
	}

	return pairingGetRes{
		Found:   true,
		Session: st,
	}, nil
}

// Alarm implements actor.ActorAlarm
func (a *pairingActor) Alarm(ctx context.Context, name string, _ actor.Envelope) error {
	if name != pairingActorCleanupAlarm {
		a.log.WarnContext(ctx, "Ignoring unknown alarm", slog.String("alarm", name))
		return nil
	}

	// A newer session may have replaced the one this alarm was set for, so re-arm until its retention ends
	st, err := a.client.GetState(ctx)
	if err != nil {
		return fmt.Errorf("failed to load state: %w", err)
	}
	if st.SessionID != "" && time.Now().Before(st.ExpiresAt.Add(pairingRetention)) {
		return a.client.SetAlarm(ctx, pairingActorCleanupAlarm, actor.AlarmProperties{DueTime: st.ExpiresAt.Add(pairingRetention)})
	}

	err = a.client.DeleteState(ctx)
	if err != nil && !errors.Is(err, actor.ErrStateNotFound) {
		// Re-arm rather than return an error, since Francis drops an alarm once its retries run out
		a.log.WarnContext(ctx, "Failed to delete expired pairing session, will retry", slog.Any("error", err))
		return a.client.SetAlarm(ctx, pairingActorCleanupAlarm, actor.AlarmProperties{DueTime: time.Now().Add(time.Minute)})
	}

	return nil
}

// save stores st with a new change signal, then fires prevSignal to wake long-polls waiting on the previous state
func (a *pairingActor) save(ctx context.Context, st *PairingSession, prevSignal string) error {
	token, err := newSignalToken()
	if err != nil {
		return fmt.Errorf("failed to generate change signal: %w", err)
	}

	st.ChangeSignal = token

	err = a.client.SetState(ctx, *st, nil)
	if err != nil {
		return fmt.Errorf("failed to save state: %w", err)
	}

	// Long-polls that miss the signal recheck after longPollRecheckInterval
	if prevSignal != "" {
		err = a.host.waiters.Complete(ctx, "pairing:"+prevSignal, nil)
		if err != nil && !errors.Is(err, signal.ErrAlreadyCompleted) {
			a.log.WarnContext(ctx, "Failed to wake pairing long-polls", slog.Any("error", err))
		}
	}

	return nil
}

// load returns the session with sessionID, or an error code
// A non-empty status also requires the session to be open at that status
func (a *pairingActor) load(ctx context.Context, sessionID string, status string) (PairingSession, pairingErrorCode, error) {
	st, err := a.client.GetState(ctx)
	if err != nil {
		return PairingSession{}, "", fmt.Errorf("failed to load state: %w", err)
	}

	// Compare in constant time, since the session ID is the new device's capability
	if st.SessionID == "" || subtle.ConstantTimeCompare([]byte(st.SessionID), []byte(sessionID)) != 1 {
		return PairingSession{}, pairingErrNotFound, nil
	}

	if status != "" && (st.Status != status || !st.IsOpen(time.Now())) {
		return PairingSession{}, pairingErrState, nil
	}

	return st, "", nil
}

// writeAuditBestEffort writes audit after the actor state change has committed, logging a warning if the audit insert fails
func (a *pairingActor) writeAuditBestEffort(ctx context.Context, audit *db.AuditEventInput) {
	if audit == nil {
		return
	}

	_, err := a.host.db.AuditStore().Insert(ctx, *audit)
	if err != nil {
		a.log.WarnContext(ctx, "Failed to write pairing audit event", slog.Any("error", err))
		return
	}

	a.host.NudgeAuditStream()
}

// create replaces any previous session and sets the cleanup alarm
func (a *pairingActor) create(ctx context.Context, in pairingCreateReq) (pairingRes, error) {
	// Set the alarm first
	err := a.client.SetAlarm(ctx, pairingActorCleanupAlarm, actor.AlarmProperties{DueTime: in.Session.ExpiresAt.Add(pairingRetention)})
	if err != nil {
		return pairingRes{}, fmt.Errorf("failed to set cleanup alarm: %w", err)
	}

	// Wake long-polls on the replaced session so they find it gone
	prev, err := a.client.GetState(ctx)
	if err != nil {
		return pairingRes{}, fmt.Errorf("failed to load state: %w", err)
	}

	st := in.Session
	st.Status = protocolv2.PairingStatusCreated
	st.Hello = nil
	st.Nonce = ""
	st.NonceMAC = ""
	st.NonceSignatureEs384 = ""
	st.NonceSignatureMldsa87 = ""
	st.AnchorEs384PublicKey = ""
	st.AnchorMldsa87PublicKey = ""
	st.CompletedRecordID = ""

	err = a.save(ctx, &st, prev.ChangeSignal)
	if err != nil {
		return pairingRes{}, err
	}

	a.writeAuditBestEffort(ctx, in.Audit)

	return pairingRes{Session: st}, nil
}

// hello stores the new device's hello, once per session
func (a *pairingActor) hello(ctx context.Context, in pairingHelloReq) (pairingRes, error) {
	st, code, err := a.load(ctx, in.SessionID, protocolv2.PairingStatusCreated)
	if err != nil || code != "" {
		return pairingRes{Error: code}, err
	}

	hello := in.Hello
	st.Hello = &hello
	st.Status = protocolv2.PairingStatusHello

	err = a.save(ctx, &st, st.ChangeSignal)
	if err != nil {
		return pairingRes{}, err
	}

	a.writeAuditBestEffort(ctx, in.Audit)

	return pairingRes{Session: st}, nil
}

// nonce stores the existing client's nonce, MAC, and anchor signatures after the hello, and accepts retries of the same nonce while the session is open
// ML-DSA-87 signatures are randomized, so a retry can carry different, equally valid signatures, and the stored ones are kept
func (a *pairingActor) nonce(ctx context.Context, in pairingNonceReq) (pairingRes, error) {
	st, code, err := a.load(ctx, in.SessionID, "")
	if err != nil || code != "" {
		return pairingRes{Error: code}, err
	}

	if !st.IsOpen(time.Now()) {
		return pairingRes{Error: pairingErrState}, nil
	}
	if st.Status != protocolv2.PairingStatusHello {
		if st.Status == protocolv2.PairingStatusNonce && st.Nonce == in.Nonce.Nonce && st.NonceMAC == in.Nonce.NonceMAC {
			return pairingRes{Session: st}, nil
		}
		return pairingRes{Error: pairingErrState}, nil
	}

	st.Nonce = in.Nonce.Nonce
	st.NonceMAC = in.Nonce.NonceMAC
	st.NonceSignatureEs384 = in.Nonce.SignatureEs384
	st.NonceSignatureMldsa87 = in.Nonce.SignatureMldsa87
	st.AnchorEs384PublicKey = in.Nonce.AnchorEs384PublicKey
	st.AnchorMldsa87PublicKey = in.Nonce.AnchorMldsa87PublicKey
	st.Status = protocolv2.PairingStatusNonce

	err = a.save(ctx, &st, st.ChangeSignal)
	if err != nil {
		return pairingRes{}, err
	}

	return pairingRes{Session: st}, nil
}

// complete stores the device credential and audit event in one transaction, then closes the session
// Actor turns are serialized, so a session adds at most one credential, and retries after a failed actor-state save finalize idempotently
func (a *pairingActor) complete(ctx context.Context, in pairingCompleteReq) (pairingRes, error) {
	st, code, err := a.load(ctx, in.SessionID, protocolv2.PairingStatusNonce)
	if err != nil || code != "" {
		return pairingRes{Error: code}, err
	}

	// The credential must be the hello's device, for the session's user
	cred := in.Credential
	if st.Hello == nil || cred.CredentialType != protocolv2.CredentialTypeDevice || cred.UserID != st.UserID || cred.CredentialID != st.Hello.CredentialID {
		return pairingRes{}, errors.New("the credential doesn't match the pairing session")
	}

	type completeTxRes struct {
		recordID string
		audited  bool
	}
	errSourceDeleted := errors.New("source credential deleted")
	txRes, err := db.ExecuteInTransaction(ctx, a.host.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (completeTxRes, error) {
		as := tx.AuthStore()

		// Lock the user row so a concurrent password change cannot interleave with adding the paired device
		lockedUser, rErr := as.GetUserByIDForUpdate(ctx, st.UserID)
		if rErr != nil {
			return completeTxRes{}, rErr
		}
		if lockedUser == nil || lockedUser.Status != "active" {
			return completeTxRes{}, db.ErrUserNotFound
		}
		if st.UserWrappedKeyEpoch > 0 && lockedUser.WrappedKeyEpoch != st.UserWrappedKeyEpoch {
			return completeTxRes{}, db.ErrWrappedKeyEpochChanged
		}

		if in.SourceCredentialID != "" {
			sourceCred, sErr := as.GetCredentialForUser(ctx, st.UserID, in.SourceCredentialID)
			if sErr != nil {
				return completeTxRes{}, sErr
			}
			if sourceCred == nil {
				return completeTxRes{}, errSourceDeleted
			}
			if sourceCred.WrappedKeyEpoch != cred.WrappedKeyEpoch {
				return completeTxRes{}, db.ErrWrappedKeyEpochChanged
			}
		}

		// Look for a committed completion first because a duplicate insert aborts the transaction on PostgreSQL
		if cred.ID != "" {
			existing, rErr := as.GetCredentialForUser(ctx, st.UserID, cred.CredentialID)
			if rErr != nil {
				return completeTxRes{}, rErr
			}
			if existing != nil && existing.ID == cred.ID && existing.CredentialType == protocolv2.CredentialTypeDevice && existing.PublicKey == cred.PublicKey {
				return completeTxRes{recordID: existing.ID}, nil
			}
		}

		rErr = as.AddCredential(ctx, cred)
		if rErr != nil {
			return completeTxRes{}, rErr
		}

		if in.Audit != nil {
			_, rErr = tx.AuditStore().Insert(ctx, *in.Audit)
			if rErr != nil {
				return completeTxRes{}, rErr
			}
		}

		return completeTxRes{
			recordID: cred.ID,
			audited:  in.Audit != nil,
		}, nil
	})
	switch {
	case errors.Is(err, errSourceDeleted):
		return pairingRes{Error: pairingErrSourceCredentialDeleted}, nil
	case errors.Is(err, db.ErrCredentialAlreadyExists):
		return pairingRes{Error: pairingErrCredentialExists}, nil
	case errors.Is(err, db.ErrWrappedKeyEpochChanged):
		return pairingRes{Error: pairingErrEpochChanged}, nil
	case errors.Is(err, db.ErrUserNotFound):
		return pairingRes{Error: pairingErrUserNotFound}, nil
	case err != nil:
		return pairingRes{}, err
	}

	if txRes.audited {
		a.host.NudgeAuditStream()
	}

	st.Status = protocolv2.PairingStatusCompleted
	st.CompletedRecordID = txRes.recordID

	err = a.save(ctx, &st, st.ChangeSignal)
	if err != nil {
		return pairingRes{}, err
	}

	return pairingRes{Session: st}, nil
}

// cancel ends a session that is still in progress
func (a *pairingActor) cancel(ctx context.Context, in pairingCancelReq) (pairingRes, error) {
	st, code, err := a.load(ctx, in.SessionID, "")
	if err != nil || code != "" {
		return pairingRes{Error: code}, err
	}
	if !st.IsOpen(time.Now()) {
		return pairingRes{Error: pairingErrState}, nil
	}

	st.Status = protocolv2.PairingStatusCanceled

	err = a.save(ctx, &st, st.ChangeSignal)
	if err != nil {
		return pairingRes{}, err
	}

	a.writeAuditBestEffort(ctx, in.Audit)
	return pairingRes{Session: st}, nil
}

// PairingClient calls the revaulter.pairing actor of a user
type PairingClient struct {
	host   *Host
	userID string
}

// Pairing returns a client for the revaulter.pairing actor of a user
func (h *Host) Pairing(userID string) PairingClient {
	return PairingClient{
		host:   h,
		userID: userID,
	}
}

// validID reports whether the user ID is usable as an actor ID
func (c PairingClient) validID() bool {
	return c.userID != "" && len(c.userID) <= maxPairingUserIDLength && !strings.ContainsRune(c.userID, '/')
}

// NewPairingSessionID returns a new random session ID
func NewPairingSessionID() (string, error) {
	idBytes := make([]byte, protocolv2.PairingSessionIDSize)
	_, err := rand.Read(idBytes)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(idBytes), nil
}

// Create opens a session with an ID from NewPairingSessionID, replacing any previous one, that expires after ttl
// audit is optional
func (c PairingClient) Create(ctx context.Context, sessionID string, server string, ttl time.Duration, audit *db.AuditEventInput) (*PairingSession, error) {
	return c.CreateAtEpoch(ctx, sessionID, server, 0, ttl, audit)
}

// CreateAtEpoch opens a session bound to userWrappedKeyEpoch so completion rejects concurrent password rotations
func (c PairingClient) CreateAtEpoch(ctx context.Context, sessionID string, server string, userWrappedKeyEpoch int64, ttl time.Duration, audit *db.AuditEventInput) (*PairingSession, error) {
	if !c.validID() {
		return nil, errors.New("invalid user ID")
	}
	if sessionID == "" {
		return nil, errors.New("session ID is empty")
	}

	now := time.Now()
	return c.call(ctx, pairingMethodCreate, pairingCreateReq{
		Session: PairingSession{
			SessionID:           sessionID,
			UserID:              c.userID,
			Server:              server,
			UserWrappedKeyEpoch: userWrappedKeyEpoch,
			CreatedAt:           now,
			ExpiresAt:           now.Add(ttl),
		},
		Audit: audit,
	})
}

// Get returns the user's session with sessionID, or nil
func (c PairingClient) Get(ctx context.Context, sessionID string) (*PairingSession, error) {
	if !c.validID() || sessionID == "" {
		return nil, nil
	}

	res, err := peek[pairingGetRes](ctx, c.host, actorTypePairing, c.userID, pairingMethodGet, nil)
	if err != nil {
		return nil, err
	}
	if !res.Found || subtle.ConstantTimeCompare([]byte(res.Session.SessionID), []byte(sessionID)) != 1 {
		return nil, nil
	}

	return &res.Session, nil
}

// WaitForChange long-polls until the session's reported status differs from knownStatus, then returns the session, or nil if it's gone
// It also returns when the session expires or is replaced, or ctx is done
// It rechecks every longPollRecheckInterval in case a signal is lost
func (c PairingClient) WaitForChange(ctx context.Context, sessionID string, knownStatus string) (*PairingSession, error) {
	return c.WaitForChangeSide(ctx, sessionID, knownStatus, "")
}

// WaitForChangeSide is WaitForChange with per-side poll eviction so reconnecting clients replace older waiting polls
func (c PairingClient) WaitForChangeSide(ctx context.Context, sessionID string, knownStatus string, side PairingPollSide) (*PairingSession, error) {
	err := c.host.checkRunning()
	if err != nil {
		return nil, err
	}

	pollCtx := ctx
	if side != "" {
		var release func()
		pollCtx, release = c.host.acquirePairingPoll(ctx, c.userID, sessionID, side)
		defer release()
	}

	for {
		p, err := c.Get(ctx, sessionID)
		if err != nil {
			return nil, err
		}
		if p == nil || p.ChangeSignal == "" || IsTerminalPairingStatus(knownStatus) || p.ReportedStatus(time.Now()) != knownStatus {
			return p, nil
		}

		// Also wake just after expiry, which changes the reported status without a signal
		wait := min(longPollRecheckInterval, time.Until(p.ExpiresAt)+10*time.Millisecond)
		waitCtx, waitCancel := context.WithTimeout(pollCtx, wait)
		_, err = c.host.waiters.Wait(waitCtx, "pairing:"+p.ChangeSignal)
		waitCancel()

		// Return the last read session if the caller gave up, or ErrPairingPollSuperseded if evicted by a newer poll
		// The caller's context is checked first because pollCtx derives from it
		if ctx.Err() != nil {
			return p, nil
		}
		if pollCtx.Err() != nil {
			return nil, ErrPairingPollSuperseded
		}

		// On timeout, loop to read the session again
		if err != nil && !errors.Is(err, context.DeadlineExceeded) {
			return nil, err
		}
	}
}

func (h *Host) acquirePairingPoll(ctx context.Context, userID string, sessionID string, side PairingPollSide) (context.Context, func()) {
	key := userID + ":" + sessionID + ":" + string(side)
	pollCtx, cancel := context.WithCancel(ctx)
	tok := atomic.AddUint64(&nextPairingPollToken, 1)

	h.pairingPollsMu.Lock()
	prev, hadPrev := h.pairingPolls[key]
	h.pairingPolls[key] = pairingPollEntry{
		token:  tok,
		cancel: cancel,
	}
	h.pairingPollsMu.Unlock()

	if hadPrev {
		prev.cancel()
	}

	return pollCtx, func() {
		cancel()
		h.pairingPollsMu.Lock()
		cur, ok := h.pairingPolls[key]
		if ok && cur.token == tok {
			delete(h.pairingPolls, key)
		}
		h.pairingPollsMu.Unlock()
	}
}

// IsOpen reports whether the user has a session in progress
func (c PairingClient) IsOpen(ctx context.Context) (bool, error) {
	if !c.validID() {
		return false, nil
	}

	res, err := peek[pairingGetRes](ctx, c.host, actorTypePairing, c.userID, pairingMethodGet, nil)
	if err != nil {
		return false, err
	}

	return res.Found && res.Session.IsOpen(time.Now()), nil
}

// Hello stores the new device's hello, whose signatures the caller must have verified, with an optional audit event
// Returns ErrPairingSessionNotFound for an unknown session, or ErrPairingSessionState if it isn't waiting for a hello
func (c PairingClient) Hello(ctx context.Context, sessionID string, hello protocolv2.PairingHello, audit *db.AuditEventInput) (*PairingSession, error) {
	return c.call(ctx, pairingMethodHello, pairingHelloReq{
		SessionID: sessionID,
		Hello:     hello,
		Audit:     audit,
	})
}

// Nonce stores the existing client's nonce, MAC, and anchor signatures
// Returns ErrPairingSessionNotFound for an unknown session, or ErrPairingSessionState if it isn't waiting for a nonce
func (c PairingClient) Nonce(ctx context.Context, sessionID string, nonce PairingNonce) (*PairingSession, error) {
	return c.call(ctx, pairingMethodNonce, pairingNonceReq{
		SessionID: sessionID,
		Nonce:     nonce,
	})
}

// Complete stores the hello's device credential with an optional audit event, and closes the session
// Returns ErrPairingSessionNotFound or ErrPairingSessionState like Nonce, or db.ErrCredentialAlreadyExists, db.ErrWrappedKeyEpochChanged, or db.ErrUserNotFound from adding the credential
func (c PairingClient) Complete(ctx context.Context, sessionID string, cred db.AddCredentialInput, audit *db.AuditEventInput) (*PairingSession, error) {
	return c.CompleteFromCredential(ctx, sessionID, "", cred, audit)
}

// CompleteFromCredential completes pairing while verifying inside the transaction that sourceCredentialID still exists at cred.WrappedKeyEpoch
func (c PairingClient) CompleteFromCredential(ctx context.Context, sessionID string, sourceCredentialID string, cred db.AddCredentialInput, audit *db.AuditEventInput) (*PairingSession, error) {
	return c.call(ctx, pairingMethodComplete, pairingCompleteReq{
		SessionID:          sessionID,
		SourceCredentialID: sourceCredentialID,
		Credential:         cred,
		Audit:              audit,
	})
}

// Cancel ends an in-progress session with an optional audit event
// Returns ErrPairingSessionNotFound for an unknown session, or ErrPairingSessionState if it already ended
func (c PairingClient) Cancel(ctx context.Context, sessionID string, audit *db.AuditEventInput) (*PairingSession, error) {
	return c.call(ctx, pairingMethodCancel, pairingCancelReq{
		SessionID: sessionID,
		Audit:     audit,
	})
}

func (c PairingClient) call(ctx context.Context, method string, data any) (*PairingSession, error) {
	if !c.validID() {
		return nil, ErrPairingSessionNotFound
	}

	res, err := invoke[pairingRes](ctx, c.host, actorTypePairing, c.userID, method, data)
	if err != nil {
		return nil, err
	}

	switch res.Error {
	case pairingErrNotFound:
		return nil, ErrPairingSessionNotFound
	case pairingErrState:
		return nil, ErrPairingSessionState
	case pairingErrCredentialExists:
		return nil, db.ErrCredentialAlreadyExists
	case pairingErrEpochChanged:
		return nil, db.ErrWrappedKeyEpochChanged
	case pairingErrUserNotFound:
		return nil, db.ErrUserNotFound
	case pairingErrSourceCredentialDeleted:
		return nil, ErrPairingSourceCredentialDeleted
	}

	return &res.Session, nil
}
