package session

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"time"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// Invite manages an outgoing device pairing session from an unlocked account
type Invite struct {
	account   *Account
	invite    *cryptocore.PairingInvite
	expiresAt time.Time

	lock sync.Mutex
	// Kept so a retry after a failed post sends the same nonce
	nonce          *cryptocore.PairingNonce
	code           string
	noncePosted    bool
	completionSent bool
}

// InvitedDevice describes a joining device awaiting confirmation
type InvitedDevice struct {
	Name         string
	CredentialID string
	// 6-digit verification code shown on both devices
	Code string
}

// InviteDevice opens a pairing session from an unlocked account
func (a *Account) InviteDevice(ctx context.Context) (*Invite, error) {
	var fingerprint string
	err := a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		var rErr error
		fingerprint, rErr = keys.Anchor.Fingerprint()
		return rErr
	})
	if err != nil {
		return nil, err
	}

	var created *protocolv2.PairingCreateResponse
	err = a.withSession(ctx, func() error {
		var rErr error
		created, rErr = a.client.PairingCreate(ctx, a.server)
		return rErr
	})
	if err != nil {
		return nil, err
	}

	invite, err := cryptocore.NewPairingInvite(a.server, a.userID, created.SessionID, fingerprint)
	if err != nil {
		_ = a.client.PairingCancel(ctx, created.SessionID)
		return nil, err
	}

	return &Invite{
		account:   a,
		invite:    invite,
		expiresAt: time.Unix(created.ExpiresAt, 0),
	}, nil
}

// Payload returns the pairing payload string for QR display
func (i *Invite) Payload() string {
	return i.invite.Payload().String()
}

// Link returns the revaulter://pair URI
func (i *Invite) Link() string {
	return i.invite.Payload().Link()
}

func (i *Invite) ExpiresAt() time.Time {
	return i.expiresAt
}

// WaitForDevice waits for the joining device's hello, verifies it, sends the nonce, and returns the device details and 6-digit code
// Safe to retry if sending the nonce failed due to a transient network error
func (i *Invite) WaitForDevice(ctx context.Context) (*InvitedDevice, error) {
	a := i.account
	sessionID := i.invite.Payload().SessionID

	i.lock.Lock()
	accepted := i.invite.Hello()
	nonce := i.nonce
	code := i.code
	alreadyPosted := i.noncePosted
	i.lock.Unlock()

	if accepted != nil && alreadyPosted {
		return &InvitedDevice{
			Name:         accepted.DeviceName,
			CredentialID: accepted.CredentialID,
			Code:         code,
		}, nil
	}

	if accepted == nil {
		var res *protocolv2.PairingSessionResponse
		for {
			if a.cfg.now().After(i.expiresAt.Add(15 * time.Second)) {
				return nil, ErrPairingExpired
			}

			start := time.Now()
			err := a.withSession(ctx, func() error {
				var rErr error
				res, rErr = a.client.PairingGet(ctx, sessionID, protocolv2.PairingStatusCreated)
				return rErr
			})
			if err != nil {
				return nil, err
			}

			err = pairingStatusError(res.Status)
			if err != nil {
				return nil, err
			}

			if res.Status != protocolv2.PairingStatusCreated {
				break
			}
			if time.Since(start) < 50*time.Millisecond {
				err = sleepContext(ctx, 200*time.Millisecond)
				if err != nil {
					return nil, err
				}
			}
		}
		if res.Status != protocolv2.PairingStatusHello || res.Hello == nil {
			return nil, fmt.Errorf("unexpected pairing status %q while waiting for hello", res.Status)
		}

		err := i.invite.AcceptHello(res.Hello)
		if err != nil {
			_ = a.client.PairingCancel(ctx, sessionID)
			return nil, err
		}
		accepted = res.Hello

		// The anchor signs the nonce, so the device can check it comes from this client
		err = a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
			var nErr error
			nonce, code, nErr = i.invite.NewNonce(keys.Anchor)
			return nErr
		})
		if err != nil {
			return nil, err
		}

		i.lock.Lock()
		i.nonce = nonce
		i.code = code
		i.lock.Unlock()
	}

	err := a.withSession(ctx, func() error {
		return a.client.PairingNonce(ctx, &protocolv2.PairingNonceRequest{
			SessionID:        sessionID,
			Nonce:            nonce.Nonce,
			NonceMAC:         nonce.NonceMAC,
			SignatureEs384:   nonce.SignatureEs384,
			SignatureMldsa87: nonce.SignatureMldsa87,
		})
	})
	if err != nil {
		return nil, err
	}

	i.lock.Lock()
	i.noncePosted = true
	i.lock.Unlock()

	return &InvitedDevice{
		Name:         accepted.DeviceName,
		CredentialID: accepted.CredentialID,
		Code:         code,
	}, nil
}

// Confirm completes pairing after the user verifies the 6-digit code, wrapping account keys with password
// If displayName is empty, the name sent by the joining device is used
func (i *Invite) Confirm(ctx context.Context, password string, displayName string) (*protocolv2.PairingCompleteResponse, error) {
	a := i.account
	hello := i.invite.Hello()

	i.lock.Lock()
	completionSent := i.completionSent
	i.lock.Unlock()
	if completionSent {
		result, err := i.completedPairing(ctx, hello)
		if err != nil {
			return nil, err
		}
		if result != nil {
			i.invite.Destroy()
			return result, nil
		}
	}

	required, verifiedEpoch, err := a.checkPassword(password)
	if err != nil {
		return nil, err
	}
	if !required {
		password = ""
	}

	if hello == nil {
		return nil, errors.New("no device has joined the pairing session")
	}
	if displayName == "" {
		displayName = hello.DeviceName
	}

	// Verify the server's live wrapper epoch still matches the wrapper we validated password against
	var info *api.SessionInfo
	err = a.withSession(ctx, func() error {
		var rErr error
		info, rErr = a.client.Session(ctx)
		return rErr
	})
	if err != nil {
		return nil, err
	}
	if !info.Authenticated || info.UserID != a.userID || (verifiedEpoch > 0 && info.CredentialWrappedKeyEpoch != verifiedEpoch) {
		return nil, errors.New("account password changed; unlock again before pairing")
	}

	var req *protocolv2.PairingCompleteRequest
	err = a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		var rErr error
		req, rErr = i.invite.Complete(keys, displayName, password, a.cfg.argon2idCost(), info.CredentialWrappedKeyEpoch, a.cfg.now())
		return rErr
	})
	if err != nil {
		return nil, err
	}

	var out *protocolv2.PairingCompleteResponse
	err = a.withSession(ctx, func() error {
		i.lock.Lock()
		i.completionSent = true
		i.lock.Unlock()

		var rErr error
		out, rErr = a.client.PairingComplete(ctx, req)
		return rErr
	})
	if err != nil {
		status := api.StatusCode(err)
		if ctx.Err() != nil || (status != 0 && status != http.StatusConflict && status < http.StatusInternalServerError) {
			return nil, err
		}

		// The completion may have committed even though we did not receive its response
		out, _ = i.completedPairing(ctx, hello)
		if out == nil {
			return nil, err
		}
	}

	i.invite.Destroy()
	return out, nil
}

// completedPairing reads the result of a previous completion attempt or reports that the session still awaits confirmation
func (i *Invite) completedPairing(ctx context.Context, hello *protocolv2.PairingHello) (*protocolv2.PairingCompleteResponse, error) {
	a := i.account
	sessionID := i.invite.Payload().SessionID

	var status *protocolv2.PairingSessionResponse
	err := a.withSession(ctx, func() error {
		var rErr error
		status, rErr = a.client.PairingGet(ctx, sessionID, "")
		return rErr
	})
	if err != nil {
		return nil, err
	}

	if status.SessionID != sessionID {
		return nil, errors.New("pairing status returned a different session ID")
	}

	err = pairingStatusError(status.Status)
	if err != nil {
		return nil, err
	}

	switch status.Status {
	case protocolv2.PairingStatusNonce:
		return nil, nil
	case protocolv2.PairingStatusCompleted:
		if status.CompletedRecordID == "" || status.Hello == nil || hello == nil || *status.Hello != *hello {
			return nil, errors.New("completed pairing does not match the accepted device")
		}
		return &protocolv2.PairingCompleteResponse{
			ID:           status.CompletedRecordID,
			CredentialID: hello.CredentialID,
		}, nil
	default:
		return nil, fmt.Errorf("unexpected pairing status %q after confirming", status.Status)
	}
}

// Cancel cancels the pairing session
func (i *Invite) Cancel(ctx context.Context) error {
	defer i.invite.Destroy()

	a := i.account
	return a.withSession(ctx, func() error {
		return a.client.PairingCancel(ctx, i.invite.Payload().SessionID)
	})
}

// Joining manages the joining device's side of a pairing session
type Joining struct {
	cfg          Config
	client       *api.Client
	join         *cryptocore.PairingJoin
	credentialID string
	deviceName   string
	deadline     time.Time

	finalizeMu   sync.Mutex
	lock         sync.Mutex
	device       devicekeys.DeviceKeys
	handles      []byte
	verifiedCode string
	completed    bool
	destroyed    bool
}

// Join parses payload, generates device keys, and sends the pairing hello
func Join(ctx context.Context, cfg Config, payload string, deviceName string) (*Joining, error) {
	err := cfg.validate()
	if err != nil {
		return nil, err
	}

	join, err := cryptocore.NewPairingJoin(payload)
	if err != nil {
		return nil, fmt.Errorf("invalid pairing payload: %w", err)
	}
	p := join.Payload()

	client, err := api.NewClient(p.Server, cfg.Transport)
	if err != nil {
		join.Destroy()
		return nil, err
	}

	existing, err := cfg.Accounts.Load(client.Server(), p.UserID)
	if err != nil {
		join.Destroy()
		return nil, fmt.Errorf("failed to load account: %w", err)
	}
	if existing != nil {
		join.Destroy()
		return nil, ErrAccountExists
	}

	err = checkExistingPin(cfg.Pins, client.Server(), p.UserID, p.AnchorFingerprint)
	if err != nil {
		join.Destroy()
		return nil, err
	}

	keys, handles, err := cfg.Keys.Create()
	if err != nil {
		join.Destroy()
		return nil, fmt.Errorf("failed to create device keys: %w", err)
	}
	cleanupKeys := func() {
		_ = cfg.Keys.Delete(handles)
		clear(handles)
		join.Destroy()
	}

	credentialID, err := cryptocore.NewDeviceCredentialID()
	if err != nil {
		cleanupKeys()
		return nil, err
	}

	hello, err := join.Hello(keys, credentialID, deviceName)
	if err != nil {
		cleanupKeys()
		return nil, err
	}
	err = client.PairingHello(ctx, &protocolv2.PairingHelloRequest{
		UserID:    p.UserID,
		SessionID: p.SessionID,
		Hello:     *hello,
	})
	if err != nil {
		cleanupKeys()
		return nil, err
	}

	return &Joining{
		cfg:          cfg,
		client:       client,
		join:         join,
		credentialID: credentialID,
		deviceName:   deviceName,
		deadline:     cfg.now().Add(protocolv2.PairingTTL + 30*time.Second),
		device:       keys,
		handles:      handles,
	}, nil
}

func (j *Joining) Server() string {
	return j.client.Server()
}

func (j *Joining) UserID() string {
	return j.join.Payload().UserID
}

func (j *Joining) AnchorFingerprint() string {
	return j.join.Payload().AnchorFingerprint
}

// WaitForCode waits for the existing client's nonce and returns the 6-digit verification code
func (j *Joining) WaitForCode(ctx context.Context) (string, error) {
	j.lock.Lock()
	cached := j.verifiedCode
	j.lock.Unlock()
	if cached != "" {
		return cached, nil
	}

	res, err := j.waitForStatus(ctx, protocolv2.PairingStatusHello)
	if err != nil {
		return "", err
	}
	if res.Nonce == "" || res.NonceMAC == "" {
		return "", fmt.Errorf("pairing status %q is missing nonce", res.Status)
	}

	code, err := j.join.VerifyNonce(&cryptocore.PairingNonce{
		Nonce:            res.Nonce,
		NonceMAC:         res.NonceMAC,
		SignatureEs384:   res.NonceSignatureEs384,
		SignatureMldsa87: res.NonceSignatureMldsa87,
	}, res.AnchorEs384PublicKey, res.AnchorMldsa87PublicKey)
	if err != nil {
		return "", err
	}

	j.lock.Lock()
	j.verifiedCode = code
	j.lock.Unlock()

	return code, nil
}

// WaitForCompletion waits for pairing to finish, pins the anchor fingerprint, and saves the paired account in the locked state
func (j *Joining) WaitForCompletion(ctx context.Context) (*Account, error) {
	if !j.join.NonceVerified() {
		return nil, errors.New("pairing verification code must be checked before completion")
	}

	res, err := j.waitForStatus(ctx, protocolv2.PairingStatusNonce)
	if err != nil {
		return nil, err
	}
	if res.Status != protocolv2.PairingStatusCompleted {
		return nil, fmt.Errorf("unexpected pairing status %q", res.Status)
	}

	p := j.join.Payload()
	server := j.client.Server()

	// Serialize account persistence with Destroy so hardware keys are neither deleted for a saved account nor saved after teardown
	j.finalizeMu.Lock()
	defer j.finalizeMu.Unlock()

	j.lock.Lock()
	if j.destroyed {
		j.lock.Unlock()
		return nil, ErrPairingCanceled
	}
	if j.completed {
		j.lock.Unlock()
		return nil, errors.New("pairing already completed")
	}
	handles := bytes.Clone(j.handles)
	device := j.device
	j.lock.Unlock()

	err = checkExistingPin(j.cfg.Pins, server, p.UserID, p.AnchorFingerprint)
	if err != nil {
		clear(handles)
		return nil, err
	}

	existingPin, err := j.cfg.Pins.GetPin(server, p.UserID)
	if err != nil {
		clear(handles)
		return nil, fmt.Errorf("failed to read pinned anchor fingerprint: %w", err)
	}

	setNewPin := existingPin == ""
	err = j.cfg.Pins.SetPin(server, p.UserID, p.AnchorFingerprint)
	if err != nil {
		clear(handles)
		return nil, fmt.Errorf("failed to pin anchor fingerprint: %w", err)
	}

	state := &AccountState{
		CredentialID: j.credentialID,
		KeyHandles:   handles,
		DeviceName:   j.deviceName,
	}
	err = j.cfg.Accounts.Save(server, p.UserID, state)
	if err != nil {
		if setNewPin {
			_ = j.cfg.Pins.DeletePin(server, p.UserID)
		}
		clear(handles)
		return nil, fmt.Errorf("failed to save account: %w", err)
	}

	j.lock.Lock()
	j.completed = true
	clear(j.handles)
	j.handles = nil
	j.device = nil
	j.lock.Unlock()

	j.join.Destroy()
	acct := newAccount(j.cfg, j.client, p.UserID, state)
	acct.pendingDevice = device
	return acct, nil
}

func (j *Joining) waitForStatus(ctx context.Context, known string) (*protocolv2.PairingDeviceStatusResponse, error) {
	p := j.join.Payload()
	for {
		if j.cfg.now().After(j.deadline) {
			return nil, ErrPairingExpired
		}

		start := time.Now()
		res, err := j.client.PairingDeviceStatus(ctx, &protocolv2.PairingDeviceStatusRequest{
			UserID:      p.UserID,
			SessionID:   p.SessionID,
			KnownStatus: known,
		})
		if err != nil {
			return nil, err
		}

		err = pairingStatusError(res.Status)
		if err != nil {
			return nil, err
		}
		if res.Status != known {
			return res, nil
		}
		if res.ExpiresAt > 0 && j.cfg.now().After(time.Unix(res.ExpiresAt, 0).Add(15*time.Second)) {
			return nil, ErrPairingExpired
		}
		if time.Since(start) < 50*time.Millisecond {
			err = sleepContext(ctx, 200*time.Millisecond)
			if err != nil {
				return nil, err
			}
		}
	}
}

func (j *Joining) Destroy() {
	j.finalizeMu.Lock()
	defer j.finalizeMu.Unlock()

	j.lock.Lock()
	j.destroyed = true
	var orphanHandles []byte
	if !j.completed && len(j.handles) > 0 {
		orphanHandles = bytes.Clone(j.handles)
	}
	clear(j.handles)
	j.handles = nil
	j.device = nil
	j.lock.Unlock()

	if len(orphanHandles) > 0 {
		_ = j.cfg.Keys.Delete(orphanHandles)
		clear(orphanHandles)
	}

	j.join.Destroy()
}

func checkExistingPin(pins PinStore, server string, userID string, expected string) error {
	existingPin, err := pins.GetPin(server, userID)
	if err != nil {
		return fmt.Errorf("failed to read pinned anchor fingerprint: %w", err)
	}
	if existingPin == "" {
		return nil
	}

	normExisting, err := clientcore.NormalizeAnchorFingerprint(existingPin)
	if err != nil {
		return fmt.Errorf("invalid pinned anchor fingerprint: %w", err)
	}
	normExpected, err := clientcore.NormalizeAnchorFingerprint(expected)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(normExisting), []byte(normExpected)) != 1 {
		return ErrAnchorMismatch
	}

	return nil
}

func sleepContext(ctx context.Context, d time.Duration) error {
	timer := time.NewTimer(d)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return context.Cause(ctx)
	case <-timer.C:
		return nil
	}
}

func pairingStatusError(status string) error {
	switch status {
	case protocolv2.PairingStatusCanceled:
		return ErrPairingCanceled
	case protocolv2.PairingStatusExpired:
		return ErrPairingExpired
	default:
		return nil
	}
}
