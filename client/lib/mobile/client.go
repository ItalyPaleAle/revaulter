// Package mobile exposes gomobile-compatible bindings for the client library in internal/clientlib
// Complex inputs and outputs are passed as validated JSON strings, blocking calls accept an optional *Canceler, and errors carry an ErrorCode prefix
package mobile

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// Canceler cancels any blocking calls it is passed to
// A zero-value Canceler (including MobileCanceler() in Swift) initializes lazily on first use
type Canceler struct {
	once sync.Once
	//nolint:containedctx // gomobile cannot pass context.Context across the FFI boundary
	ctx    context.Context
	cancel context.CancelFunc
}

// MakeCanceler creates a Canceler
// Named MakeCanceler rather than NewCanceler so gobind does not emit a nullable -init that conflicts with NSObject
func MakeCanceler() *Canceler {
	c := &Canceler{}
	c.init()
	return c
}

func (c *Canceler) init() {
	c.once.Do(func() {
		c.ctx, c.cancel = context.WithCancel(context.Background())
	})
}

func (c *Canceler) Cancel() {
	if c == nil {
		return
	}
	c.init()
	c.cancel()
}

func (c *Canceler) context() context.Context {
	if c == nil {
		return context.Background()
	}

	c.init()
	return c.ctx
}

// FormatAnchorFingerprint formats a 64-character hex anchor fingerprint into uppercase 4-character groups matching the CLI
func FormatAnchorFingerprint(fingerprint string) (string, error) {
	normalized, err := clientcore.NormalizeAnchorFingerprint(fingerprint)
	if err != nil {
		return "", wrapError(err)
	}

	return clientcore.FormatFingerprint(normalized, 0), nil
}

// SigningAlgorithmsJSON returns the signing algorithms a signing key can be derived for, as a JSON array of their canonical names
func SigningAlgorithmsJSON() string {
	out, err := json.Marshal(protocolv2.SigningAlgorithms())
	if err != nil {
		// Marshaling a slice of strings can't fail
		return "[]"
	}
	return string(out)
}

// Client opens and pairs accounts using platform-provided storage, networking, and device keys
type Client struct {
	lock sync.RWMutex
	cfg  session.Config
}

func NewClient(transport Transport, keys KeyFactory, pins PinStore, accounts AccountStore) (*Client, error) {
	if transport == nil || keys == nil || pins == nil || accounts == nil {
		return nil, wrapError(errors.New("transport, key factory, pin store, and account store are required"))
	}

	return &Client{
		cfg: session.Config{
			Transport: &transportAdapter{transport: transport},
			Keys:      keyFactoryAdapter{factory: keys},
			Pins:      pinStoreAdapter{store: pins},
			Accounts:  accountStoreAdapter{store: accounts},
		},
	}, nil
}

// SetArgon2idCost overrides the Argon2id parameters (m in KiB) used for new password wrappers
func (c *Client) SetArgon2idCost(m int64, t int64, p int64) error {
	if m <= 0 || t <= 0 || p <= 0 || m > 1<<32-1 || t > 1<<32-1 || p > 255 {
		return wrapError(errors.New("invalid Argon2id cost"))
	}

	cost := cryptocore.Argon2idCost{M: uint32(m), T: uint32(t), P: uint8(p)}
	_, err := cryptocore.NewArgon2idParams(cost)
	if err != nil {
		return wrapError(err)
	}

	c.lock.Lock()
	c.cfg.Argon2idCost = cost
	c.lock.Unlock()
	return nil
}

func (c *Client) configSnapshot() session.Config {
	c.lock.RLock()
	defer c.lock.RUnlock()

	return c.cfg
}

// Open loads a paired account in the locked state
func (c *Client) Open(server string, userID string) (*Account, error) {
	account, err := session.Open(c.configSnapshot(), server, userID)
	if err != nil {
		return nil, wrapError(err)
	}

	return &Account{account: account}, nil
}

// Join starts device pairing from a QR payload or revaulter://pair/ link
func (c *Client) Join(payload string, deviceName string, canceler *Canceler) (*Joining, error) {
	joining, err := session.Join(canceler.context(), c.configSnapshot(), payload, deviceName)
	if err != nil {
		return nil, wrapError(err)
	}

	return &Joining{joining: joining}, nil
}

// Joining manages the joining device's side of a pairing session
type Joining struct {
	joining *session.Joining
}

func (j *Joining) Server() string {
	return j.joining.Server()
}

func (j *Joining) UserID() string {
	return j.joining.UserID()
}

func (j *Joining) AnchorFingerprint() string {
	return j.joining.AnchorFingerprint()
}

// WaitForCode waits for the existing client's nonce and returns the 6-digit verification code
func (j *Joining) WaitForCode(canceler *Canceler) (string, error) {
	code, err := j.joining.WaitForCode(canceler.context())
	return code, wrapError(err)
}

// WaitForCompletion waits for pairing to complete, saves the account, and returns it locked
func (j *Joining) WaitForCompletion(canceler *Canceler) (*Account, error) {
	account, err := j.joining.WaitForCompletion(canceler.context())
	if err != nil {
		return nil, wrapError(err)
	}

	return &Account{account: account}, nil
}

func (j *Joining) Destroy() {
	j.joining.Destroy()
}

// Account represents a paired account on this device
type Account struct {
	account *session.Account
}

func (a *Account) Server() string {
	return a.account.Server()
}

func (a *Account) UserID() string {
	return a.account.UserID()
}

func (a *Account) CredentialID() string {
	return a.account.CredentialID()
}

func (a *Account) DeviceName() string {
	return a.account.DeviceName()
}

func (a *Account) DisplayName() string {
	return a.account.DisplayName()
}

func (a *Account) HasSession() bool {
	return a.account.HasSession()
}

func (a *Account) WrapperStale() bool {
	return a.account.WrapperStale()
}

func (a *Account) AnchorFingerprint() (string, error) {
	fp, err := a.account.AnchorFingerprint()
	return fp, wrapError(err)
}

func (a *Account) IsUnlocked() bool {
	return a.account.IsUnlocked()
}

// PasswordRequirement values
const (
	PasswordRequirementUnknown     = "unknown"
	PasswordRequirementRequired    = "required"
	PasswordRequirementNotRequired = "not_required"
)

// PasswordRequirement returns one of the PasswordRequirement constants ("unknown" before wrappers are fetched in this session)
func (a *Account) PasswordRequirement() string {
	required, known := a.account.PasswordRequired()
	return formatPasswordRequirement(required, known)
}

// CachedPasswordRequirement returns the persisted password-requirement hint from AccountState across app restarts
func (a *Account) CachedPasswordRequirement() string {
	required, known := a.account.CachedPasswordRequired()
	return formatPasswordRequirement(required, known)
}

func formatPasswordRequirement(required bool, known bool) string {
	switch {
	case !known:
		return PasswordRequirementUnknown
	case required:
		return PasswordRequirementRequired
	default:
		return PasswordRequirementNotRequired
	}
}

type UnlockResult struct {
	// True if this device's wrappers predate a password change on another client
	Stale bool
	// True if Unlock ran a device login rather than reusing cached wrappers
	LoggedIn bool
}

// Unlock loads the device keys and unlocks the account keys, running a device login if needed
// Returns ErrorCodePasswordRequired when a password is required and password is empty
func (a *Account) Unlock(password string, canceler *Canceler) (*UnlockResult, error) {
	res, err := a.account.Unlock(canceler.context(), password)
	if err != nil {
		return nil, wrapError(err)
	}

	return &UnlockResult{Stale: res.Stale, LoggedIn: res.LoggedIn}, nil
}

// Lock zeroes the unlocked keys while keeping the session
func (a *Account) Lock() {
	a.account.Lock()
}

// SignOut locks the account and clears the cached session
func (a *Account) SignOut(canceler *Canceler) {
	a.account.SignOut(canceler.context())
}

// RemoveAccount deletes this device's credential on the server and purges local keys, pin, and account state
func (a *Account) RemoveAccount(canceler *Canceler) error {
	return wrapError(a.account.RemoveAccount(canceler.context()))
}

// RemoveAccountLocal purges local keys, pin, and account state without contacting the server
func (a *Account) RemoveAccountLocal() error {
	return wrapError(a.account.RemoveAccountLocal())
}

func (a *Account) InfoJSON(canceler *Canceler) (string, error) {
	info, err := a.account.Info(canceler.context())
	return jsonResult(info, err)
}

func (a *Account) ListRequestsJSON(canceler *Canceler) (string, error) {
	list, err := a.account.ListRequests(canceler.context())
	if list == nil {
		list = []cryptocore.RequestSummary{}
	}
	return jsonResult(list, err)
}

// RequestHandler receives streamed pending request updates as JSON
type RequestHandler interface {
	// OnRequest receives a RequestSummary JSON object (status is "removed" when no longer pending)
	OnRequest(requestJSON string) error
}

// WatchRequests streams pending request updates until canceled or closed
func (a *Account) WatchRequests(handler RequestHandler, canceler *Canceler) error {
	if handler == nil {
		return wrapError(errors.New("missing request handler"))
	}

	err := a.account.WatchRequests(canceler.context(), func(item *cryptocore.RequestSummary) error {
		b, err := json.Marshal(item)
		if err != nil {
			return err
		}
		return handler.OnRequest(string(b))
	})
	return wrapError(err)
}

// PendingRequest is a fetched, verified, and decrypted request ready for approval
type PendingRequest struct {
	pending *session.PendingRequest
}

func (p *PendingRequest) SummaryJSON() string {
	b, _ := json.Marshal(p.pending.Summary())
	return string(b)
}

// VerificationCodeText returns the 6-character verification code, or "" for legacy requests
func (p *PendingRequest) VerificationCodeText() string {
	code := p.pending.VerificationCode()
	if code == "" {
		return ""
	}

	return code.Text()
}

// VerificationCodeEmoji returns the 3-emoji verification code, or "" for legacy requests
func (p *PendingRequest) VerificationCodeEmoji() string {
	code := p.pending.VerificationCode()
	if code == "" {
		return ""
	}

	return code.Emoji()
}

// SigningKeyID returns the derived signing key thumbprint for sign requests, or "" for other operations
func (p *PendingRequest) SigningKeyID() string {
	return p.pending.SigningKeyID()
}

// OpenRequest fetches and decrypts a listed request given its JSON summary from ListRequestsJSON or WatchRequests
func (a *Account) OpenRequest(requestJSON string, canceler *Canceler) (*PendingRequest, error) {
	var shown cryptocore.RequestSummary
	err := decodeJSON(requestJSON, &shown)
	if err != nil {
		return nil, wrapError(fmt.Errorf("invalid request: %w", err))
	}

	pending, err := a.account.OpenRequest(canceler.context(), &shown)
	if err != nil {
		return nil, wrapError(err)
	}

	return &PendingRequest{pending: pending}, nil
}

// Approve verifies currentRequestJSON against the opened request, executes the operation, and submits the encrypted response
func (a *Account) Approve(currentRequestJSON string, request *PendingRequest, canceler *Canceler) error {
	if request == nil {
		return wrapError(errors.New("missing request"))
	}

	var shown cryptocore.RequestSummary
	err := decodeJSON(currentRequestJSON, &shown)
	if err != nil {
		return wrapError(fmt.Errorf("invalid request: %w", err))
	}

	return wrapError(a.account.Approve(canceler.context(), &shown, request.pending))
}

func (a *Account) Decline(state string, canceler *Canceler) error {
	return wrapError(a.account.Decline(canceler.context(), state))
}

func (a *Account) UpdateDisplayName(displayName string, canceler *Canceler) (string, error) {
	name, err := a.account.UpdateDisplayName(canceler.context(), displayName)
	return name, wrapError(err)
}

// SetAllowedIPsJSON replaces the CLI source IP allowlist using JSON string arrays
func (a *Account) SetAllowedIPsJSON(allowedIPsJSON string, canceler *Canceler) (string, error) {
	var ips []string
	err := decodeJSON(allowedIPsJSON, &ips)
	if err != nil {
		return "", wrapError(fmt.Errorf("invalid allowed IPs: %w", err))
	}

	out, err := a.account.SetAllowedIPs(canceler.context(), ips)
	if out == nil {
		out = []string{}
	}
	return jsonResult(out, err)
}

func (a *Account) RegenerateRequestKey(canceler *Canceler) (string, error) {
	key, err := a.account.RegenerateRequestKey(canceler.context())
	return key, wrapError(err)
}

func (a *Account) SetRequestAuthMethodsJSON(requestKeyEnabled bool, oidcEnabled bool, canceler *Canceler) (string, error) {
	out, err := a.account.SetRequestAuthMethods(canceler.context(), api.RequestAuthMethods{
		RequestKeyEnabled:  requestKeyEnabled,
		RequestOIDCEnabled: oidcEnabled,
	})
	return jsonResult(out, err)
}

func (a *Account) AddRequestOIDCIssuerJSON(issuerJSON string, canceler *Canceler) (string, error) {
	var issuer api.NewRequestOIDCIssuer
	err := decodeJSON(issuerJSON, &issuer)
	if err != nil {
		return "", wrapError(fmt.Errorf("invalid OIDC issuer: %w", err))
	}

	out, err := a.account.AddRequestOIDCIssuer(canceler.context(), issuer)
	if out == nil {
		out = []api.RequestOIDCIssuer{}
	}
	return jsonResult(out, err)
}

func (a *Account) DeleteRequestOIDCIssuerJSON(id string, canceler *Canceler) (string, error) {
	out, err := a.account.DeleteRequestOIDCIssuer(canceler.context(), id)
	if out == nil {
		out = []api.RequestOIDCIssuer{}
	}
	return jsonResult(out, err)
}

func (a *Account) AuditEventsJSON(cursor string, eventType string, canceler *Canceler) (string, error) {
	out, err := a.account.AuditEvents(canceler.context(), cursor, eventType)
	return jsonResult(out, err)
}

func (a *Account) ListCredentialsJSON(canceler *Canceler) (string, error) {
	out, err := a.account.ListCredentials(canceler.context())
	if out == nil {
		out = []api.Credential{}
	}
	return jsonResult(out, err)
}

func (a *Account) RenameCredential(id string, displayName string, canceler *Canceler) error {
	return wrapError(a.account.RenameCredential(canceler.context(), id, displayName))
}

func (a *Account) DeleteCredential(id string, canceler *Canceler) error {
	return wrapError(a.account.DeleteCredential(canceler.context(), id))
}

// ChangePasswordJSON sets, rotates, or clears the password, re-wrapping the caller-confirmed device credential IDs (JSON string array)
func (a *Account) ChangePasswordJSON(newPassword string, deviceCredentialIDsJSON string, canceler *Canceler) (string, error) {
	var deviceIDs []string
	err := decodeJSON(deviceCredentialIDsJSON, &deviceIDs)
	if err != nil {
		return "", wrapError(fmt.Errorf("invalid device credential IDs: %w", err))
	}

	res, err := a.account.ChangePassword(canceler.context(), newPassword, deviceIDs)
	if err != nil {
		return "", wrapError(err)
	}

	out := struct {
		Rewrapped []string `json:"rewrapped"`
		Skipped   []string `json:"skipped"`
	}{
		Rewrapped: res.Rewrapped,
		Skipped:   res.Skipped,
	}
	if out.Rewrapped == nil {
		out.Rewrapped = []string{}
	}
	if out.Skipped == nil {
		out.Skipped = []string{}
	}
	return jsonResult(out, nil)
}

func (a *Account) ListSigningKeysJSON(canceler *Canceler) (string, error) {
	out, err := a.account.ListSigningKeys(canceler.context())
	if out == nil {
		out = []api.SigningKey{}
	}
	return jsonResult(out, err)
}

func (a *Account) GetSigningKeyJSON(id string, canceler *Canceler) (string, error) {
	out, err := a.account.GetSigningKey(canceler.context(), id)
	return jsonResult(out, err)
}

// DeriveSigningKeyJSON derives a signing key locally (JWK, PEM, and OpenSSH public key) and ensures an unpublished server record exists
func (a *Account) DeriveSigningKeyJSON(keyLabel string, algorithm string, canceler *Canceler) (string, error) {
	out, err := a.account.DeriveSigningKey(canceler.context(), keyLabel, algorithm)
	return jsonResult(out, err)
}

// SigningPublicKeyJSON derives a signing key's public forms (JWK, PEM, and OpenSSH public key) from the unlocked keys, without contacting the server
// Apps show these instead of the server's copy
func (a *Account) SigningPublicKeyJSON(keyLabel string, algorithm string) (string, error) {
	out, err := a.account.SigningPublicKey(keyLabel, algorithm)
	return jsonResult(out, err)
}

func (a *Account) CreateSigningKeyJSON(keyLabel string, algorithm string, published bool, canceler *Canceler) (string, error) {
	out, err := a.account.CreateSigningKey(canceler.context(), keyLabel, algorithm, published)
	return jsonResult(out, err)
}

func (a *Account) SetSigningKeyPublishedJSON(id string, published bool, canceler *Canceler) (string, error) {
	out, err := a.account.SetSigningKeyPublished(canceler.context(), id, published)
	return jsonResult(out, err)
}

func (a *Account) DeleteSigningKey(id string, canceler *Canceler) error {
	return wrapError(a.account.DeleteSigningKey(canceler.context(), id))
}

// InviteDevice opens a pairing session from an unlocked account
func (a *Account) InviteDevice(canceler *Canceler) (*Invite, error) {
	invite, err := a.account.InviteDevice(canceler.context())
	if err != nil {
		return nil, wrapError(err)
	}

	return &Invite{invite: invite}, nil
}

// Invite manages an outgoing device pairing session
type Invite struct {
	invite *session.Invite
}

func (i *Invite) Payload() string {
	return i.invite.Payload()
}

func (i *Invite) Link() string {
	return i.invite.Link()
}

// ExpiresAt returns the pairing session expiration as Unix seconds
func (i *Invite) ExpiresAt() int64 {
	return i.invite.ExpiresAt().Unix()
}

type InvitedDevice struct {
	Name         string
	CredentialID string
	// 6-digit verification code shown on both devices
	Code string
}

// WaitForDevice waits for a joining device, verifies its hello, and returns the device and verification code
func (i *Invite) WaitForDevice(canceler *Canceler) (*InvitedDevice, error) {
	device, err := i.invite.WaitForDevice(canceler.context())
	if err != nil {
		return nil, wrapError(err)
	}

	return &InvitedDevice{
		Name:         device.Name,
		CredentialID: device.CredentialID,
		Code:         device.Code,
	}, nil
}

// Confirm completes pairing after code verification, wrapping keys under password (empty displayName keeps the device's name)
func (i *Invite) Confirm(password string, displayName string, canceler *Canceler) error {
	_, err := i.invite.Confirm(canceler.context(), password, displayName)
	return wrapError(err)
}

func (i *Invite) Cancel(canceler *Canceler) error {
	return wrapError(i.invite.Cancel(canceler.context()))
}

func jsonResult(v any, err error) (string, error) {
	if err != nil {
		return "", wrapError(err)
	}

	b, err := json.Marshal(v)
	if err != nil {
		return "", wrapError(err)
	}

	return string(b), nil
}

func decodeJSON(s string, v any) error {
	dec := json.NewDecoder(bytes.NewReader([]byte(s)))
	dec.DisallowUnknownFields()

	err := dec.Decode(v)
	if err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected data after JSON value")
	}

	return nil
}
