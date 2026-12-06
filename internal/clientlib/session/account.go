// Package session manages stateful approver sessions for paired accounts: unlocking keys, approving requests, updating settings, and pairing devices
// Session tokens and wrapped keys stay in memory only, and unlocked keys are zeroed on Lock
package session

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// sessionRefreshWindow is how long before expiry a call that can log in again renews the session token (so requests don't reach the server right after the token expires)
// This is half of the shortest sessionTimeout the server accepts (1m)
const sessionRefreshWindow = 30 * time.Second

// Config configures session dependencies
type Config struct {
	// HTTP transport
	// Defaults to net/http when nil
	Transport api.Transport
	Keys      devicekeys.KeyFactory
	Pins      PinStore
	Accounts  AccountStore
	// Argon2id parameters for new password wrappers
	// Defaults to cryptocore.DefaultArgon2idCost when zero
	Argon2idCost cryptocore.Argon2idCost
	// Clock function
	// Defaults to time.Now when nil
	Now func() time.Time
}

func (cfg *Config) validate() error {
	if cfg.Keys == nil {
		return errors.New("missing key factory")
	}
	if cfg.Pins == nil {
		return errors.New("missing pin store")
	}
	if cfg.Accounts == nil {
		return errors.New("missing account store")
	}

	return nil
}

func (cfg *Config) now() time.Time {
	if cfg.Now != nil {
		return cfg.Now()
	}

	return time.Now()
}

func (cfg *Config) argon2idCost() cryptocore.Argon2idCost {
	if cfg.Argon2idCost == (cryptocore.Argon2idCost{}) {
		return cryptocore.DefaultArgon2idCost
	}

	return cfg.Argon2idCost
}

// Account represents a paired account on this device and is safe for concurrent use
type Account struct {
	cfg    Config
	client *api.Client
	server string
	userID string

	loginMu    sync.Mutex
	stateMu    sync.Mutex
	lock       sync.Mutex
	state      AccountState
	removed    bool
	lockGen    uint64
	sessionGen uint64

	// Session state and wrapped keys, retained until SignOut
	sessionExpiresAt       time.Time
	wrappedPrimaryKey      string
	wrappedAnchorKey       string
	credentialEpoch        int64
	serverCredentialEpoch  int64
	stale                  bool
	needsWrapperRefresh    bool
	unlockPasswordRequired bool

	// Unlocked key material and loaded device keys, cleared on Lock
	keys          *cryptocore.UnlockedKeys
	device        devicekeys.DeviceKeys
	pendingDevice devicekeys.DeviceKeys
}

type UnlockResult struct {
	// True if this device's wrappers predate a password change on another client
	Stale bool
	// True if Unlock ran a device login rather than reusing cached wrappers
	LoggedIn bool
}

// Open loads a paired account in the locked state
func Open(cfg Config, server string, userID string) (*Account, error) {
	err := cfg.validate()
	if err != nil {
		return nil, err
	}

	client, err := api.NewClient(server, cfg.Transport)
	if err != nil {
		return nil, err
	}

	state, err := cfg.Accounts.Load(client.Server(), userID)
	if err != nil {
		return nil, fmt.Errorf("failed to load account: %w", err)
	}
	if state == nil {
		return nil, ErrNoAccount
	}

	return newAccount(cfg, client, userID, state), nil
}

func newAccount(cfg Config, client *api.Client, userID string, state *AccountState) *Account {
	return &Account{
		cfg:    cfg,
		client: client,
		server: client.Server(),
		userID: userID,
		state:  *state,
	}
}

func (a *Account) Server() string {
	return a.server
}

func (a *Account) UserID() string {
	return a.userID
}

func (a *Account) CredentialID() string {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.state.CredentialID
}

func (a *Account) DeviceName() string {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.state.DeviceName
}

func (a *Account) DisplayName() string {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.state.DisplayName
}

func (a *Account) HasSession() bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.hasSessionLocked()
}

func (a *Account) sessionGeneration() uint64 {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.sessionGen
}

func (a *Account) WrapperStale() bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.stale
}

func (a *Account) AnchorFingerprint() (string, error) {
	return a.cfg.Pins.GetPin(a.server, a.userID)
}

func (a *Account) IsUnlocked() bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.keys != nil
}

// PasswordRequired reports whether unlocking requires a password
// known is false before the device's wrappers have been fetched in this session
func (a *Account) PasswordRequired() (required bool, known bool) {
	a.lock.Lock()
	wrapped := a.wrappedPrimaryKey
	a.lock.Unlock()

	if wrapped == "" {
		return false, false
	}

	required, err := cryptocore.PasswordRequired(wrapped)
	if err != nil {
		return false, false
	}

	return required, true
}

// CachedPasswordRequired returns the persisted password-requirement hint from AccountState across app restarts
func (a *Account) CachedPasswordRequired() (required bool, known bool) {
	required, known = a.PasswordRequired()
	if known {
		return required, true
	}

	a.lock.Lock()
	defer a.lock.Unlock()

	if a.state.PasswordRequired == nil {
		return false, false
	}

	return *a.state.PasswordRequired, true
}

func cloneAccountState(st *AccountState) AccountState {
	snapshot := *st
	snapshot.KeyHandles = bytes.Clone(st.KeyHandles)
	if st.PasswordRequired != nil {
		req := *st.PasswordRequired
		snapshot.PasswordRequired = &req
	}

	return snapshot
}

func (a *Account) saveStateHint(mutate func(st *AccountState)) {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()

	a.lock.Lock()
	if a.removed || a.state.PendingRemoval {
		a.lock.Unlock()
		return
	}
	mutate(&a.state)
	snapshot := cloneAccountState(&a.state)
	a.lock.Unlock()

	_ = a.cfg.Accounts.Save(a.server, a.userID, &snapshot)
}

// PendingRemoval reports whether local account removal has started and still needs cleanup or has completed
func (a *Account) PendingRemoval() bool {
	a.lock.Lock()
	defer a.lock.Unlock()

	return a.removed || a.state.PendingRemoval
}

// Unlock loads the device keys and unwraps the account keys, running a device login if no valid session with matching wrapper epoch is cached
// It verifies the unwrapped anchor against the pinned fingerprint and checks the server's public key bundle
// If a password is required and empty, it returns ErrPasswordRequired while keeping the fetched wrappers and loaded device keys cached for retry
func (a *Account) Unlock(ctx context.Context, password string) (*UnlockResult, error) {
	a.lock.Lock()
	if a.removed || a.state.PendingRemoval {
		a.lock.Unlock()
		return nil, ErrNoAccount
	}

	lockGen := a.lockGen
	sessionGen := a.sessionGen
	// Consume pendingDevice so a canceled or expired hardware prompt forces Keys.Load on the next retry
	device := a.pendingDevice
	a.pendingDevice = nil
	handles := bytes.Clone(a.state.KeyHandles)

	a.lock.Unlock()
	defer clear(handles)

	if device == nil {
		var err error
		device, err = a.cfg.Keys.Load(handles)
		if err != nil {
			return nil, fmt.Errorf("failed to load device keys: %w", err)
		}
	}

	loggedIn, err := a.ensureSession(ctx, device, sessionGen)
	if err != nil {
		return nil, err
	}

	a.lock.Lock()
	wrappedPrimaryKey := a.wrappedPrimaryKey
	wrappedAnchorKey := a.wrappedAnchorKey
	stale := a.stale
	checkOwnAttestation := !a.state.AttestationVerified
	a.lock.Unlock()

	keys, required, err := a.unwrap(device, password, wrappedPrimaryKey, wrappedAnchorKey)
	if err != nil {
		if errors.Is(err, ErrPasswordRequired) || errors.Is(err, ErrWrongPassword) {
			a.lock.Lock()
			if a.lockGen == lockGen {
				a.pendingDevice = device
			}
			a.lock.Unlock()
		}
		return nil, err
	}

	err = a.checkKeys(ctx, keys, device, checkOwnAttestation)
	if err != nil {
		keys.Destroy()
		return nil, err
	}
	a.lock.Lock()
	if a.lockGen != lockGen {
		a.lock.Unlock()
		keys.Destroy()
		return nil, ErrLocked
	}
	a.keys.Destroy()
	a.keys = keys
	a.device = device
	a.pendingDevice = nil
	a.unlockPasswordRequired = required
	a.lock.Unlock()

	a.saveStateHint(func(st *AccountState) {
		st.AttestationVerified = true
		r := required
		st.PasswordRequired = &r
	})

	return &UnlockResult{
		Stale:    stale,
		LoggedIn: loggedIn,
	}, nil
}

func (a *Account) unwrap(device devicekeys.DeviceKeys, password string, wrappedPrimaryKey string, wrappedAnchorKey string) (*cryptocore.UnlockedKeys, bool, error) {
	required, err := cryptocore.PasswordRequired(wrappedPrimaryKey)
	if err != nil {
		return nil, false, fmt.Errorf("invalid wrapped key: %w", err)
	}
	if !required {
		password = ""
	} else if password == "" {
		return nil, true, ErrPasswordRequired
	}

	a.lock.Lock()
	credID := a.state.CredentialID
	a.lock.Unlock()

	unlocker := cryptocore.NewDeviceUnlocker(device, a.userID, credID)
	keys, err := cryptocore.UnlockKeys(unlocker, a.userID, password, wrappedPrimaryKey, wrappedAnchorKey)
	if required && errors.Is(err, cryptocore.ErrUnwrapFailed) {
		return nil, true, ErrWrongPassword
	} else if err != nil {
		return nil, required, fmt.Errorf("failed to unlock keys: %w", err)
	}

	return keys, required, nil
}

func (a *Account) checkPassword(password string) (bool, int64, error) {
	a.lock.Lock()
	device := a.device
	wrappedPrimaryKey := a.wrappedPrimaryKey
	wrappedAnchorKey := a.wrappedAnchorKey
	epoch := a.credentialEpoch
	var expectedPrimary, expectedAnchor []byte
	if a.keys != nil {
		expectedPrimary = bytes.Clone(a.keys.PrimaryKey)
		expectedAnchor = a.keys.Anchor.Secret()
	}
	a.lock.Unlock()
	defer clear(expectedPrimary)
	defer clear(expectedAnchor)

	if device == nil || wrappedPrimaryKey == "" || len(expectedPrimary) == 0 {
		return false, 0, ErrLocked
	}

	keys, required, err := a.unwrap(device, password, wrappedPrimaryKey, wrappedAnchorKey)
	if err != nil {
		return false, 0, err
	}
	defer keys.Destroy()

	if subtle.ConstantTimeCompare(keys.PrimaryKey, expectedPrimary) != 1 ||
		subtle.ConstantTimeCompare(keys.Anchor.Secret(), expectedAnchor) != 1 {
		return false, 0, ErrAnchorMismatch
	}

	return required, epoch, nil
}

// Lock zeroes the unlocked keys and releases the loaded device keys while keeping the session
func (a *Account) Lock() {
	a.lock.Lock()
	defer a.lock.Unlock()

	a.lockGen++
	a.keys.Destroy()
	a.keys = nil
	a.device = nil
	a.pendingDevice = nil
}

// SignOut locks the account and clears the cached session token and wrappers
func (a *Account) SignOut(ctx context.Context) {
	a.lock.Lock()
	a.lockGen++
	a.sessionGen++
	a.keys.Destroy()
	a.keys = nil
	a.device = nil
	a.pendingDevice = nil
	token := a.client.SessionToken()
	a.clearSessionLocked()
	a.lock.Unlock()

	// Best-effort audit log entry using a short-lived copy of the client so local state is already cleared
	if token != "" {
		logoutClient, err := api.NewClient(a.server, a.cfg.Transport)
		if err == nil {
			logoutClient.SetSessionToken(token)
			_ = logoutClient.Logout(ctx)
		}
	}
}

// clearSessionLocked clears session state
// Caller must hold a.lock
func (a *Account) clearSessionLocked() {
	a.client.SetSessionToken("")
	a.sessionExpiresAt = time.Time{}
	a.wrappedPrimaryKey = ""
	a.wrappedAnchorKey = ""
	a.credentialEpoch = 0
	a.serverCredentialEpoch = 0
	a.stale = false
	a.needsWrapperRefresh = false
}

// RemoveAccount deletes this device's credential from the server (if still present) and purges local keys, anchor pin, and account state
// If login fails, local state is retained so the caller can retry or explicitly choose RemoveAccountLocal
func (a *Account) RemoveAccount(ctx context.Context) error {
	if a.PendingRemoval() {
		return a.RemoveAccountLocal()
	}

	sessionGen := a.sessionGeneration()
	device, err := a.deviceKeys()
	if err != nil {
		return err
	}

	_, err = a.ensureSession(ctx, device, sessionGen)
	if err != nil {
		return err
	}

	err = a.deleteOwnCredential(ctx, device)
	if err != nil {
		return err
	}

	return a.RemoveAccountLocal()
}

// RemoveAccountLocal purges local session state, device keys, anchor pin, and stored account metadata without contacting the server
func (a *Account) RemoveAccountLocal() error {
	a.stateMu.Lock()
	defer a.stateMu.Unlock()

	a.lock.Lock()
	a.lockGen++
	a.sessionGen++
	a.keys.Destroy()
	a.keys = nil
	a.device = nil
	a.pendingDevice = nil
	a.clearSessionLocked()
	if a.removed {
		a.lock.Unlock()
		return nil
	}
	a.state.PendingRemoval = true
	handles := bytes.Clone(a.state.KeyHandles)
	cleanupSnapshot := cloneAccountState(&a.state)
	a.lock.Unlock()
	defer clear(handles)

	if len(handles) > 0 {
		keyErr := a.cfg.Keys.Delete(handles)
		if keyErr != nil {
			_ = a.cfg.Accounts.Save(a.server, a.userID, &cleanupSnapshot)
			return fmt.Errorf("failed to delete device keys: %w", keyErr)
		}

		a.lock.Lock()
		clear(a.state.KeyHandles)
		a.state.KeyHandles = nil
		cleanupSnapshot = cloneAccountState(&a.state)
		a.lock.Unlock()
	}

	pinErr := a.cfg.Pins.DeletePin(a.server, a.userID)
	if pinErr != nil {
		_ = a.cfg.Accounts.Save(a.server, a.userID, &cleanupSnapshot)
		return fmt.Errorf("failed to delete anchor pin: %w", pinErr)
	}

	acctErr := a.cfg.Accounts.Delete(a.server, a.userID)
	if acctErr != nil {
		return fmt.Errorf("failed to delete account state: %w", acctErr)
	}

	a.lock.Lock()
	a.removed = true
	clear(a.state.KeyHandles)
	a.state.KeyHandles = nil
	a.lock.Unlock()

	return nil
}

func (a *Account) deleteOwnCredential(ctx context.Context, device devicekeys.DeviceKeys) error {
	creds, err := a.client.ListCredentials(ctx)
	if err != nil {
		return err
	}

	ownCredID := a.CredentialID()
	var id string
	for _, c := range creds {
		if c.Type == protocolv2.CredentialTypeDevice && c.CredentialID == ownCredID {
			id = c.ID
			break
		}
	}
	if id == "" {
		return nil
	}

	reauth, _, err := a.confirmWith(ctx, device, api.ReauthActionDeleteCredential)
	if err != nil {
		return err
	}

	err = a.client.DeleteCredential(ctx, id, reauth)
	if api.StatusCode(err) == http.StatusNotFound {
		return nil
	}

	return err
}

// ensureSession reuses a valid session whose wrapper epoch still matches, or runs a fresh device login
func (a *Account) ensureSession(ctx context.Context, device devicekeys.DeviceKeys, sessionGen uint64) (bool, error) {
	a.lock.Lock()
	if a.sessionGen != sessionGen {
		a.lock.Unlock()
		return false, ErrSignedOut
	}

	valid := a.hasFreshSessionLocked() && !a.needsWrapperRefresh
	epoch := a.credentialEpoch
	a.lock.Unlock()

	if valid {
		info, err := a.client.Session(ctx)
		switch {
		case err == nil && info.Authenticated && info.UserID == a.userID && info.CredentialWrappedKeyEpoch > 0 && info.CredentialWrappedKeyEpoch == epoch:
			a.lock.Lock()
			if a.sessionGen != sessionGen {
				a.lock.Unlock()
				return false, ErrSignedOut
			}

			if info.CredentialWrappedKeyEpoch > a.serverCredentialEpoch {
				a.serverCredentialEpoch = info.CredentialWrappedKeyEpoch
			}
			a.stale = isStale(info.CredentialWrappedKeyEpoch, info.WrappedKeyEpoch)
			a.lock.Unlock()

			if info.DisplayName != "" {
				a.saveStateHint(func(st *AccountState) {
					st.DisplayName = info.DisplayName
				})
			}
			return false, nil
		case err != nil && !api.IsUnauthorized(err):
			return false, err
		}
	}

	err := a.login(ctx, device, true, sessionGen)
	if err != nil {
		return false, err
	}

	return true, nil
}

// hasSessionLocked reports whether an unexpired session token and wrappers are cached
// Caller must hold a.lock
func (a *Account) hasSessionLocked() bool {
	return a.client.SessionToken() != "" &&
		a.wrappedPrimaryKey != "" &&
		a.cfg.now().Before(a.sessionExpiresAt)
}

// hasFreshSessionLocked is like hasSessionLocked, but also requires more than sessionRefreshWindow to be left before the token expires
// Caller must hold a.lock
func (a *Account) hasFreshSessionLocked() bool {
	return a.hasSessionLocked() &&
		a.cfg.now().Add(sessionRefreshWindow).Before(a.sessionExpiresAt)
}

func (a *Account) login(ctx context.Context, device devicekeys.DeviceKeys, replaceWrappers bool, sessionGen uint64) error {
	a.loginMu.Lock()
	defer a.loginMu.Unlock()

	a.lock.Lock()
	if a.sessionGen != sessionGen {
		a.lock.Unlock()
		return ErrSignedOut
	}

	credID := a.state.CredentialID
	a.lock.Unlock()

	begin, err := a.client.DeviceLoginBegin(ctx, a.userID, credID)
	if err != nil {
		return err
	}

	sigs, err := cryptocore.SignDeviceLogin(device, a.userID, credID, begin.Challenge)
	if err != nil {
		return err
	}

	res, err := a.client.DeviceLoginFinish(ctx, &protocolv2.DeviceLoginFinishRequest{
		ChallengeID:      begin.ChallengeID,
		CredentialID:     credID,
		SignatureEs384:   sigs.ES384,
		SignatureMldsa87: sigs.MLDSA87,
	})
	if api.IsUnauthorized(err) {
		return fmt.Errorf("%w: %w", ErrDeviceLoginFailed, err)
	} else if err != nil {
		return err
	}

	if !res.Authenticated || res.SessionToken == "" || res.UserID != a.userID {
		return errors.New("invalid device login response")
	}

	if res.WrappedPrimaryKey == "" || res.WrappedAnchorKey == "" {
		return errors.New("device login response is missing wrapped keys")
	}

	required, err := cryptocore.PasswordRequired(res.WrappedPrimaryKey)
	if err != nil {
		return fmt.Errorf("invalid wrapped primary key in login response: %w", err)
	}

	a.lock.Lock()
	if a.sessionGen != sessionGen {
		a.lock.Unlock()
		return ErrSignedOut
	}

	a.client.SetSessionToken(res.SessionToken)
	a.sessionExpiresAt = time.Unix(res.SessionExpiresAt, 0)
	// Never overwrite verified wrappers while unlocked, so a server returning 401 mid-session cannot swap in unverified wrappers
	if replaceWrappers || a.keys == nil {
		a.wrappedPrimaryKey = res.WrappedPrimaryKey
		a.wrappedAnchorKey = res.WrappedAnchorKey
		a.credentialEpoch = res.CredentialWrappedKeyEpoch
		a.serverCredentialEpoch = res.CredentialWrappedKeyEpoch
		a.stale = res.WrappedKeyStale
		a.needsWrapperRefresh = false
	} else {
		if res.CredentialWrappedKeyEpoch > a.serverCredentialEpoch {
			a.serverCredentialEpoch = res.CredentialWrappedKeyEpoch
		}
		if res.CredentialWrappedKeyEpoch != a.credentialEpoch {
			a.needsWrapperRefresh = true
		}
	}

	unlocked := a.keys != nil
	a.lock.Unlock()

	if !unlocked || replaceWrappers {
		a.saveStateHint(func(st *AccountState) {
			r := required
			st.PasswordRequired = &r
		})
	}

	return nil
}

func isStale(credentialEpoch int64, userEpoch int64) bool {
	return credentialEpoch > 0 && credentialEpoch < userEpoch
}

// withSession runs call with a valid session, re-authenticating once with loaded device keys on expiry or 401
// With device keys loaded, it also renews a token that expires within sessionRefreshWindow before running call
func (a *Account) withSession(ctx context.Context, call func() error) error {
	a.lock.Lock()
	valid := a.hasSessionLocked()
	fresh := a.hasFreshSessionLocked()
	priorToken := a.client.SessionToken()
	device := a.device
	sessionGen := a.sessionGen
	a.lock.Unlock()

	// While locked there are no device keys to log in with, so the cached token is used until it expires
	switch {
	case !fresh && device != nil:
		err := a.reloginIfNeeded(ctx, device, priorToken, sessionGen)
		if err != nil {
			return err
		}
		priorToken = a.client.SessionToken()
	case !valid:
		return ErrSignedOut
	}

	err := call()
	if !api.IsUnauthorized(err) {
		return err
	}

	a.lock.Lock()
	if a.sessionGen != sessionGen {
		a.lock.Unlock()
		return fmt.Errorf("%w: %w", ErrSignedOut, err)
	}

	device = a.device
	if device == nil {
		a.clearSessionLocked()
		a.lock.Unlock()
		return fmt.Errorf("%w: %w", ErrSignedOut, err)
	}
	a.lock.Unlock()

	rErr := a.reloginIfNeeded(ctx, device, priorToken, sessionGen)
	if rErr != nil {
		return rErr
	}

	return call()
}

// withSessionNoRelogin runs call using the cached session without triggering device-key re-authentication on expiry or 401
// If a foreground operation has already replaced the session token, it retries with the newer token rather than clearing it
func (a *Account) withSessionNoRelogin(call func(token string) error) error {
	a.lock.Lock()
	valid := a.hasSessionLocked()
	token := a.client.SessionToken()
	sessionGen := a.sessionGen
	a.lock.Unlock()

	if !valid || token == "" {
		return ErrSignedOut
	}

	for {
		err := call(token)
		if !api.IsUnauthorized(err) {
			return err
		}

		a.lock.Lock()
		if a.sessionGen != sessionGen {
			a.lock.Unlock()
			return fmt.Errorf("%w: %w", ErrSignedOut, err)
		}
		curToken := a.client.SessionToken()
		if !a.hasSessionLocked() || curToken == "" || curToken == token {
			if curToken == token {
				a.clearSessionLocked()
			}
			a.lock.Unlock()
			return fmt.Errorf("%w: %w", ErrSignedOut, err)
		}
		token = curToken
		a.lock.Unlock()
	}
}

func (a *Account) reloginIfNeeded(ctx context.Context, device devicekeys.DeviceKeys, failedToken string, sessionGen uint64) error {
	a.loginMu.Lock()
	a.lock.Lock()
	curToken := a.client.SessionToken()
	stillValid := a.hasFreshSessionLocked()
	sameSession := a.sessionGen == sessionGen
	a.lock.Unlock()
	a.loginMu.Unlock()

	if !sameSession {
		return ErrSignedOut
	}

	if stillValid && curToken != "" && curToken != failedToken {
		return nil
	}

	return a.login(ctx, device, false, sessionGen)
}

// withKeys invokes fn under a.lock so Lock cannot zero the keys concurrently
// fn must not perform network I/O
func (a *Account) withKeys(fn func(keys *cryptocore.UnlockedKeys) error) error {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.keys == nil {
		return ErrLocked
	}

	return fn(a.keys)
}

func (a *Account) deviceKeys() (devicekeys.DeviceKeys, error) {
	a.lock.Lock()
	if a.removed || a.state.PendingRemoval {
		a.lock.Unlock()
		return nil, ErrNoAccount
	}
	device := a.device
	if device == nil {
		device = a.pendingDevice
	}
	handles := bytes.Clone(a.state.KeyHandles)
	a.lock.Unlock()
	defer clear(handles)

	if device != nil {
		return device, nil
	}

	device, err := a.cfg.Keys.Load(handles)
	if err != nil {
		return nil, fmt.Errorf("failed to load device keys: %w", err)
	}

	return device, nil
}

// checkKeys verifies the anchor pin, server public key bundle, and (after pairing) this device's stored attestation
func (a *Account) checkKeys(ctx context.Context, keys *cryptocore.UnlockedKeys, device devicekeys.DeviceKeys, checkOwnAttestation bool) error {
	pin, err := a.cfg.Pins.GetPin(a.server, a.userID)
	if err != nil {
		return fmt.Errorf("failed to read pinned anchor fingerprint: %w", err)
	}
	if pin == "" {
		return ErrNotPinned
	}
	pin, err = clientcore.NormalizeAnchorFingerprint(pin)
	if err != nil {
		return fmt.Errorf("invalid pinned anchor fingerprint: %w", err)
	}

	fingerprint, err := keys.Anchor.Fingerprint()
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare([]byte(pin), []byte(fingerprint)) != 1 {
		return ErrAnchorMismatch
	}

	bundle, err := a.pubkeyBundle(ctx, keys)
	if err != nil {
		return err
	}

	problems, err := storedKeyMismatches(bundle, a.userID, keys)
	if err != nil {
		return err
	}
	if checkOwnAttestation {
		ownErr := a.verifyOwnDeviceAttestation(ctx, keys.Anchor, device)
		if ownErr != nil {
			problems = append(problems, "device credential attestation")
		}
	}
	if len(problems) > 0 {
		return &StoredKeysError{Problems: problems}
	}

	return nil
}

func (a *Account) verifyOwnDeviceAttestation(ctx context.Context, anchor *cryptocore.Anchor, device devicekeys.DeviceKeys) error {
	ownPub, err := device.PublicKeys()
	if err != nil {
		return err
	}
	creds, err := a.client.ListCredentials(ctx)
	if err != nil {
		return err
	}

	a.lock.Lock()
	credID := a.state.CredentialID
	a.lock.Unlock()

	for i := range creds {
		c := &creds[i]
		if c.Type == protocolv2.CredentialTypeDevice && c.CredentialID == credID {
			if c.PublicKeys == nil || c.PublicKeys.Hash() != ownPub.Hash() {
				return errors.New("stored device public keys do not match local device keys")
			}
			return verifyDeviceAttestation(anchor, a.userID, c)
		}
	}

	return errors.New("stored device credential not found")
}

// pubkeyBundle fetches the server's public key bundle, publishing v3 signatures once when migrating a pre-v3 account
func (a *Account) pubkeyBundle(ctx context.Context, keys *cryptocore.UnlockedKeys) (*api.PubkeyBundle, error) {
	bundle, err := a.client.PubkeyBundle(ctx)
	switch {
	case api.StatusCode(err) == http.StatusConflict:
		// Pre-v3 account with no request key published yet
	case err != nil:
		return nil, err
	case bundle.PubkeyBundleVersion >= protocolv2.PubkeyBundleVersion:
		return bundle, nil
	}

	requestKey, err := cryptocore.RequestEncPublicKey(keys.PrimaryKey, a.userID)
	if err != nil {
		return nil, err
	}

	payload, err := keys.Anchor.PubkeyBundle(a.userID, requestKey)
	if err != nil {
		return nil, err
	}

	sig, err := keys.Anchor.SignPubkeyBundle(payload)
	if err != nil {
		return nil, err
	}

	err = a.client.SetPubkeyBundle(ctx, &api.SetPubkeyBundleRequest{
		RequestEncAlg:                protocolv2.TransportAlg,
		RequestEncPubkey:             requestKey,
		PubkeyBundleSignatureEs384:   sig.ES384,
		PubkeyBundleSignatureMldsa87: sig.MLDSA87,
		PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
	})
	if err != nil {
		return nil, fmt.Errorf("failed to publish pubkey bundle: %w", err)
	}

	return a.client.PubkeyBundle(ctx)
}

func storedKeyMismatches(bundle *api.PubkeyBundle, userID string, keys *cryptocore.UnlockedKeys) ([]string, error) {
	var problems []string

	if bundle.UserID != userID {
		problems = append(problems, "user ID")
	}

	// Compare canonical wire strings directly because the CLI verifies bundle signatures over them
	jwk, err := keys.Anchor.ES384PublicJWK()
	if err != nil {
		return nil, err
	}
	if bundle.AnchorEs384PublicKey != jwk.CanonicalBody() {
		problems = append(problems, "anchor ES384 public key")
	}
	if bundle.AnchorMldsa87PublicKey != base64.RawURLEncoding.EncodeToString(keys.Anchor.MLDSA87PublicKey()) {
		problems = append(problems, "anchor ML-DSA-87 public key")
	}

	requestKey, err := cryptocore.RequestEncPublicKey(keys.PrimaryKey, userID)
	if err != nil {
		return nil, err
	}
	if bundle.RequestEncAlg != protocolv2.TransportAlg || bundle.RequestEncPubkey != requestKey {
		problems = append(problems, "request public key")
	}

	if !bundleSignatureValid(bundle, keys.Anchor) {
		problems = append(problems, "public key bundle signature")
	}

	return problems, nil
}

func bundleSignatureValid(bundle *api.PubkeyBundle, anchor *cryptocore.Anchor) bool {
	if bundle.PubkeyBundleVersion != protocolv2.PubkeyBundleVersion {
		return false
	}

	jwk, err := protocolv2.ParseECP384PublicJWKCanonicalBody(bundle.AnchorEs384PublicKey)
	if err != nil {
		return false
	}

	sigEs, sigMl, err := clientcore.DecodeHybridSignatures(bundle.PubkeyBundleSignatureEs384, bundle.PubkeyBundleSignatureMldsa87)
	if err != nil {
		return false
	}

	err = protocolv2.VerifyHybridBundle(anchor.ES384PublicKey(), anchor.MLDSA87PublicKey(), &protocolv2.PubkeyBundlePayload{
		UserID:                 bundle.UserID,
		RequestEncAlg:          bundle.RequestEncAlg,
		RequestEncPubkey:       bundle.RequestEncPubkey,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: bundle.AnchorMldsa87PublicKey,
		V:                      protocolv2.PubkeyBundleVersion,
	}, sigEs, sigMl)

	return err == nil
}

func (a *Account) confirm(ctx context.Context, action string) (*api.Reauth, string, error) {
	device, err := a.deviceKeys()
	if err != nil {
		return nil, "", err
	}

	return a.confirmWith(ctx, device, action)
}

func (a *Account) confirmWith(ctx context.Context, device devicekeys.DeviceKeys, action string) (*api.Reauth, string, error) {
	challenge, err := a.client.ReauthBegin(ctx, action)
	if err != nil {
		return nil, "", err
	}

	if len(challenge.Options) > 0 && strings.TrimSpace(string(challenge.Options)) != "null" {
		return nil, "", errors.New("server requested WebAuthn confirmation on a device session")
	}

	sigs, err := cryptocore.SignDeviceReauth(device, a.userID, a.CredentialID(), action, challenge.Challenge)
	if err != nil {
		return nil, "", err
	}

	return &api.Reauth{
		ChallengeID:      challenge.ChallengeID,
		SignatureEs384:   sigs.ES384,
		SignatureMldsa87: sigs.MLDSA87,
	}, challenge.Challenge, nil
}

// Info returns the account's session and settings metadata
func (a *Account) Info(ctx context.Context) (*api.SessionInfo, error) {
	sessionGen := a.sessionGeneration()
	var info *api.SessionInfo
	err := a.withSession(ctx, func() error {
		var rErr error
		info, rErr = a.client.Session(ctx)
		return rErr
	})
	if err != nil {
		return nil, err
	}

	a.lock.Lock()
	if a.sessionGen == sessionGen && info.Authenticated && info.UserID == a.userID {
		if info.CredentialWrappedKeyEpoch > a.serverCredentialEpoch {
			a.serverCredentialEpoch = info.CredentialWrappedKeyEpoch
		}
		if a.credentialEpoch > 0 {
			if info.CredentialWrappedKeyEpoch != a.credentialEpoch {
				a.needsWrapperRefresh = true
			}
			a.stale = isStale(a.credentialEpoch, info.WrappedKeyEpoch)
		}
	}
	a.lock.Unlock()

	if info.DisplayName != "" {
		a.saveStateHint(func(st *AccountState) {
			st.DisplayName = info.DisplayName
		})
	}

	return info, nil
}
