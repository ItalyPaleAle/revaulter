package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const testUserID = "user-1"

var testArgon2idCost = cryptocore.Argon2idCost{M: 8, T: 1, P: 1}

type fakeServer struct {
	t          *testing.T
	srv        *httptest.Server
	bundle     api.PubkeyBundle
	wrapped    *cryptocore.WrappedKeys
	signingKey *api.SigningKeyDetail

	lock    sync.Mutex
	tokens  map[string]bool
	logins  int
	counter int

	// Lifetime and clock for issued session tokens
	// Default to 5 minutes and time.Now
	sessionTTL time.Duration
	now        func() time.Time
}

func newFakeAccount(t *testing.T, password string) (*fakeServer, *Account) {
	return newFakeAccountWithTransport(t, password, nil)
}

func newFakeAccountWithTransport(t *testing.T, password string, wrap func(api.Transport) api.Transport) (*fakeServer, *Account) {
	t.Helper()

	primaryKey, err := cryptocore.GeneratePrimaryKey()
	require.NoError(t, err)
	anchor, err := cryptocore.GenerateAnchor()
	require.NoError(t, err)
	fingerprint, err := anchor.Fingerprint()
	require.NoError(t, err)

	keys, handles, err := devicekeys.SoftwareFactory{}.Create()
	require.NoError(t, err)
	public, err := keys.PublicKeys()
	require.NoError(t, err)
	credentialID, err := cryptocore.NewDeviceCredentialID()
	require.NoError(t, err)
	wrapped, err := cryptocore.WrapForDevice(primaryKey, anchor, testUserID, credentialID, public, password, testArgon2idCost)
	require.NoError(t, err)

	requestKey, err := cryptocore.RequestEncPublicKey(primaryKey, testUserID)
	require.NoError(t, err)
	payload, err := anchor.PubkeyBundle(testUserID, requestKey)
	require.NoError(t, err)
	sig, err := anchor.SignPubkeyBundle(payload)
	require.NoError(t, err)
	jwk, err := anchor.ES384PublicJWK()
	require.NoError(t, err)

	f := &fakeServer{
		t: t,
		bundle: api.PubkeyBundle{
			UserID:                       testUserID,
			RequestEncAlg:                protocolv2.TransportAlg,
			RequestEncPubkey:             requestKey,
			AnchorEs384PublicKey:         jwk.CanonicalBody(),
			AnchorMldsa87PublicKey:       base64.RawURLEncoding.EncodeToString(anchor.MLDSA87PublicKey()),
			PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
			PubkeyBundleSignatureEs384:   sig.ES384,
			PubkeyBundleSignatureMldsa87: sig.MLDSA87,
		},
		wrapped: wrapped,
		tokens:  make(map[string]bool),
	}
	f.srv = httptest.NewServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.srv.Close)

	var transport api.Transport = api.NewHTTPTransport(f.srv.Client())
	if wrap != nil {
		transport = wrap(transport)
	}

	cfg := Config{
		Transport:    transport,
		Keys:         devicekeys.SoftwareFactory{},
		Pins:         NewMemoryPinStore(),
		Accounts:     NewMemoryAccountStore(),
		Argon2idCost: testArgon2idCost,
	}
	err = cfg.Pins.SetPin(f.srv.URL, testUserID, fingerprint)
	require.NoError(t, err)
	err = cfg.Accounts.Save(f.srv.URL, testUserID, &AccountState{CredentialID: credentialID, KeyHandles: handles, AttestationVerified: true})
	require.NoError(t, err)

	account, err := Open(cfg, f.srv.URL, testUserID)
	require.NoError(t, err)
	return f, account
}

func (f *fakeServer) handle(w http.ResponseWriter, r *http.Request) {
	writeJSON := func(status int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(v)
	}

	f.lock.Lock()
	defer f.lock.Unlock()

	switch r.URL.Path {
	case "/v2/auth/device/login/begin":
		writeJSON(http.StatusOK, protocolv2.DeviceLoginBeginResponse{ChallengeID: "challenge-id", Challenge: "challenge", ExpiresAt: time.Now().Add(time.Minute).Unix()})
		return
	case "/v2/auth/device/login/finish":
		f.logins++
		f.counter++
		token := fmt.Sprintf("token-%d", f.counter)
		f.tokens[token] = true
		now := time.Now
		if f.now != nil {
			now = f.now
		}
		ttl := 5 * time.Minute
		if f.sessionTTL > 0 {
			ttl = f.sessionTTL
		}
		writeJSON(http.StatusOK, protocolv2.DeviceLoginFinishResponse{
			Authenticated:             true,
			SessionToken:              token,
			SessionExpiresAt:          now().Add(ttl).Unix(),
			UserID:                    testUserID,
			WrappedPrimaryKey:         f.wrapped.WrappedPrimaryKey,
			WrappedAnchorKey:          f.wrapped.WrappedAnchorKey,
			CredentialWrappedKeyEpoch: 1,
		})
		return
	}

	token, _ := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !f.tokens[token] {
		writeJSON(http.StatusUnauthorized, map[string]string{"error": "User session is invalid or expired"})
		return
	}

	switch r.URL.Path {
	case "/v2/auth/session":
		writeJSON(http.StatusOK, api.SessionInfo{Authenticated: true, UserID: testUserID, WrappedKeyEpoch: 1, CredentialWrappedKeyEpoch: 1})
	case "/v2/auth/pubkey-bundle":
		writeJSON(http.StatusOK, f.bundle)
	case "/v2/api/list":
		if strings.HasPrefix(r.Header.Get("Accept"), "application/x-ndjson") {
			w.Header().Set("Content-Type", "application/x-ndjson")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"state":"stream-item","status":"pending","operation":"encrypt","keyLabel":"k1","algorithm":"A256GCM"}` + "\n"))
			return
		}
		writeJSON(http.StatusOK, []cryptocore.RequestSummary{})
	case "/v2/auth/pairing/create":
		writeJSON(http.StatusOK, protocolv2.PairingCreateResponse{
			SessionID: base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.PairingSessionIDSize)),
			ExpiresAt: time.Now().Add(5 * time.Minute).Unix(),
		})
	default:
		if strings.HasPrefix(r.URL.Path, "/v2/api/signing-keys/") && r.Method == http.MethodGet && f.signingKey != nil {
			writeJSON(http.StatusOK, f.signingKey)
			return
		}
		writeJSON(http.StatusNotFound, map[string]string{"error": "not found"})
	}
}

func (f *fakeServer) endSessions() {
	f.lock.Lock()
	clear(f.tokens)
	f.lock.Unlock()
}

func (f *fakeServer) loginCount() int {
	f.lock.Lock()
	defer f.lock.Unlock()
	return f.logins
}

func TestAccountSessionEndedByServer(t *testing.T) {
	t.Run("re-authenticates and retries when unlocked", func(t *testing.T) {
		f, account := newFakeAccount(t, "")
		_, err := account.Unlock(t.Context(), "")
		require.NoError(t, err)
		require.Equal(t, 1, f.loginCount())

		f.endSessions()
		list, err := account.ListRequests(t.Context())
		require.NoError(t, err)
		assert.Empty(t, list)
		assert.Equal(t, 2, f.loginCount())
	})

	t.Run("fails and clears session when locked", func(t *testing.T) {
		f, account := newFakeAccount(t, "")
		_, err := account.Unlock(t.Context(), "")
		require.NoError(t, err)
		account.Lock()

		f.endSessions()
		_, err = account.ListRequests(t.Context())
		require.ErrorIs(t, err, ErrSignedOut)
		assert.True(t, api.IsUnauthorized(err))
		assert.Equal(t, 1, f.loginCount())

		_, known := account.PasswordRequired()
		assert.False(t, known)
		_, err = account.ListRequests(t.Context())
		require.ErrorIs(t, err, ErrSignedOut)
	})

	t.Run("re-authenticates on unlock after session ends", func(t *testing.T) {
		f, account := newFakeAccount(t, "")
		_, err := account.Unlock(t.Context(), "")
		require.NoError(t, err)
		account.Lock()

		f.endSessions()
		res, err := account.Unlock(t.Context(), "")
		require.NoError(t, err)
		assert.True(t, res.LoggedIn)
		assert.Equal(t, 2, f.loginCount())
	})
}

type testClock struct {
	lock sync.Mutex
	now  time.Time
}

func (c *testClock) Now() time.Time {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.lock.Lock()
	c.now = c.now.Add(d)
	c.lock.Unlock()
}

func TestAccountShortSession(t *testing.T) {
	f, account := newFakeAccount(t, "")

	// Use the shortest sessionTimeout the server accepts, starting on a whole second because the server reports expiry in Unix seconds
	clock := &testClock{now: time.Unix(time.Now().Unix(), 0)}
	account.cfg.Now = clock.Now
	f.lock.Lock()
	f.now = clock.Now
	f.sessionTTL = time.Minute
	f.lock.Unlock()

	watch := func() ([]string, error) {
		var seen []string
		err := account.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
			seen = append(seen, item.State)
			return nil
		})
		return seen, err
	}

	_, err := account.Unlock(t.Context(), "")
	require.NoError(t, err)
	require.Equal(t, 1, f.loginCount())
	assert.True(t, account.HasSession())

	// Before the refresh window, foreground calls reuse the token
	clock.Advance(20 * time.Second)
	_, err = account.ListRequests(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, f.loginCount())

	// Within 30s of expiry, the token is still usable for watching without logging in again
	clock.Advance(20 * time.Second)
	assert.True(t, account.HasSession())
	seen, err := watch()
	require.NoError(t, err)
	assert.Equal(t, []string{"stream-item"}, seen)
	assert.Equal(t, 1, f.loginCount())

	// A foreground call with device keys loaded renews the token before it expires
	_, err = account.ListRequests(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, f.loginCount())

	// While locked, the renewed token is still used, without logging in again, until it expires
	account.Lock()
	clock.Advance(45 * time.Second)
	assert.True(t, account.HasSession())
	_, err = account.ListRequests(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, f.loginCount())

	// Once the token has expired, watching and foreground calls report sign-out
	clock.Advance(15 * time.Second)
	assert.False(t, account.HasSession())
	_, err = watch()
	require.ErrorIs(t, err, ErrSignedOut)
	_, err = account.ListRequests(t.Context())
	require.ErrorIs(t, err, ErrSignedOut)
	assert.Equal(t, 2, f.loginCount())
}

func TestAccountUnlockPassword(t *testing.T) {
	f, account := newFakeAccount(t, "secret")

	_, err := account.Unlock(t.Context(), "")
	require.ErrorIs(t, err, ErrPasswordRequired)
	_, err = account.Unlock(t.Context(), "wrong")
	require.ErrorIs(t, err, ErrWrongPassword)
	_, err = account.Unlock(t.Context(), "secret")
	require.NoError(t, err)
	assert.Equal(t, 1, f.loginCount())

	account.Lock()
	_, err = account.OpenRequest(t.Context(), &cryptocore.RequestSummary{State: "s1"})
	require.Error(t, err)
	_, err = account.InviteDevice(t.Context())
	require.ErrorIs(t, err, ErrLocked)
}

func TestOpen(t *testing.T) {
	cfg := Config{
		Keys:     devicekeys.SoftwareFactory{},
		Pins:     NewMemoryPinStore(),
		Accounts: NewMemoryAccountStore(),
	}

	_, err := Open(cfg, "https://revaulter.example.com", testUserID)
	require.ErrorIs(t, err, ErrNoAccount)

	_, err = Open(cfg, "http://revaulter.example.com", testUserID)
	require.ErrorContains(t, err, "invalid server address")

	incomplete := cfg
	incomplete.Keys = nil
	_, err = Open(incomplete, "https://revaulter.example.com", testUserID)
	require.ErrorContains(t, err, "key factory")
}

func TestJoinInvalidPayload(t *testing.T) {
	cfg := Config{
		Keys:     devicekeys.SoftwareFactory{},
		Pins:     NewMemoryPinStore(),
		Accounts: NewMemoryAccountStore(),
	}

	_, err := Join(t.Context(), cfg, "revaulter-pair:not-a-payload", "Alice's iPhone")
	require.ErrorContains(t, err, "invalid pairing payload")
}

func TestStores(t *testing.T) {
	t.Run("memory account store", func(t *testing.T) {
		store := NewMemoryAccountStore()
		state, err := store.Load("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Nil(t, state)

		handles := []byte{1, 2, 3}
		err = store.Save("https://a.example.com", "u1", &AccountState{CredentialID: "c1", KeyHandles: handles})
		require.NoError(t, err)

		// Verify KeyHandles are cloned on save and load
		handles[0] = 9
		state, err = store.Load("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Equal(t, []byte{1, 2, 3}, state.KeyHandles)

		state, err = store.Load("https://b.example.com", "u1")
		require.NoError(t, err)
		assert.Nil(t, state)

		err = store.Delete("https://a.example.com", "u1")
		require.NoError(t, err)
		state, err = store.Load("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Nil(t, state)
	})

	fingerprint := strings.Repeat("ab", 32)
	t.Run("memory pin store", func(t *testing.T) {
		store := NewMemoryPinStore()
		err := store.SetPin("https://a.example.com", "u1", strings.ToUpper(fingerprint))
		require.NoError(t, err)
		pin, err := store.GetPin("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Equal(t, fingerprint, pin)

		err = store.SetPin("https://a.example.com", "u1", "not a fingerprint")
		require.Error(t, err)
	})

	t.Run("trust store pin store", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trust.json")
		store, err := NewTrustStorePinStore(path)
		require.NoError(t, err)

		pin, err := store.GetPin("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Empty(t, pin)

		err = store.SetPin("https://a.example.com", "u1", fingerprint)
		require.NoError(t, err)

		other, err := NewTrustStorePinStore(path)
		require.NoError(t, err)
		pin, err = other.GetPin("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Equal(t, fingerprint, pin)

		err = store.SetPin("https://a.example.com", "u1", strings.Repeat("cd", 32))
		require.NoError(t, err)
		pin, err = other.GetPin("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Equal(t, strings.Repeat("cd", 32), pin)

		err = store.DeletePin("https://a.example.com/", "u1")
		require.NoError(t, err)
		pin, err = other.GetPin("https://a.example.com", "u1")
		require.NoError(t, err)
		assert.Empty(t, pin)
	})
}

func TestUntrustedServerReloginCannotStripPairingPassword(t *testing.T) {
	f, account := newFakeAccount(t, "correct-password")
	_, err := account.Unlock(t.Context(), "correct-password")
	require.NoError(t, err)

	// Simulate a malicious server expiring the session and returning a passwordless dummy wrapper on 401 re-login
	dummyPrimary, err := cryptocore.GeneratePrimaryKey()
	require.NoError(t, err)
	dummyAnchor, err := cryptocore.GenerateAnchor()
	require.NoError(t, err)
	device, err := account.deviceKeys()
	require.NoError(t, err)
	pub, err := device.PublicKeys()
	require.NoError(t, err)
	dummyWrapped, err := cryptocore.WrapForDevice(dummyPrimary, dummyAnchor, testUserID, account.CredentialID(), pub, "", testArgon2idCost)
	require.NoError(t, err)

	f.lock.Lock()
	f.wrapped = dummyWrapped
	f.lock.Unlock()
	f.endSessions()

	invite, err := account.InviteDevice(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 2, f.loginCount())

	// Verified wrappers from unlock were preserved, so empty or wrong passwords are still rejected
	req, known := account.PasswordRequired()
	assert.True(t, known)
	assert.True(t, req)
	_, err = invite.Confirm(t.Context(), "", "")
	require.ErrorIs(t, err, ErrPasswordRequired)
	_, err = invite.Confirm(t.Context(), "wrong-password", "")
	require.ErrorIs(t, err, ErrWrongPassword)
}

func TestSetSigningKeyPublishedRejectsSubstitutedMetadata(t *testing.T) {
	f, account := newFakeAccount(t, "")
	_, err := account.Unlock(t.Context(), "")
	require.NoError(t, err)

	// Server claims key ID "benign-id" has label "prod-release" so the client signs a proof for "prod-release"
	f.lock.Lock()
	f.signingKey = &api.SigningKeyDetail{
		ID:        "benign-id",
		KeyLabel:  "prod-release",
		Algorithm: protocolv2.SigningAlgEd25519,
		HasProof:  false,
		JWK:       json.RawMessage(`{"kty":"OKP","crv":"Ed25519","x":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"}`),
		PEM:       "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n-----END PUBLIC KEY-----\n",
	}
	f.lock.Unlock()

	_, err = account.SetSigningKeyPublished(t.Context(), "benign-id", true)
	require.ErrorContains(t, err, "does not match")
}

type failOnceDeviceKeys struct {
	devicekeys.DeviceKeys

	failECDH bool
}

func (d *failOnceDeviceKeys) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	if d.failECDH {
		return nil, assert.AnError
	}
	return d.DeviceKeys.ECDHP384(ephemeralPublicKey)
}

func TestUnlockDropsExpiredPendingDeviceOnHardwareFailure(t *testing.T) {
	_, account := newFakeAccount(t, "secret")

	// First call fetches wrappers and caches pendingDevice on ErrPasswordRequired
	_, err := account.Unlock(t.Context(), "")
	require.ErrorIs(t, err, ErrPasswordRequired)

	// Simulate an expired LAContext on pendingDevice failing ECDH
	account.lock.Lock()
	account.pendingDevice = &failOnceDeviceKeys{DeviceKeys: account.pendingDevice, failECDH: true}
	account.lock.Unlock()

	_, err = account.Unlock(t.Context(), "secret")
	require.Error(t, err)
	require.NotErrorIs(t, err, ErrWrongPassword)

	// Next retry reloads fresh device keys via Keys.Load instead of staying stuck on the failed pendingDevice
	_, err = account.Unlock(t.Context(), "secret")
	require.NoError(t, err)
}

type pausedStreamTransport struct {
	api.Transport

	pauseToken string
	arrived    chan struct{}
	resume     chan struct{}
	once       sync.Once
}

func (p *pausedStreamTransport) Stream(ctx context.Context, req *api.Request, onLine api.LineHandler) (*api.Response, error) {
	if req.Header.Get("Authorization") == "Bearer "+p.pauseToken {
		p.once.Do(func() {
			close(p.arrived)
		})
		select {
		case <-p.resume:
		case <-ctx.Done():
			return nil, context.Cause(ctx)
		}
	}

	return p.Transport.Stream(ctx, req, onLine)
}

func TestWatchRequestsDelayedUnauthorizedPreservesReplacedSession(t *testing.T) {
	t.Run("foreground refresh replaces session before watch 401 arrives", func(t *testing.T) {
		var paused *pausedStreamTransport
		f, account := newFakeAccountWithTransport(t, "secret", func(inner api.Transport) api.Transport {
			paused = &pausedStreamTransport{
				Transport:  inner,
				pauseToken: "token-1",
				arrived:    make(chan struct{}),
				resume:     make(chan struct{}),
			}
			return paused
		})
		_, err := account.Unlock(t.Context(), "secret")
		require.NoError(t, err)
		require.Equal(t, 1, f.loginCount())

		var seen []string
		watchDone := make(chan error, 1)
		go func() {
			watchDone <- account.WatchRequests(t.Context(), func(item *cryptocore.RequestSummary) error {
				seen = append(seen, item.State)
				return nil
			})
		}()

		<-paused.arrived

		// Expire token-1 and run a foreground operation so the session rotates to token-2
		f.endSessions()
		list, err := account.ListRequests(t.Context())
		require.NoError(t, err)
		assert.Empty(t, list)
		require.Equal(t, 2, f.loginCount())

		// Release the old watch attempt; it sees 401 for token-1, preserves token-2, and reconnects on token-2
		close(paused.resume)
		err = <-watchDone
		require.NoError(t, err)
		assert.Equal(t, []string{"stream-item"}, seen)
		assert.True(t, account.HasSession())
		req, known := account.PasswordRequired()
		assert.True(t, known)
		assert.True(t, req)
		assert.Equal(t, 2, f.loginCount())
	})

	t.Run("delayed watch 401 across sign-out and re-login does not clear new session", func(t *testing.T) {
		var paused *pausedStreamTransport
		f, account := newFakeAccountWithTransport(t, "", func(inner api.Transport) api.Transport {
			paused = &pausedStreamTransport{
				Transport:  inner,
				pauseToken: "token-1",
				arrived:    make(chan struct{}),
				resume:     make(chan struct{}),
			}
			return paused
		})
		_, err := account.Unlock(t.Context(), "")
		require.NoError(t, err)

		watchDone := make(chan error, 1)
		go func() {
			watchDone <- account.WatchRequests(t.Context(), func(_ *cryptocore.RequestSummary) error {
				return nil
			})
		}()

		<-paused.arrived

		f.endSessions()
		account.SignOut(t.Context())
		_, err = account.Unlock(t.Context(), "")
		require.NoError(t, err)
		assert.True(t, account.HasSession())

		close(paused.resume)
		err = <-watchDone
		require.ErrorIs(t, err, ErrSignedOut)
		assert.True(t, account.HasSession())
	})
}

type trackingKeyFactory struct {
	mu      sync.Mutex
	failErr error
	deleted [][]byte
	loads   map[string]bool
}

func newTrackingKeyFactory() *trackingKeyFactory {
	return &trackingKeyFactory{
		loads: make(map[string]bool),
	}
}

func (f *trackingKeyFactory) Create() (devicekeys.DeviceKeys, []byte, error) {
	keys, handles, err := devicekeys.SoftwareFactory{}.Create()
	if err != nil {
		return nil, nil, err
	}
	f.mu.Lock()
	f.loads[string(handles)] = true
	f.mu.Unlock()
	return keys, handles, nil
}

func (f *trackingKeyFactory) Load(handles []byte) (devicekeys.DeviceKeys, error) {
	f.mu.Lock()
	alive := f.loads[string(handles)]
	f.mu.Unlock()
	if !alive {
		return nil, errors.New("device keys already deleted")
	}
	return devicekeys.SoftwareFactory{}.Load(handles)
}

func (f *trackingKeyFactory) Delete(handles []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.failErr != nil {
		err := f.failErr
		f.failErr = nil
		return err
	}
	if !f.loads[string(handles)] {
		return errors.New("unknown or zeroed key handles")
	}
	delete(f.loads, string(handles))
	f.deleted = append(f.deleted, bytes.Clone(handles))
	return nil
}

func (f *trackingKeyFactory) deletedCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()

	return len(f.deleted)
}

type blockingAccountStore struct {
	AccountStore

	mu          sync.Mutex
	blockNext   bool
	saveArrived chan struct{}
	saveResume  chan struct{}
}

func (s *blockingAccountStore) Save(server string, userID string, state *AccountState) error {
	s.mu.Lock()
	block := s.blockNext
	if block {
		s.blockNext = false
	}
	s.mu.Unlock()

	if block {
		close(s.saveArrived)
		<-s.saveResume
	}

	return s.AccountStore.Save(server, userID, state)
}

func TestRemoveAccountLocalRetainsCleanupUntilKeysDeleted(t *testing.T) {
	f, baseAccount := newFakeAccount(t, "")
	keyFactory := newTrackingKeyFactory()
	keys, handles, err := keyFactory.Create()
	require.NoError(t, err)
	pub, err := keys.PublicKeys()
	require.NoError(t, err)

	primaryKey, err := cryptocore.GeneratePrimaryKey()
	require.NoError(t, err)
	anchor, err := cryptocore.GenerateAnchor()
	require.NoError(t, err)
	fp, err := anchor.Fingerprint()
	require.NoError(t, err)
	credID, err := cryptocore.NewDeviceCredentialID()
	require.NoError(t, err)
	wrapped, err := cryptocore.WrapForDevice(primaryKey, anchor, testUserID, credID, pub, "", testArgon2idCost)
	require.NoError(t, err)
	reqKey, err := cryptocore.RequestEncPublicKey(primaryKey, testUserID)
	require.NoError(t, err)
	bundlePayload, err := anchor.PubkeyBundle(testUserID, reqKey)
	require.NoError(t, err)
	bundleSig, err := anchor.SignPubkeyBundle(bundlePayload)
	require.NoError(t, err)
	jwk, err := anchor.ES384PublicJWK()
	require.NoError(t, err)

	f.lock.Lock()
	f.wrapped = wrapped
	f.bundle = api.PubkeyBundle{
		UserID:                       testUserID,
		RequestEncAlg:                protocolv2.TransportAlg,
		RequestEncPubkey:             reqKey,
		AnchorEs384PublicKey:         jwk.CanonicalBody(),
		AnchorMldsa87PublicKey:       base64.RawURLEncoding.EncodeToString(anchor.MLDSA87PublicKey()),
		PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
		PubkeyBundleSignatureEs384:   bundleSig.ES384,
		PubkeyBundleSignatureMldsa87: bundleSig.MLDSA87,
	}
	f.lock.Unlock()

	pins := NewMemoryPinStore()
	accounts := NewMemoryAccountStore()
	err = pins.SetPin(baseAccount.Server(), testUserID, fp)
	require.NoError(t, err)
	err = accounts.Save(baseAccount.Server(), testUserID, &AccountState{
		CredentialID:        credID,
		KeyHandles:          handles,
		AttestationVerified: true,
	})
	require.NoError(t, err)

	cfg := Config{
		Transport:    api.NewHTTPTransport(f.srv.Client()),
		Keys:         keyFactory,
		Pins:         pins,
		Accounts:     accounts,
		Argon2idCost: testArgon2idCost,
	}
	acct, err := Open(cfg, f.srv.URL, testUserID)
	require.NoError(t, err)
	_, err = acct.Unlock(t.Context(), "")
	require.NoError(t, err)

	// Inject a transient key-deletion error; handles and cleanup state must remain persisted for retry
	keyFactory.mu.Lock()
	keyFactory.failErr = errors.New("secure enclave busy")
	keyFactory.mu.Unlock()

	err = acct.RemoveAccountLocal()
	require.ErrorContains(t, err, "secure enclave busy")
	assert.True(t, acct.PendingRemoval())
	assert.Equal(t, 0, keyFactory.deletedCount())

	_, err = acct.Unlock(t.Context(), "")
	require.ErrorIs(t, err, ErrNoAccount)

	// Reopening after an app restart retains the intact handles and completes cleanup via RemoveAccount or RemoveAccountLocal
	reopened, err := Open(cfg, f.srv.URL, testUserID)
	require.NoError(t, err)
	assert.True(t, reopened.PendingRemoval())

	err = reopened.RemoveAccount(t.Context())
	require.NoError(t, err)
	assert.Equal(t, 1, keyFactory.deletedCount())

	pinAfter, err := pins.GetPin(baseAccount.Server(), testUserID)
	require.NoError(t, err)
	assert.Empty(t, pinAfter)

	_, err = Open(cfg, f.srv.URL, testUserID)
	require.ErrorIs(t, err, ErrNoAccount)
}

func TestRemoveAccountLocalBlocksOverlappingMetadataSave(t *testing.T) {
	f, baseAccount := newFakeAccount(t, "")
	blockingStore := &blockingAccountStore{
		AccountStore: baseAccount.cfg.Accounts,
		blockNext:    true,
		saveArrived:  make(chan struct{}),
		saveResume:   make(chan struct{}),
	}
	cfg := baseAccount.cfg
	cfg.Accounts = blockingStore

	acct, err := Open(cfg, f.srv.URL, testUserID)
	require.NoError(t, err)

	// Unlock triggers saveStateHint (inside login), which blocks inside Accounts.Save while RemoveAccountLocal contends on stateMu
	unlockDone := make(chan error, 1)
	go func() {
		_, uErr := acct.Unlock(t.Context(), "")
		unlockDone <- uErr
	}()

	<-blockingStore.saveArrived

	// Start RemoveAccountLocal while saveStateHint is still writing
	removeDone := make(chan error, 1)
	go func() {
		removeDone <- acct.RemoveAccountLocal()
	}()

	close(blockingStore.saveResume)
	<-unlockDone //nolint:errcheck
	err = <-removeDone
	require.NoError(t, err)

	// A trailing metadata save after removal must be ignored rather than recreating the account
	acct.saveStateHint(func(st *AccountState) {
		st.DisplayName = "Ghost"
	})

	stored, err := blockingStore.Load(baseAccount.Server(), testUserID)
	require.NoError(t, err)
	assert.Nil(t, stored)
}
