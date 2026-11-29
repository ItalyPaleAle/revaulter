package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/client/lib/mobile"
	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/clientlib/mobiletest"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

var testClientLibArgon2idCost = cryptocore.Argon2idCost{M: 8, T: 1, P: 1}

type clientLibTest struct {
	srv       *Server
	transport *countingTransport
	server    string
}

func newClientLibTest(t *testing.T, dbName string) *clientLibTest {
	t.Helper()

	// Raise rate limits because a single test performs many device logins
	prevWrappedKeyRateLimit := wrappedKeyRateLimit
	prevAuthRateLimitRPM := authRateLimitRPM
	wrappedKeyRateLimit = 1000
	authRateLimitRPM = 10_000
	t.Cleanup(func() {
		wrappedKeyRateLimit = prevWrappedKeyRateLimit
		authRateLimitRPM = prevAuthRateLimitRPM
	})

	setTestConfig(t, dbName)
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)

	return &clientLibTest{
		srv:       srv,
		transport: newCountingTransport(api.NewHTTPTransport(clientForListener(srv.appListener))),
		server:    fmt.Sprintf("https://localhost:%d", testServerPort),
	}
}

func (ct *clientLibTest) sessionConfig() session.Config {
	return session.Config{
		Transport:    ct.transport,
		Keys:         devicekeys.SoftwareFactory{},
		Pins:         session.NewMemoryPinStore(),
		Accounts:     session.NewMemoryAccountStore(),
		Argon2idCost: testClientLibArgon2idCost,
	}
}

func (ct *clientLibTest) apiClient(t *testing.T, token string) *api.Client {
	t.Helper()

	client, err := api.NewClient(ct.server, ct.transport)
	require.NoError(t, err)
	client.SetSessionToken(token)
	return client
}

// clientLibUser represents a passkey-registered user seeded directly in the database
type clientLibUser struct {
	userID       string
	password     string
	primaryKey   []byte
	anchor       *cryptocore.Anchor
	fingerprint  string
	requestKey   string
	credentialID string
	token        string
}

func (u *clientLibUser) keys(t *testing.T) *cryptocore.UnlockedKeys {
	t.Helper()

	anchor, err := cryptocore.ParseAnchorSecret(u.anchor.Secret())
	require.NoError(t, err)
	return &cryptocore.UnlockedKeys{
		PrimaryKey: append([]byte(nil), u.primaryKey...),
		Anchor:     anchor,
	}
}

// seedClientLibUser creates a user with passkey-wrapped keys and a signed v3 public key bundle
func seedClientLibUser(t *testing.T, srv *Server, userID string, password string) *clientLibUser {
	t.Helper()

	primaryKey, err := cryptocore.GeneratePrimaryKey()
	require.NoError(t, err)
	anchor, err := cryptocore.GenerateAnchor()
	require.NoError(t, err)
	fingerprint, err := anchor.Fingerprint()
	require.NoError(t, err)

	prfSecret := make([]byte, cryptocore.SecretSize)
	_, err = rand.Read(prfSecret)
	require.NoError(t, err)
	var params *protocolv2.Argon2idParams
	if password != "" {
		params, err = cryptocore.NewArgon2idParams(testClientLibArgon2idCost)
		require.NoError(t, err)
	}
	wrappingKey, err := cryptocore.DeriveWrappingKey(prfSecret, userID, password, params)
	require.NoError(t, err)
	wrappedPrimaryKey, err := cryptocore.WrapPrimaryKey(primaryKey, wrappingKey, userID, params)
	require.NoError(t, err)
	wrappedAnchorKey, err := cryptocore.WrapAnchor(anchor, wrappingKey, userID)
	require.NoError(t, err)

	requestPub, err := cryptocore.RequestEncPublicKey(primaryKey, userID)
	require.NoError(t, err)
	bundle, err := anchor.PubkeyBundle(userID, requestPub)
	require.NoError(t, err)
	bundleSig, err := anchor.SignPubkeyBundle(bundle)
	require.NoError(t, err)
	jwk, err := anchor.ES384PublicJWK()
	require.NoError(t, err)

	credentialID := "cred-" + userID
	user, err := db.ExecuteInTransaction(t.Context(), srv.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.User, error) {
		as := tx.AuthStore()
		_, rErr := as.RegisterUser(ctx, db.RegisterUserInput{
			UserID:         userID,
			DisplayName:    "User " + userID,
			WebAuthnUserID: base64.RawURLEncoding.EncodeToString([]byte("webauthn-" + userID)),
			CredentialID:   credentialID,
			PublicKey:      `{}`,
			SignCount:      1,
			SessionTTL:     config.Get().SessionTimeout,
		})
		if rErr != nil {
			return nil, rErr
		}

		_, rErr = as.FinalizeSignup(ctx, db.FinalizeSignupInput{
			UserID:                       userID,
			WrappedPrimaryKey:            wrappedPrimaryKey,
			WrappedAnchorKey:             wrappedAnchorKey,
			RequestEncXwingPubkey:        requestPub,
			AnchorEs384PublicKey:         jwk.CanonicalBody(),
			AnchorMldsa87PublicKey:       base64.RawURLEncoding.EncodeToString(anchor.MLDSA87PublicKey()),
			PubkeyBundleSignatureEs384:   bundleSig.ES384,
			PubkeyBundleSignatureMldsa87: bundleSig.MLDSA87,
			PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
		})
		if rErr != nil {
			return nil, rErr
		}

		return as.GetUserByID(ctx, userID)
	})
	require.NoError(t, err)
	require.NotNil(t, user)

	sess, err := newAuthSessionToken(user, credentialID, protocolv2.CredentialTypePasskey, config.Get().SessionTimeout)
	require.NoError(t, err)
	sess.Transport = sessionTransportBearer
	token, err := signAuthSessionToken(sess)
	require.NoError(t, err)

	return &clientLibUser{
		userID:       userID,
		password:     password,
		primaryKey:   primaryKey,
		anchor:       anchor,
		fingerprint:  fingerprint,
		requestKey:   user.RequestKey,
		credentialID: credentialID,
		token:        token,
	}
}

// pairFromPasskey pairs a new device via session.Join while simulating an existing passkey session
func (ct *clientLibTest) pairFromPasskey(t *testing.T, u *clientLibUser, cfg session.Config, deviceName string) *session.Account {
	t.Helper()

	ctx := t.Context()
	web := ct.apiClient(t, u.token)
	created, err := web.PairingCreate(ctx, ct.server)
	require.NoError(t, err)
	invite, err := cryptocore.NewPairingInvite(ct.server, u.userID, created.SessionID, u.fingerprint)
	require.NoError(t, err)
	defer invite.Destroy()

	device := ct.joinAsync(t, cfg, invite.Payload().String(), deviceName)

	res, err := web.PairingGet(ctx, created.SessionID, protocolv2.PairingStatusCreated)
	require.NoError(t, err)
	require.Equal(t, protocolv2.PairingStatusHello, res.Status)
	err = invite.AcceptHello(res.Hello)
	require.NoError(t, err)
	assert.Equal(t, deviceName, res.Hello.DeviceName)

	nonce, nonceMAC, code, err := invite.NewNonce()
	require.NoError(t, err)
	err = web.PairingNonce(ctx, &protocolv2.PairingNonceRequest{SessionID: created.SessionID, Nonce: nonce, NonceMAC: nonceMAC})
	require.NoError(t, err)
	require.Equal(t, code, device.code(t))

	info, err := web.Session(ctx)
	require.NoError(t, err)
	keys := u.keys(t)
	defer keys.Destroy()
	complete, err := invite.Complete(keys, deviceName, u.password, testClientLibArgon2idCost, info.CredentialWrappedKeyEpoch, time.Now())
	require.NoError(t, err)
	_, err = web.PairingComplete(ctx, complete)
	require.NoError(t, err)

	return device.account(t)
}

// pairFromAccount pairs a new device from an already-unlocked session.Account
func (ct *clientLibTest) pairFromAccount(t *testing.T, existing *session.Account, password string, cfg session.Config, deviceName string) *session.Account {
	t.Helper()

	ctx := t.Context()
	invite, err := existing.InviteDevice(ctx)
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(invite.Link(), protocolv2.PairingLinkPrefix))

	device := ct.joinAsync(t, cfg, invite.Payload(), deviceName)

	invited, err := invite.WaitForDevice(ctx)
	require.NoError(t, err)
	assert.Equal(t, deviceName, invited.Name)
	require.Len(t, invited.Code, 6)
	require.Equal(t, invited.Code, device.code(t))

	res, err := invite.Confirm(ctx, password, "")
	require.NoError(t, err)
	assert.Equal(t, invited.CredentialID, res.CredentialID)

	return device.account(t)
}

type joiningDevice struct {
	codeCh    chan string
	accountCh chan *session.Account
	errCh     chan error
}

func (ct *clientLibTest) joinAsync(t *testing.T, cfg session.Config, payload string, deviceName string) *joiningDevice {
	t.Helper()

	d := &joiningDevice{
		codeCh:    make(chan string, 1),
		accountCh: make(chan *session.Account, 1),
		errCh:     make(chan error, 2),
	}

	joining, err := session.Join(t.Context(), cfg, payload, deviceName)
	require.NoError(t, err)

	var wg sync.WaitGroup
	wg.Go(func() {
		defer joining.Destroy()

		code, rErr := joining.WaitForCode(t.Context())
		if rErr != nil {
			d.errCh <- rErr
			return
		}
		d.codeCh <- code

		account, rErr := joining.WaitForCompletion(t.Context())
		if rErr != nil {
			d.errCh <- rErr
			return
		}
		d.accountCh <- account
	})
	t.Cleanup(wg.Wait)

	return d
}

func (d *joiningDevice) code(t *testing.T) string {
	t.Helper()

	select {
	case code := <-d.codeCh:
		return code
	case err := <-d.errCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for pairing code")
	}
	return ""
}

func (d *joiningDevice) account(t *testing.T) *session.Account {
	t.Helper()

	select {
	case account := <-d.accountCh:
		return account
	case err := <-d.errCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for pairing completion")
	}
	return nil
}

type countingTransport struct {
	inner api.Transport

	lock  sync.Mutex
	calls map[string]int
}

func newCountingTransport(inner api.Transport) *countingTransport {
	return &countingTransport{
		inner: inner,
		calls: make(map[string]int),
	}
}

func (c *countingTransport) count(req *api.Request) {
	path := req.URL
	idx := strings.Index(path, "/v2/")
	if idx >= 0 {
		path = path[idx:]
	}
	path, _, _ = strings.Cut(path, "?")

	c.lock.Lock()
	c.calls[path]++
	c.lock.Unlock()
}

func (c *countingTransport) Calls(path string) int {
	c.lock.Lock()
	defer c.lock.Unlock()
	return c.calls[path]
}

func (c *countingTransport) Reset() {
	c.lock.Lock()
	clear(c.calls)
	c.lock.Unlock()
}

func (c *countingTransport) Do(ctx context.Context, req *api.Request) (*api.Response, error) {
	c.count(req)
	return c.inner.Do(ctx, req)
}

func (c *countingTransport) Stream(ctx context.Context, req *api.Request, onLine api.LineHandler) (*api.Response, error) {
	c.count(req)
	return c.inner.Stream(ctx, req, onLine)
}

type pausedResponseTransport struct {
	api.Transport

	url     string
	arrived chan struct{}
	resume  chan struct{}
}

func (p *pausedResponseTransport) Do(ctx context.Context, req *api.Request) (*api.Response, error) {
	res, err := p.Transport.Do(ctx, req)
	if err != nil || req.URL != p.url {
		return res, err
	}

	close(p.arrived)
	select {
	case <-p.resume:
		return res, nil
	case <-ctx.Done():
		return nil, context.Cause(ctx)
	}
}

type droppedResponseTransport struct {
	api.Transport

	lock sync.Mutex
	urls map[string]bool
}

func (d *droppedResponseTransport) dropNext(url string) {
	d.lock.Lock()
	defer d.lock.Unlock()

	d.urls[url] = true
}

func (d *droppedResponseTransport) Do(ctx context.Context, req *api.Request) (*api.Response, error) {
	res, err := d.Transport.Do(ctx, req)
	if err != nil || res.StatusCode != http.StatusOK {
		return res, err
	}

	d.lock.Lock()
	drop := d.urls[req.URL]
	delete(d.urls, req.URL)
	d.lock.Unlock()
	if drop {
		return nil, io.ErrUnexpectedEOF
	}

	return res, nil
}

func TestClientLibAPI(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-api.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	cfg := ct.sessionConfig()
	account := ct.pairFromPasskey(t, u, cfg, "Alice's iPhone")
	keys := deviceKeysOf(t, ct, cfg, u.userID)
	client := deviceAPIClient(t, ct, u, account.CredentialID(), keys)

	t.Run("info is anonymous", func(t *testing.T) {
		info, err := ct.apiClient(t, "").Info(ctx)
		require.NoError(t, err)
		assert.Equal(t, "revaulter", info.Product)
		assert.Equal(t, 2, info.APIVersion)
	})

	t.Run("non-2xx responses return api.Error", func(t *testing.T) {
		_, err := ct.apiClient(t, "").Session(ctx)
		require.Error(t, err)
		assert.True(t, api.IsUnauthorized(err))

		_, err = client.GetRequest(ctx, "not-a-state")
		apiErr, ok := errors.AsType[*api.Error](err)
		require.True(t, ok, "unexpected error: %v", err)
		assert.Equal(t, http.StatusBadRequest, apiErr.StatusCode)
		assert.Equal(t, "State not found or expired", apiErr.Message)
	})

	t.Run("list, watch, and cancel requests", func(t *testing.T) {
		list, err := client.ListRequests(ctx)
		require.NoError(t, err)
		assert.Empty(t, list)

		watchCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		defer cancel()
		updates := make(chan *cryptocore.RequestSummary, 4)
		watchErr := make(chan error, 1)
		go func() {
			watchErr <- client.WatchRequests(watchCtx, func(item *cryptocore.RequestSummary) error {
				updates <- item
				return nil
			})
		}()

		seedTestRequest(t, ct.srv, u.userID, "state-1", time.Now().Add(time.Minute))

		item := <-updates
		assert.Equal(t, "state-1", item.State)
		assert.Equal(t, "pending", item.Status)
		assert.Equal(t, "test-key", item.KeyLabel)

		list, err = client.ListRequests(ctx)
		require.NoError(t, err)
		require.Len(t, list, 1)
		assert.Equal(t, *item, list[0])

		detail, err := client.GetRequest(ctx, "state-1")
		require.NoError(t, err)
		assert.Equal(t, item.State, detail.State)
		assert.NotEmpty(t, detail.EncryptedRequest.KemCiphertext)

		err = client.CancelRequest(ctx, "state-1")
		require.NoError(t, err)

		item = <-updates
		assert.Equal(t, "state-1", item.State)
		assert.Equal(t, api.RequestStatusRemoved, item.Status)

		cancel()
		err = <-watchErr
		require.ErrorIs(t, err, context.Canceled)
	})

	t.Run("cannot delete last passkey", func(t *testing.T) {
		creds, err := client.ListCredentials(ctx)
		require.NoError(t, err)
		var passkeyID string
		for _, c := range creds {
			if c.Type == protocolv2.CredentialTypePasskey {
				passkeyID = c.ID
			}
		}
		require.NotEmpty(t, passkeyID)

		challenge, err := client.ReauthBegin(ctx, api.ReauthActionDeleteCredential)
		require.NoError(t, err)
		assert.Empty(t, challenge.Options)
		sigs, err := cryptocore.SignDeviceReauth(keys, u.userID, account.CredentialID(), api.ReauthActionDeleteCredential, challenge.Challenge)
		require.NoError(t, err)

		err = client.DeleteCredential(ctx, passkeyID, &api.Reauth{
			ChallengeID:      challenge.ChallengeID,
			SignatureP256:    sigs.P256,
			SignatureMldsa65: sigs.MLDSA65,
		})
		assert.Equal(t, http.StatusConflict, api.StatusCode(err))
		assert.ErrorContains(t, err, "An account must keep at least one passkey")
	})

	t.Run("pairing status without long-poll", func(t *testing.T) {
		created, err := client.PairingCreate(ctx, ct.server)
		require.NoError(t, err)

		res, err := client.PairingGet(ctx, created.SessionID, "")
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCreated, res.Status)
		assert.Nil(t, res.Hello)

		status, err := ct.apiClient(t, "").PairingDeviceStatus(ctx, &protocolv2.PairingDeviceStatusRequest{
			UserID:    u.userID,
			SessionID: created.SessionID,
		})
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCreated, status.Status)

		err = client.PairingCancel(ctx, created.SessionID)
		require.NoError(t, err)
		res, err = client.PairingGet(ctx, created.SessionID, "")
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCanceled, res.Status)
	})

	t.Run("logout", func(t *testing.T) {
		err := client.Logout(ctx)
		require.NoError(t, err)
	})
}

func deviceKeysOf(t *testing.T, ct *clientLibTest, cfg session.Config, userID string) devicekeys.DeviceKeys {
	t.Helper()

	state, err := cfg.Accounts.Load(ct.server, userID)
	require.NoError(t, err)
	require.NotNil(t, state)
	keys, err := cfg.Keys.Load(state.KeyHandles)
	require.NoError(t, err)
	return keys
}

func deviceAPIClient(t *testing.T, ct *clientLibTest, u *clientLibUser, credentialID string, keys devicekeys.DeviceKeys) *api.Client {
	t.Helper()

	client := ct.apiClient(t, "")
	begin, err := client.DeviceLoginBegin(t.Context(), u.userID, credentialID)
	require.NoError(t, err)
	sigs, err := cryptocore.SignDeviceLogin(keys, u.userID, credentialID, begin.Challenge)
	require.NoError(t, err)
	res, err := client.DeviceLoginFinish(t.Context(), &protocolv2.DeviceLoginFinishRequest{
		ChallengeID:      begin.ChallengeID,
		CredentialID:     credentialID,
		SignatureP256:    sigs.P256,
		SignatureMldsa65: sigs.MLDSA65,
	})
	require.NoError(t, err)
	require.True(t, res.Authenticated)
	assert.Equal(t, u.userID, res.UserID)
	assert.NotEmpty(t, res.WrappedPrimaryKey)

	client.SetSessionToken(res.SessionToken)
	return client
}

func TestClientLibSessionUnlock(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-unlock.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	var offset time.Duration
	cfg := ct.sessionConfig()
	cfg.Now = func() time.Time {
		return time.Now().Add(offset)
	}
	account := ct.pairFromPasskey(t, u, cfg, "Alice's iPhone")

	loginCalls := func() int {
		return ct.transport.Calls("/v2/auth/device/login/finish")
	}

	t.Run("first unlock after reopening verifies the device attestation", func(t *testing.T) {
		var err error
		account, err = session.Open(cfg, ct.server, u.userID)
		require.NoError(t, err)

		ct.transport.Reset()
		res, err := account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.True(t, res.LoggedIn)
		assert.Equal(t, 1, loginCalls())
		assert.Equal(t, 1, ct.transport.Calls("/v2/auth/credentials"))
		assert.True(t, account.IsUnlocked())

		state, err := cfg.Accounts.Load(ct.server, u.userID)
		require.NoError(t, err)
		require.NotNil(t, state)
		assert.True(t, state.AttestationVerified)

		required, known := account.PasswordRequired()
		assert.True(t, known)
		assert.False(t, required)
	})

	t.Run("reuses cached wrappers while session is valid", func(t *testing.T) {
		account.Lock()
		assert.False(t, account.IsUnlocked())

		ct.transport.Reset()
		res, err := account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.False(t, res.LoggedIn)
		assert.Zero(t, loginCalls())
		assert.Zero(t, ct.transport.Calls("/v2/auth/device/login/begin"))
		assert.Equal(t, 1, ct.transport.Calls("/v2/auth/session"))
	})

	t.Run("re-authenticates after session expiry", func(t *testing.T) {
		account.Lock()
		offset = 2 * time.Hour
		defer func() {
			offset = 0
		}()

		ct.transport.Reset()
		res, err := account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.True(t, res.LoggedIn)
		assert.Equal(t, 1, loginCalls())
	})

	t.Run("reports stale wrappers after epoch advances", func(t *testing.T) {
		account.Lock()

		_, err := ct.srv.db.AuthStore().AdvanceWrappedKeyEpoch(ctx, u.userID)
		require.NoError(t, err)

		ct.transport.Reset()
		res, err := account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.True(t, res.Stale)
		assert.False(t, res.LoggedIn)
		assert.Zero(t, loginCalls())

		_, err = account.ChangePassword(ctx, "", nil)
		require.NoError(t, err)
		account.Lock()
		res, err = account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.False(t, res.Stale)
	})

	t.Run("logs in after cold start", func(t *testing.T) {
		restarted, err := session.Open(cfg, ct.server, u.userID)
		require.NoError(t, err)
		assert.Equal(t, account.CredentialID(), restarted.CredentialID())

		ct.transport.Reset()
		res, err := restarted.Unlock(ctx, "")
		require.NoError(t, err)
		assert.True(t, res.LoggedIn)
		assert.Equal(t, 1, loginCalls())
		assert.Zero(t, ct.transport.Calls("/v2/auth/credentials"))
	})

	t.Run("fails when signed out and locked", func(t *testing.T) {
		account.SignOut(ctx)
		assert.False(t, account.IsUnlocked())

		_, err := account.ListRequests(ctx)
		require.ErrorIs(t, err, session.ErrSignedOut)
		_, known := account.PasswordRequired()
		assert.False(t, known)

		ct.transport.Reset()
		res, err := account.Unlock(ctx, "")
		require.NoError(t, err)
		assert.True(t, res.LoggedIn)
	})

	t.Run("re-authenticates expired session when unlocked", func(t *testing.T) {
		offset = 2 * time.Hour
		defer func() {
			offset = 0
		}()

		ct.transport.Reset()
		list, err := account.ListRequests(ctx)
		require.NoError(t, err)
		assert.Empty(t, list)
		assert.Equal(t, 1, loginCalls())
	})

	t.Run("rejects missing or mismatched anchor pin", func(t *testing.T) {
		pins := session.NewMemoryPinStore()
		err := pins.SetPin(ct.server, u.userID, strings.Repeat("ab", 32))
		require.NoError(t, err)
		mismatched := cfg
		mismatched.Pins = pins

		other, err := session.Open(mismatched, ct.server, u.userID)
		require.NoError(t, err)
		_, err = other.Unlock(ctx, "")
		require.ErrorIs(t, err, session.ErrAnchorMismatch)
		assert.False(t, other.IsUnlocked())

		mismatched.Pins = session.NewMemoryPinStore()
		other, err = session.Open(mismatched, ct.server, u.userID)
		require.NoError(t, err)
		_, err = other.Unlock(ctx, "")
		require.ErrorIs(t, err, session.ErrNotPinned)
	})

	t.Run("detects tampered server request key", func(t *testing.T) {
		mallory := seedClientLibUser(t, ct.srv, "user-mallory", "")
		malloryUser, err := ct.srv.db.AuthStore().GetUserByID(ctx, mallory.userID)
		require.NoError(t, err)
		_, err = ct.srv.db.Exec(ctx, `UPDATE v2_users SET request_enc_xwing_pubkey = $1 WHERE id = $2`, malloryUser.RequestEncXwingPubkey, u.userID)
		require.NoError(t, err)

		other, err := session.Open(cfg, ct.server, u.userID)
		require.NoError(t, err)
		_, err = other.Unlock(ctx, "")
		storedErr, ok := errors.AsType[*session.StoredKeysError](err)
		require.True(t, ok, "unexpected error: %v", err)
		assert.Equal(t, []string{"request public key", "public key bundle signature"}, storedErr.Problems)
	})
}

func TestClientLibSignOutDiscardsPendingResponses(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-sign-out.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")

	tests := []struct {
		name          string
		path          string
		startUnlocked bool
		run           func(context.Context, *session.Account) error
		wantErr       error
	}{
		{
			name: "device login",
			path: "/v2/auth/device/login/finish",
			run: func(ctx context.Context, account *session.Account) error {
				_, err := account.Unlock(ctx, "")
				return err
			},
			wantErr: session.ErrSignedOut,
		},
		{
			name:          "password change",
			path:          "/v2/auth/update-wrapped-key",
			startUnlocked: true,
			run: func(ctx context.Context, account *session.Account) error {
				_, err := account.ChangePassword(ctx, "new-password", nil)
				return err
			},
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			cfg := ct.sessionConfig()
			transport := &pausedResponseTransport{
				Transport: cfg.Transport,
				url:       ct.server + test.path,
				arrived:   make(chan struct{}),
				resume:    make(chan struct{}),
			}
			cfg.Transport = transport
			account := ct.pairFromPasskey(t, u, cfg, test.name)
			if test.startUnlocked {
				_, err := account.Unlock(t.Context(), "")
				require.NoError(t, err)
			}

			ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
			defer cancel()
			done := make(chan error, 1)
			go func() {
				done <- test.run(ctx, account)
			}()

			select {
			case <-transport.arrived:
			case err := <-done:
				t.Fatalf("operation returned before its response was paused: %v", err)
			case <-ctx.Done():
				t.Fatal("timed out waiting for response")
			}
			account.SignOut(ctx)
			close(transport.resume)

			select {
			case err := <-done:
				require.ErrorIs(t, err, test.wantErr)
			case <-ctx.Done():
				t.Fatal("timed out waiting for operation")
			}
			assert.False(t, account.HasSession())
			assert.False(t, account.IsUnlocked())
			_, known := account.PasswordRequired()
			assert.False(t, known)

			_, err := account.ListRequests(ctx)
			require.ErrorIs(t, err, session.ErrSignedOut)
		})
	}
}

func TestClientLibConcurrentPasswordChangeRefreshesWrappers(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-concurrent-password-change.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "pw-1")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	phoneCfg := ct.sessionConfig()
	paused := &pausedResponseTransport{
		Transport: phoneCfg.Transport,
		url:       ct.server + "/v2/auth/update-wrapped-key",
		arrived:   make(chan struct{}),
		resume:    make(chan struct{}),
	}
	phoneCfg.Transport = paused

	phone := ct.pairFromPasskey(t, u, phoneCfg, "Alice's iPhone")
	_, err := phone.Unlock(ctx, "pw-1")
	require.NoError(t, err)

	laptop := ct.pairFromAccount(t, phone, "pw-1", ct.sessionConfig(), "Alice's Mac")

	// Start phone's password change to pw-2 and pause after the server commits epoch 2
	changeDone := make(chan error, 1)
	go func() {
		_, cErr := phone.ChangePassword(ctx, "pw-2", []string{laptop.CredentialID()})
		changeDone <- cErr
	}()

	select {
	case <-paused.arrived:
	case cErr := <-changeDone:
		t.Fatalf("ChangePassword returned before response was paused: %v", cErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for update-wrapped-key response")
	}

	// Another device rotates the password again to pw-3 (epoch 3), re-wrapping phone before phone caches its epoch-2 wrappers
	_, err = laptop.Unlock(ctx, "pw-2")
	require.NoError(t, err)
	_, err = laptop.ChangePassword(ctx, "pw-3", []string{phone.CredentialID()})
	require.NoError(t, err)

	close(paused.resume)
	err = <-changeDone
	require.NoError(t, err)

	// Phone recorded epoch 2 for its cached wrappers, so Unlock sees server epoch 3, runs a fresh login, and rejects pw-2
	phone.Lock()
	ct.transport.Reset()
	_, err = phone.Unlock(ctx, "pw-2")
	require.ErrorIs(t, err, session.ErrWrongPassword)
	assert.Equal(t, 1, ct.transport.Calls("/v2/auth/device/login/finish"))

	res, err := phone.Unlock(ctx, "pw-3")
	require.NoError(t, err)
	assert.False(t, res.LoggedIn)
	assert.False(t, res.Stale)
}

func TestClientLibPasswordChangeRejectsNewlyPairedDevice(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-password-change-new-device.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	var pauseActive atomic.Bool
	phoneCfg := ct.sessionConfig()
	paused := &conditionalPauseTransport{
		Transport: phoneCfg.Transport,
		shouldPause: func(req *api.Request) bool {
			return pauseActive.Load() && req.Method == http.MethodGet && req.URL == ct.server+"/v2/auth/credentials"
		},
		arrived: make(chan struct{}),
		resume:  make(chan struct{}),
	}
	phoneCfg.Transport = paused

	phone := ct.pairFromPasskey(t, u, phoneCfg, "Alice's iPhone")
	_, err := phone.Unlock(ctx, "")
	require.NoError(t, err)

	// Start password change on phone and pause right after it snapshots ListCredentials (before tablet exists)
	pauseActive.Store(true)
	changeDone := make(chan error, 1)
	go func() {
		_, cErr := phone.ChangePassword(ctx, "pw-new", nil)
		changeDone <- cErr
	}()

	select {
	case <-paused.arrived:
	case cErr := <-changeDone:
		t.Fatalf("ChangePassword returned before ListCredentials was paused: %v", cErr)
	case <-ctx.Done():
		t.Fatal("timed out waiting for ListCredentials")
	}

	// Complete pairing of a new device while phone is building its update; the pairing session closes and epoch stays 1
	tablet := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPad")

	close(paused.resume)
	err = <-changeDone
	require.Error(t, err)
	assert.Equal(t, http.StatusConflict, api.StatusCode(err))
	require.ErrorContains(t, err, "Paired devices changed")

	// Tablet was not silently left behind on an advanced epoch, and retrying after refresh re-wraps tablet cleanly
	res, err := phone.ChangePassword(ctx, "pw-new", []string{tablet.CredentialID()})
	require.NoError(t, err)
	assert.Equal(t, []string{tablet.CredentialID()}, res.Rewrapped)

	unlockRes, err := tablet.Unlock(ctx, "pw-new")
	require.NoError(t, err)
	assert.False(t, unlockRes.Stale)
}

type gatedSaveAccountStore struct {
	session.AccountStore

	arrived chan struct{}
	resume  chan struct{}
	once    sync.Once
}

func (s *gatedSaveAccountStore) Save(server string, userID string, state *session.AccountState) error {
	s.once.Do(func() {
		close(s.arrived)
		<-s.resume
	})

	return s.AccountStore.Save(server, userID, state)
}

type deleteCountingKeyFactory struct {
	mu      sync.Mutex
	alive   map[string]bool
	deleted int
}

func newDeleteCountingKeyFactory() *deleteCountingKeyFactory {
	return &deleteCountingKeyFactory{alive: make(map[string]bool)}
}

func (f *deleteCountingKeyFactory) Create() (devicekeys.DeviceKeys, []byte, error) {
	keys, handles, err := devicekeys.SoftwareFactory{}.Create()
	if err != nil {
		return nil, nil, err
	}
	f.mu.Lock()
	f.alive[string(handles)] = true
	f.mu.Unlock()
	return keys, handles, nil
}

func (f *deleteCountingKeyFactory) Load(handles []byte) (devicekeys.DeviceKeys, error) {
	f.mu.Lock()
	ok := f.alive[string(handles)]
	f.mu.Unlock()
	if !ok {
		return nil, errors.New("hardware keys were deleted")
	}
	return devicekeys.SoftwareFactory{}.Load(handles)
}

func (f *deleteCountingKeyFactory) Delete(handles []byte) error {
	f.mu.Lock()
	delete(f.alive, string(handles))
	f.deleted++
	f.mu.Unlock()
	return nil
}

type conditionalPauseTransport struct {
	api.Transport

	shouldPause func(req *api.Request) bool
	arrived     chan struct{}
	resume      chan struct{}
	once        sync.Once
}

func (p *conditionalPauseTransport) Do(ctx context.Context, req *api.Request) (*api.Response, error) {
	res, err := p.Transport.Do(ctx, req)
	if err == nil && p.shouldPause(req) {
		p.once.Do(func() {
			close(p.arrived)
			select {
			case <-p.resume:
			case <-ctx.Done():
			}
		})
	}

	return res, err
}

func TestClientLibPairingDestroySerialization(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-pairing-destroy-serialization.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
	defer cancel()

	t.Run("Destroy during Accounts.Save preserves keys for the saved account", func(t *testing.T) {
		host := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's Mac")
		_, err := host.Unlock(ctx, "")
		require.NoError(t, err)

		invite, err := host.InviteDevice(ctx)
		require.NoError(t, err)

		keys := newDeleteCountingKeyFactory()
		gatedAccounts := &gatedSaveAccountStore{
			AccountStore: session.NewMemoryAccountStore(),
			arrived:      make(chan struct{}),
			resume:       make(chan struct{}),
		}
		joinCfg := ct.sessionConfig()
		joinCfg.Keys = keys
		joinCfg.Accounts = gatedAccounts

		joining, err := session.Join(ctx, joinCfg, invite.Payload(), "Alice's iPhone")
		require.NoError(t, err)

		type codeRes struct {
			code string
			err  error
		}
		codeDone := make(chan codeRes, 1)
		go func() {
			c, cErr := joining.WaitForCode(ctx)
			codeDone <- codeRes{code: c, err: cErr}
		}()

		invitedDev, err := invite.WaitForDevice(ctx)
		require.NoError(t, err)
		gotCode := <-codeDone
		require.NoError(t, gotCode.err)
		assert.Equal(t, invitedDev.Code, gotCode.code)

		completeDone := make(chan *session.Account, 1)
		completeErr := make(chan error, 1)
		go func() {
			acct, wErr := joining.WaitForCompletion(ctx)
			if wErr != nil {
				completeErr <- wErr
				return
			}
			completeDone <- acct
		}()

		_, err = invite.Confirm(ctx, "", "Alice's iPhone")
		require.NoError(t, err)

		// Wait until WaitForCompletion is inside Accounts.Save, then invoke Destroy concurrently
		<-gatedAccounts.arrived
		destroyDone := make(chan struct{})
		go func() {
			joining.Destroy()
			close(destroyDone)
		}()

		// Give Destroy a moment to contend on finalizeMu, then allow Accounts.Save to finish
		time.Sleep(20 * time.Millisecond)
		close(gatedAccounts.resume)

		var paired *session.Account
		select {
		case paired = <-completeDone:
		case wErr := <-completeErr:
			require.NoError(t, wErr)
		}
		<-destroyDone

		keys.mu.Lock()
		deleted := keys.deleted
		keys.mu.Unlock()
		assert.Zero(t, deleted)

		// Reopen from storage so Unlock loads keys via Keys.Load rather than pendingDevice, proving keys remain intact
		reopened, err := session.Open(joinCfg, ct.server, u.userID)
		require.NoError(t, err)
		assert.Equal(t, paired.CredentialID(), reopened.CredentialID())
		_, err = reopened.Unlock(ctx, "")
		require.NoError(t, err)
	})

	t.Run("Destroy while WaitForCompletion is in flight deletes orphan keys and skips saving", func(t *testing.T) {
		host := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's Desktop")
		_, err := host.Unlock(ctx, "")
		require.NoError(t, err)

		invite, err := host.InviteDevice(ctx)
		require.NoError(t, err)

		keys := newDeleteCountingKeyFactory()
		var pauseActive atomic.Bool
		pausedStatus := &conditionalPauseTransport{
			Transport: ct.transport,
			shouldPause: func(req *api.Request) bool {
				return pauseActive.Load() && req.URL == ct.server+"/v2/auth/pairing/device-status"
			},
			arrived: make(chan struct{}),
			resume:  make(chan struct{}),
		}
		joinCfg := ct.sessionConfig()
		joinCfg.Keys = keys
		joinCfg.Transport = pausedStatus

		joining, err := session.Join(ctx, joinCfg, invite.Payload(), "Canceled Phone")
		require.NoError(t, err)

		type codeRes struct {
			code string
			err  error
		}
		codeDone := make(chan codeRes, 1)
		go func() {
			c, cErr := joining.WaitForCode(ctx)
			codeDone <- codeRes{code: c, err: cErr}
		}()
		invitedDev, err := invite.WaitForDevice(ctx)
		require.NoError(t, err)
		gotCode := <-codeDone
		require.NoError(t, gotCode.err)
		assert.Equal(t, invitedDev.Code, gotCode.code)

		pauseActive.Store(true)
		_, err = invite.Confirm(ctx, "", "Canceled Phone")
		require.NoError(t, err)

		waitErr := make(chan error, 1)
		go func() {
			_, wErr := joining.WaitForCompletion(ctx)
			waitErr <- wErr
		}()

		<-pausedStatus.arrived
		joining.Destroy()
		close(pausedStatus.resume)

		err = <-waitErr
		require.ErrorIs(t, err, session.ErrPairingCanceled)

		keys.mu.Lock()
		deleted := keys.deleted
		keys.mu.Unlock()
		assert.Equal(t, 1, deleted)

		_, err = session.Open(joinCfg, ct.server, u.userID)
		require.ErrorIs(t, err, session.ErrNoAccount)
	})
}

func TestClientLibSessionPubkeyBundleMigration(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-migration.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	account := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")

	// Simulate a pre-v3 account without a published request key bundle
	_, err := ct.srv.db.Exec(ctx, `UPDATE v2_users SET request_enc_xwing_pubkey = '', pubkey_bundle_signature_es384 = '', pubkey_bundle_signature_mldsa87 = '', pubkey_bundle_version = 2 WHERE id = $1`, u.userID)
	require.NoError(t, err)

	ct.transport.Reset()
	_, err = account.Unlock(ctx, "")
	require.NoError(t, err)
	assert.Equal(t, 3, ct.transport.Calls("/v2/auth/pubkey-bundle"))

	user, err := ct.srv.db.AuthStore().GetUserByID(ctx, u.userID)
	require.NoError(t, err)
	assert.Equal(t, protocolv2.PubkeyBundleVersion, user.PubkeyBundleVersion)

	cli, err := clientcore.NewClient(clientcore.Config{
		Server:            ct.server,
		RequestKey:        u.requestKey,
		UserID:            u.userID,
		AnchorFingerprint: u.fingerprint,
		HTTPClient:        clientForListener(ct.srv.appListener),
	})
	require.NoError(t, err)
	_, err = cli.VerifyAnchorTrust(ctx)
	require.NoError(t, err)
}

func TestClientLibSessionSettings(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-settings.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	account := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")
	_, err := account.Unlock(ctx, "")
	require.NoError(t, err)

	info, err := account.Info(ctx)
	require.NoError(t, err)
	assert.Equal(t, u.userID, info.UserID)
	assert.Equal(t, u.fingerprint, info.AnchorFingerprint)

	name, err := account.UpdateDisplayName(ctx, "Alice A.")
	require.NoError(t, err)
	assert.Equal(t, "Alice A.", name)

	ips, err := account.SetAllowedIPs(ctx, []string{"10.0.0.0/8"})
	require.NoError(t, err)
	assert.Equal(t, []string{"10.0.0.0/8"}, ips)
	ips, err = account.SetAllowedIPs(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, ips)

	requestKey, err := account.RegenerateRequestKey(ctx)
	require.NoError(t, err)
	assert.NotEqual(t, u.requestKey, requestKey)

	issuers, err := account.AddRequestOIDCIssuer(ctx, api.NewRequestOIDCIssuer{
		DisplayName: "GitHub Actions",
		Issuer:      "https://token.actions.githubusercontent.com",
		Audience:    testOIDCAudience,
		Subject:     "repo:example/app:ref:refs/tags/*",
	})
	require.NoError(t, err)
	require.Len(t, issuers, 1)
	assert.Equal(t, "GitHub Actions", issuers[0].DisplayName)

	methods, err := account.SetRequestAuthMethods(ctx, api.RequestAuthMethods{RequestKeyEnabled: false, RequestOIDCEnabled: true})
	require.NoError(t, err)
	assert.False(t, methods.RequestKeyEnabled)
	assert.True(t, methods.RequestOIDCEnabled)

	issuers, err = account.DeleteRequestOIDCIssuer(ctx, issuers[0].ID)
	require.NoError(t, err)
	assert.Empty(t, issuers)

	info, err = account.Info(ctx)
	require.NoError(t, err)
	assert.Equal(t, "Alice A.", info.DisplayName)
	assert.Equal(t, requestKey, info.RequestKey)
	assert.False(t, info.RequestKeyEnabled)

	events, err := account.AuditEvents(ctx, "", "auth.allowed_ips_change")
	require.NoError(t, err)
	require.Len(t, events.Events, 2)
	assert.Contains(t, string(events.Events[0].Metadata), account.CredentialID())
}

func TestClientLibSessionCredentials(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-credentials.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	phone := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")
	_, err := phone.Unlock(ctx, "")
	require.NoError(t, err)
	laptopCfg := ct.sessionConfig()
	laptop := ct.pairFromAccount(t, phone, "", laptopCfg, "Alice's Mac")

	creds, err := phone.ListCredentials(ctx)
	require.NoError(t, err)
	require.Len(t, creds, 3)
	ids := map[string]api.Credential{}
	for _, c := range creds {
		ids[c.CredentialID] = c
	}
	passkey := ids[u.credentialID]
	assert.Equal(t, protocolv2.CredentialTypePasskey, passkey.Type)
	own := ids[phone.CredentialID()]
	assert.Equal(t, protocolv2.CredentialTypeDevice, own.Type)
	other := ids[laptop.CredentialID()]
	assert.Equal(t, "Alice's Mac", other.DisplayName)

	err = phone.RenameCredential(ctx, other.ID, "Work laptop")
	require.NoError(t, err)

	err = phone.DeleteCredential(ctx, passkey.ID)
	require.ErrorIs(t, err, session.ErrLastPasskey)
	err = phone.DeleteCredential(ctx, own.ID)
	require.ErrorIs(t, err, session.ErrOwnCredential)

	err = laptop.RemoveAccount(ctx)
	require.NoError(t, err)
	_, err = session.Open(laptopCfg, ct.server, u.userID)
	require.ErrorIs(t, err, session.ErrNoAccount)

	creds, err = phone.ListCredentials(ctx)
	require.NoError(t, err)
	require.Len(t, creds, 2)

	tabletCfg := ct.sessionConfig()
	tablet := ct.pairFromAccount(t, phone, "", tabletCfg, "Alice's iPad")

	// An inactive account denies device login even while the device credential still exists
	_, err = ct.srv.db.Exec(ctx, "UPDATE v2_users SET status = 'disabled' WHERE id = $1", u.userID)
	require.NoError(t, err)
	err = tablet.RemoveAccount(ctx)
	require.ErrorIs(t, err, session.ErrDeviceLoginFailed)
	_, err = ct.srv.db.Exec(ctx, "UPDATE v2_users SET status = 'active' WHERE id = $1", u.userID)
	require.NoError(t, err)
	tablet, err = session.Open(tabletCfg, ct.server, u.userID)
	require.NoError(t, err)
	_, err = tablet.Unlock(ctx, "")
	require.NoError(t, err)
	tablet.SignOut(ctx)

	// A remotely deleted device needs an explicit local-only removal because its login also fails
	creds, err = phone.ListCredentials(ctx)
	require.NoError(t, err)
	for _, c := range creds {
		if c.CredentialID == tablet.CredentialID() {
			err = phone.DeleteCredential(ctx, c.ID)
			require.NoError(t, err)
		}
	}
	_, err = tablet.Unlock(ctx, "")
	require.ErrorIs(t, err, session.ErrDeviceLoginFailed)

	err = tablet.RemoveAccount(ctx)
	require.ErrorIs(t, err, session.ErrDeviceLoginFailed)
	_, err = session.Open(tabletCfg, ct.server, u.userID)
	require.NoError(t, err)
	err = tablet.RemoveAccountLocal()
	require.NoError(t, err)
	_, err = session.Open(tabletCfg, ct.server, u.userID)
	require.ErrorIs(t, err, session.ErrNoAccount)
}

func TestClientLibPairingResponseLoss(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-pairing-response-loss.db")

	tests := []struct {
		name       string
		dropStatus bool
	}{
		{name: "recover completion immediately"},
		{name: "recover completion on retry", dropStatus: true},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			ctx := t.Context()
			user := seedClientLibUser(t, ct.srv, "user-"+strings.ReplaceAll(test.name, " ", "-"), "")
			transport := &droppedResponseTransport{Transport: ct.transport, urls: make(map[string]bool)}
			cfg := ct.sessionConfig()
			cfg.Transport = transport
			phone := ct.pairFromPasskey(t, user, cfg, "Phone")
			_, err := phone.Unlock(ctx, "")
			require.NoError(t, err)
			invite, err := phone.InviteDevice(ctx)
			require.NoError(t, err)
			device := ct.joinAsync(t, ct.sessionConfig(), invite.Payload(), "Tablet")

			ct.transport.Reset()
			transport.dropNext(ct.server + "/v2/auth/pairing/nonce")
			_, err = invite.WaitForDevice(ctx)
			require.ErrorIs(t, err, io.ErrUnexpectedEOF)
			invited, err := invite.WaitForDevice(ctx)
			require.NoError(t, err)
			require.Equal(t, device.code(t), invited.Code)
			require.Equal(t, 2, ct.transport.Calls("/v2/auth/pairing/nonce"))

			transport.dropNext(ct.server + "/v2/auth/pairing/complete")
			if test.dropStatus {
				payload, pErr := protocolv2.ParsePairingPayload(invite.Payload())
				require.NoError(t, pErr)
				transport.dropNext(ct.server + "/v2/auth/pairing/" + payload.SessionID)
			}
			result, err := invite.Confirm(ctx, "", "")
			if test.dropStatus {
				require.ErrorIs(t, err, io.ErrUnexpectedEOF)
				phone.Lock()
				result, err = invite.Confirm(ctx, "", "")
			}
			require.NoError(t, err)
			assert.Equal(t, invited.CredentialID, result.CredentialID)
			assert.Equal(t, 1, ct.transport.Calls("/v2/auth/pairing/complete"))

			joined := device.account(t)
			assert.Equal(t, result.CredentialID, joined.CredentialID())
			creds, err := phone.ListCredentials(ctx)
			require.NoError(t, err)
			require.Len(t, creds, 3)
			cred, err := ct.srv.db.AuthStore().GetCredentialForUser(ctx, user.userID, result.CredentialID)
			require.NoError(t, err)
			require.NotNil(t, cred)
			assert.Equal(t, cred.ID, result.ID)

			events := auditByType(t, ct.srv, user.userID, db.AuditAuthPairingComplete)
			require.Len(t, events, 2)
			for _, event := range events {
				assert.Equal(t, db.AuditOutcomeSuccess, event.Outcome)
			}
		})
	}
}

func TestClientLibSessionSigningKeys(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-signing-keys.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "")
	ctx := t.Context()

	account := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")
	_, err := account.Unlock(ctx, "")
	require.NoError(t, err)

	published, err := account.CreateSigningKey(ctx, "Releases", "es256", true)
	require.NoError(t, err)
	assert.Equal(t, "releases", published.KeyLabel)
	assert.Equal(t, protocolv2.SigningAlgES256, published.Algorithm)
	assert.True(t, published.Published)
	assert.True(t, published.HasProof)
	assert.True(t, published.PossessionVerified)

	hidden, err := account.CreateSigningKey(ctx, "ssh", protocolv2.SigningAlgEd25519, false)
	require.NoError(t, err)
	assert.False(t, hidden.Published)
	assert.False(t, hidden.HasProof)
	assert.False(t, hidden.PossessionVerified)

	// Simulate a v2 migrated unpublished row that has an anchor-only proof without verified possession
	_, err = ct.srv.db.Exec(ctx,
		`UPDATE v2_published_signing_keys
			SET publication_payload = 'legacy-payload', publication_signature_es384 = 'legacy-es', publication_signature_mldsa87 = 'legacy-ml', possession_verified = false
			WHERE id = $1 AND user_id = $2`,
		hidden.ID, u.userID,
	)
	require.NoError(t, err)

	keys, err := account.ListSigningKeys(ctx)
	require.NoError(t, err)
	assert.Len(t, keys, 2)

	detail, err := account.GetSigningKey(ctx, hidden.ID)
	require.NoError(t, err)
	assert.Contains(t, detail.PEM, "PUBLIC KEY")
	assert.True(t, detail.HasProof)
	assert.False(t, detail.PossessionVerified)

	cli, err := clientcore.NewClient(clientcore.Config{
		Server:            ct.server,
		RequestKey:        u.requestKey,
		UserID:            u.userID,
		AnchorFingerprint: u.fingerprint,
		HTTPClient:        clientForListener(ct.srv.appListener),
	})
	require.NoError(t, err)
	key, err := cli.SigningPublicKey(ctx, "releases", protocolv2.SigningAlgES256)
	require.NoError(t, err)
	assert.Equal(t, published.ID, key.ID)

	updated, err := account.SetSigningKeyPublished(ctx, hidden.ID, true)
	require.NoError(t, err)
	assert.True(t, updated.Published)
	assert.True(t, updated.HasProof)
	assert.True(t, updated.PossessionVerified)
	_, err = cli.SigningPublicKey(ctx, "ssh", protocolv2.SigningAlgEd25519)
	require.NoError(t, err)

	err = account.DeleteSigningKey(ctx, hidden.ID)
	require.NoError(t, err)
	keys, err = account.ListSigningKeys(ctx)
	require.NoError(t, err)
	assert.Len(t, keys, 1)
}

func TestClientLibSessionPairingEnds(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-session-pairing-ends.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "secret")
	ctx := t.Context()

	phone := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")
	_, err := phone.Unlock(ctx, "secret")
	require.NoError(t, err)

	t.Run("canceled before code", func(t *testing.T) {
		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)

		joining, err := session.Join(ctx, ct.sessionConfig(), invite.Payload(), "Alice's iPad")
		require.NoError(t, err)
		defer joining.Destroy()

		_, err = invite.WaitForDevice(ctx)
		require.NoError(t, err)
		err = invite.Cancel(ctx)
		require.NoError(t, err)

		_, err = joining.WaitForCode(ctx)
		require.ErrorIs(t, err, session.ErrPairingCanceled)
	})

	t.Run("wrong password", func(t *testing.T) {
		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		joining, err := session.Join(ctx, ct.sessionConfig(), invite.Payload(), "Alice's iPad")
		require.NoError(t, err)
		defer joining.Destroy()

		_, err = invite.WaitForDevice(ctx)
		require.NoError(t, err)

		_, err = invite.Confirm(ctx, "not the password", "")
		require.ErrorIs(t, err, session.ErrWrongPassword)
		_, err = invite.Confirm(ctx, "", "")
		require.ErrorIs(t, err, session.ErrPasswordRequired)
	})

	t.Run("already paired", func(t *testing.T) {
		cfg := ct.sessionConfig()
		ct.pairFromAccount(t, phone, "secret", cfg, "Alice's iPad")

		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		_, err = session.Join(ctx, cfg, invite.Payload(), "Alice's iPad")
		require.ErrorIs(t, err, session.ErrAccountExists)
	})

	t.Run("tampered payload", func(t *testing.T) {
		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		payload, err := protocolv2.ParsePairingPayload(invite.Payload())
		require.NoError(t, err)
		payload.AnchorFingerprint = strings.Repeat("ab", 32)
		_, err = session.Join(ctx, ct.sessionConfig(), payload.String(), "Mallory's phone")
		require.Error(t, err)
		assert.Equal(t, http.StatusBadRequest, api.StatusCode(err))
	})

	t.Run("mismatched existing anchor pin is rejected before pairing", func(t *testing.T) {
		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		cfg := ct.sessionConfig()
		err = cfg.Pins.SetPin(ct.server, u.userID, strings.Repeat("cd", 32))
		require.NoError(t, err)

		_, err = session.Join(ctx, cfg, invite.Payload(), "Alice's Mac")
		require.ErrorIs(t, err, session.ErrAnchorMismatch)
	})

	t.Run("completion requires code verification first", func(t *testing.T) {
		invite, err := phone.InviteDevice(ctx)
		require.NoError(t, err)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		joining, err := session.Join(ctx, ct.sessionConfig(), invite.Payload(), "Alice's Mac")
		require.NoError(t, err)
		defer joining.Destroy()

		_, err = joining.WaitForCompletion(ctx)
		require.ErrorContains(t, err, "verification code must be checked")
	})
}

func TestClientLibSecurityRegressions(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-regressions.db")
	u := seedClientLibUser(t, ct.srv, "user-alice", "initial-pw")
	ctx := t.Context()

	phone := ct.pairFromPasskey(t, u, ct.sessionConfig(), "Alice's iPhone")
	_, err := phone.Unlock(ctx, "initial-pw")
	require.NoError(t, err)

	goodMac := ct.pairFromAccount(t, phone, "initial-pw", ct.sessionConfig(), "Good Mac")
	tamperediPad := ct.pairFromAccount(t, phone, "initial-pw", ct.sessionConfig(), "Tampered iPad")
	unlistedMac := ct.pairFromAccount(t, phone, "initial-pw", ct.sessionConfig(), "Unlisted Mac")

	t.Run("ChangePassword skips tampered attestations and unlisted devices", func(t *testing.T) {
		// Corrupt tamperediPad's stored attestation signature in the database
		_, dbErr := ct.srv.db.Exec(ctx, `UPDATE v2_user_credentials SET attestation_signature_es384 = $1 WHERE credential_id = $2`,
			base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.ES384SignatureSize)), tamperediPad.CredentialID())
		require.NoError(t, dbErr)

		// Pass only goodMac and tamperediPad in the user-visible allowlist (omitting unlistedMac)
		changed, cErr := phone.ChangePassword(ctx, "rotated-pw", []string{goodMac.CredentialID(), tamperediPad.CredentialID()})
		require.NoError(t, cErr)
		assert.Equal(t, []string{goodMac.CredentialID()}, changed.Rewrapped)
		assert.ElementsMatch(t, []string{tamperediPad.CredentialID(), unlistedMac.CredentialID()}, changed.Skipped)

		// Unlisted Mac was not re-wrapped under rotated-pw, so it stays stale under initial-pw
		unlistedRes, uErr := unlistedMac.Unlock(ctx, "initial-pw")
		require.NoError(t, uErr)
		assert.True(t, unlistedRes.Stale)
	})

	t.Run("remotely deleted locked device cannot reuse cached wrappers", func(t *testing.T) {
		victimCfg := ct.sessionConfig()
		victim := ct.pairFromAccount(t, phone, "rotated-pw", victimCfg, "Lost Phone")
		_, uErr := victim.Unlock(ctx, "rotated-pw")
		require.NoError(t, uErr)
		victim.Lock()
		assert.True(t, victim.HasSession())

		creds, lErr := phone.ListCredentials(ctx)
		require.NoError(t, lErr)
		for _, c := range creds {
			if c.CredentialID == victim.CredentialID() {
				dErr := phone.DeleteCredential(ctx, c.ID)
				require.NoError(t, dErr)
			}
		}

		// GET /v2/auth/session returns 401 for the deleted credential, forcing login which fails
		_, uErr = victim.Unlock(ctx, "rotated-pw")
		require.ErrorIs(t, uErr, session.ErrDeviceLoginFailed)
	})

	t.Run("Approve rejects mutated displayed summary and PendingRequest exposes SigningKeyID", func(t *testing.T) {
		derived, dErr := phone.DeriveSigningKey(ctx, "ssh-laptop", protocolv2.SigningAlgEd25519)
		require.NoError(t, dErr)
		assert.Contains(t, derived.SSHPublicKey, "ssh-ed25519 ")

		// Deriving an already-stored key is idempotent
		derivedAgain, dErr := phone.DeriveSigningKey(ctx, "ssh-laptop", protocolv2.SigningAlgEd25519)
		require.NoError(t, dErr)
		assert.Equal(t, derived.ID, derivedAgain.ID)

		cli, cErr := clientcore.NewClient(clientcore.Config{
			Server:            ct.server,
			RequestKey:        u.requestKey,
			UserID:            u.userID,
			AnchorFingerprint: u.fingerprint,
			HTTPClient:        clientForListener(ct.srv.appListener),
		})
		require.NoError(t, cErr)

		state, _, _, errCh := startCLIRequestWithResult(t, cli, clientcore.Request{
			Operation: protocolv2.OperationSign,
			KeyLabel:  "ssh-laptop",
			Algorithm: protocolv2.SigningAlgEd25519,
			Value:     base64.RawURLEncoding.EncodeToString([]byte("msg")),
		})
		shown := waitForListedRequest(t, phone, state)
		pending, oErr := phone.OpenRequest(ctx, shown)
		require.NoError(t, oErr)
		assert.Equal(t, derived.ID, pending.SigningKeyID())

		mutated := *shown
		mutated.Note = "tampered by server stream"
		aErr := phone.Approve(ctx, &mutated, pending)
		require.ErrorIs(t, aErr, cryptocore.ErrRequestMismatch)

		_ = phone.Decline(ctx, state)
		<-errCh //nolint:errcheck
	})

	t.Run("superseded pairing long-poll returns 409 instead of ping-ponging", func(t *testing.T) {
		invite, iErr := phone.InviteDevice(ctx)
		require.NoError(t, iErr)
		defer func() {
			_ = invite.Cancel(context.Background())
		}()

		firstErrCh := make(chan error, 1)
		go func() {
			_, wErr := invite.WaitForDevice(ctx)
			firstErrCh <- wErr
		}()

		time.Sleep(50 * time.Millisecond)

		secondCtx, secondCancel := context.WithTimeout(ctx, 100*time.Millisecond)
		defer secondCancel()
		_, _ = invite.WaitForDevice(secondCtx)

		firstErr := <-firstErrCh
		require.Error(t, firstErr)
		assert.Equal(t, http.StatusConflict, api.StatusCode(firstErr))
	})
}

func TestClientLibMobile(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-mobile.db")
	const password = "hunter2"
	u := seedClientLibUser(t, ct.srv, "user-alice", password)
	ctx := t.Context()

	newMobileClient := func() (*mobile.Client, *mobiletest.Transport) {
		transport := mobiletest.NewTransport(clientForListener(ct.srv.appListener))
		client, err := mobile.NewClient(transport, mobiletest.KeyFactory{}, session.NewMemoryPinStore(), mobiletest.NewAccountStore())
		require.NoError(t, err)
		err = client.SetArgon2idCost(8, 1, 1)
		require.NoError(t, err)
		return client, transport
	}

	// Pair first device via mobile.Client
	phoneClient, phoneTransport := newMobileClient()
	web := ct.apiClient(t, u.token)
	created, err := web.PairingCreate(ctx, ct.server)
	require.NoError(t, err)
	invite, err := cryptocore.NewPairingInvite(ct.server, u.userID, created.SessionID, u.fingerprint)
	require.NoError(t, err)
	defer invite.Destroy()

	joining, err := phoneClient.Join(invite.Payload().Link(), "Alice's iPhone", nil)
	require.NoError(t, err)
	assert.Equal(t, u.userID, joining.UserID())
	assert.Equal(t, ct.server, joining.Server())

	var (
		wg        sync.WaitGroup
		phoneCode string
		phone     *mobile.Account
		joinErr   error
	)
	wg.Go(func() {
		defer joining.Destroy()
		phoneCode, joinErr = joining.WaitForCode(nil)
		if joinErr != nil {
			return
		}
		phone, joinErr = joining.WaitForCompletion(nil)
	})

	res, err := web.PairingGet(ctx, created.SessionID, protocolv2.PairingStatusCreated)
	require.NoError(t, err)
	err = invite.AcceptHello(res.Hello)
	require.NoError(t, err)
	nonce, nonceMAC, webCode, err := invite.NewNonce()
	require.NoError(t, err)
	err = web.PairingNonce(ctx, &protocolv2.PairingNonceRequest{SessionID: created.SessionID, Nonce: nonce, NonceMAC: nonceMAC})
	require.NoError(t, err)
	info, err := web.Session(ctx)
	require.NoError(t, err)
	keys := u.keys(t)
	defer keys.Destroy()
	complete, err := invite.Complete(keys, "Alice's iPhone", password, testClientLibArgon2idCost, info.CredentialWrappedKeyEpoch, time.Now())
	require.NoError(t, err)
	_, err = web.PairingComplete(ctx, complete)
	require.NoError(t, err)

	wg.Wait()
	require.NoError(t, joinErr)
	assert.Equal(t, webCode, phoneCode)

	// Verify error codes on unlock
	assert.Equal(t, mobile.PasswordRequirementUnknown, phone.PasswordRequirement())
	_, err = phone.Unlock("", nil)
	require.Error(t, err)
	assert.Equal(t, mobile.ErrorCodePasswordRequired, mobile.ErrorCode(err.Error()))
	assert.Equal(t, mobile.PasswordRequirementRequired, phone.PasswordRequirement())
	_, err = phone.Unlock("wrong", nil)
	assert.Equal(t, mobile.ErrorCodeWrongPassword, mobile.ErrorCode(err.Error()))
	unlocked, err := phone.Unlock(password, nil)
	require.NoError(t, err)
	assert.False(t, unlocked.LoggedIn)
	assert.True(t, phone.IsUnlocked())

	var infoOut struct {
		UserID string `json:"userId"`
	}
	infoJSON, err := phone.InfoJSON(nil)
	require.NoError(t, err)
	err = json.Unmarshal([]byte(infoJSON), &infoOut)
	require.NoError(t, err)
	assert.Equal(t, u.userID, infoOut.UserID)

	list, err := phone.ListRequestsJSON(nil)
	require.NoError(t, err)
	assert.JSONEq(t, `[]`, list)

	// Watch and approve a CLI request, stopping the stream via mobile.Canceler
	cli, err := clientcore.NewClient(clientcore.Config{
		Server:            ct.server,
		RequestKey:        u.requestKey,
		UserID:            u.userID,
		AnchorFingerprint: u.fingerprint,
		HTTPClient:        clientForListener(ct.srv.appListener),
	})
	require.NoError(t, err)
	state, code, resultCh, errCh := startCLIRequestWithResult(t, cli, clientcore.Request{
		Operation: protocolv2.OperationEncrypt,
		KeyLabel:  "backups",
		Algorithm: "A256GCM",
		Value:     base64.RawURLEncoding.EncodeToString([]byte("hello")),
	})

	canceler := mobile.NewCanceler()
	var requestJSON string
	err = phone.WatchRequests(mobiletest.RequestHandler(func(item string) error {
		var summary cryptocore.RequestSummary
		rErr := json.Unmarshal([]byte(item), &summary)
		if rErr != nil {
			return rErr
		}
		if summary.State == state {
			requestJSON = item
			canceler.Cancel()
		}
		return nil
	}), canceler)
	require.Error(t, err)
	assert.Equal(t, mobile.ErrorCodeCanceled, mobile.ErrorCode(err.Error()))
	require.NotEmpty(t, requestJSON)
	assert.NotEmpty(t, phoneTransport.Canceled)

	pending, err := phone.OpenRequest(requestJSON, nil)
	require.NoError(t, err)
	assert.Equal(t, code.Text(), pending.VerificationCodeText())
	assert.Equal(t, code.Emoji(), pending.VerificationCodeEmoji())
	assert.JSONEq(t, requestJSON, pending.SummaryJSON())

	err = phone.Approve(requestJSON, pending, nil)
	require.NoError(t, err)
	err = <-errCh
	require.NoError(t, err)
	assert.NotEmpty(t, <-resultCh)

	_, err = phone.OpenRequest(`{"state":"x","extra":true}`, nil)
	require.ErrorContains(t, err, "unknown field")

	// Pair a second device using mobile.Client on both sides
	laptopClient, _ := newMobileClient()
	deviceInvite, err := phone.InviteDevice(nil)
	require.NoError(t, err)
	assert.Greater(t, deviceInvite.ExpiresAt(), time.Now().Unix())

	laptopJoining, err := laptopClient.Join(deviceInvite.Payload(), "Alice's Mac", nil)
	require.NoError(t, err)
	var (
		laptopCode string
		laptop     *mobile.Account
		laptopErr  error
	)
	wg.Go(func() {
		defer laptopJoining.Destroy()
		laptopCode, laptopErr = laptopJoining.WaitForCode(nil)
		if laptopErr != nil {
			return
		}
		laptop, laptopErr = laptopJoining.WaitForCompletion(nil)
	})

	invited, err := deviceInvite.WaitForDevice(nil)
	require.NoError(t, err)
	assert.Equal(t, "Alice's Mac", invited.Name)
	err = deviceInvite.Confirm(password, "", nil)
	require.NoError(t, err)
	wg.Wait()
	require.NoError(t, laptopErr)
	assert.Equal(t, invited.Code, laptopCode)
	assert.Equal(t, invited.CredentialID, laptop.CredentialID())

	_, err = laptop.Unlock(password, nil)
	require.NoError(t, err)

	// Verify Canceler aborts an active pairing long-poll
	idleInvite, err := phone.InviteDevice(nil)
	require.NoError(t, err)
	waitCanceler := mobile.NewCanceler()
	time.AfterFunc(100*time.Millisecond, waitCanceler.Cancel)
	_, err = idleInvite.WaitForDevice(waitCanceler)
	require.Error(t, err)
	assert.Equal(t, mobile.ErrorCodeCanceled, mobile.ErrorCode(err.Error()))
	err = idleInvite.Cancel(nil)
	require.NoError(t, err)

	// Rotate password and remove second device
	changed, err := phone.ChangePasswordJSON("new password", `["`+laptop.CredentialID()+`"]`, nil)
	require.NoError(t, err)
	assert.JSONEq(t, `{"rewrapped":["`+laptop.CredentialID()+`"],"skipped":[]}`, changed)

	laptop.Lock()
	_, err = laptop.Unlock("new password", nil)
	require.NoError(t, err)

	creds, err := phone.ListCredentialsJSON(nil)
	require.NoError(t, err)
	var credList []map[string]any
	err = json.Unmarshal([]byte(creds), &credList)
	require.NoError(t, err)
	assert.Len(t, credList, 3)

	err = laptop.RemoveAccount(nil)
	require.NoError(t, err)
	_, err = laptopClient.Open(ct.server, u.userID)
	require.Error(t, err)
	assert.Equal(t, mobile.ErrorCodeNoAccount, mobile.ErrorCode(err.Error()))
}

func TestClientLibEndToEnd(t *testing.T) {
	ct := newClientLibTest(t, "clientlib-e2e.db")
	const password = "correct horse battery staple"
	u := seedClientLibUser(t, ct.srv, "user-alice", password)
	ctx := t.Context()

	// Pair first device and verify cached wrappers across password retries
	cfgA := ct.sessionConfig()
	phone := ct.pairFromPasskey(t, u, cfgA, "Alice's iPhone")
	pin, err := cfgA.Pins.GetPin(ct.server, u.userID)
	require.NoError(t, err)
	require.Equal(t, u.fingerprint, pin)

	_, known := phone.PasswordRequired()
	assert.False(t, known)

	_, err = phone.Unlock(ctx, "")
	require.ErrorIs(t, err, session.ErrPasswordRequired)
	required, known := phone.PasswordRequired()
	assert.True(t, known)
	assert.True(t, required)

	ct.transport.Reset()
	_, err = phone.Unlock(ctx, "wrong password")
	require.ErrorIs(t, err, session.ErrWrongPassword)
	res, err := phone.Unlock(ctx, password)
	require.NoError(t, err)
	assert.False(t, res.LoggedIn)
	assert.False(t, res.Stale)
	assert.Zero(t, ct.transport.Calls("/v2/auth/device/login/finish"))

	// Pair second device from the first device
	cfgB := ct.sessionConfig()
	laptop := ct.pairFromAccount(t, phone, password, cfgB, "Alice's Mac")
	res, err = laptop.Unlock(ctx, password)
	require.NoError(t, err)
	assert.True(t, res.LoggedIn)

	creds, err := phone.ListCredentials(ctx)
	require.NoError(t, err)
	require.Len(t, creds, 3)

	// Encrypt via CLI on first device and decrypt via CLI on second device
	cli, err := clientcore.NewClient(clientcore.Config{
		Server:            ct.server,
		RequestKey:        u.requestKey,
		UserID:            u.userID,
		AnchorFingerprint: u.fingerprint,
		HTTPClient:        clientForListener(ct.srv.appListener),
	})
	require.NoError(t, err)

	plaintext := []byte("the launch codes")
	encrypted := approveCLIRequest(t, cli, phone, clientcore.Request{
		Operation: protocolv2.OperationEncrypt,
		KeyLabel:  "backups",
		Algorithm: "A256GCM",
		Note:      "nightly backup",
		Value:     base64.RawURLEncoding.EncodeToString(plaintext),
	})
	var encryptResult struct {
		Value string `json:"value"`
		Nonce string `json:"nonce"`
		Tag   string `json:"tag"`
	}
	err = json.Unmarshal(encrypted, &encryptResult)
	require.NoError(t, err)
	require.NotEmpty(t, encryptResult.Value)

	decrypted := approveCLIRequest(t, cli, laptop, clientcore.Request{
		Operation: protocolv2.OperationDecrypt,
		KeyLabel:  "backups",
		Algorithm: "A256GCM",
		Value:     encryptResult.Value,
		Nonce:     encryptResult.Nonce,
		Tag:       encryptResult.Tag,
	})
	var decryptResult struct {
		Value string `json:"value"`
	}
	err = json.Unmarshal(decrypted, &decryptResult)
	require.NoError(t, err)
	value, err := base64.RawURLEncoding.DecodeString(decryptResult.Value)
	require.NoError(t, err)
	assert.Equal(t, plaintext, value)

	t.Run("decline", func(t *testing.T) {
		state, errCh := startCLIRequest(t, cli, clientcore.Request{
			Operation: protocolv2.OperationEncrypt,
			KeyLabel:  "backups",
			Algorithm: "A256GCM",
			Value:     base64.RawURLEncoding.EncodeToString([]byte("no")),
		})
		err := phone.Decline(t.Context(), state)
		require.NoError(t, err)
		err = <-errCh
		require.Error(t, err)
	})

	// Rotate password on first device and verify both devices unlock under the new password
	changed, err := phone.ChangePassword(ctx, "a new password", []string{laptop.CredentialID()})
	require.NoError(t, err)
	assert.Equal(t, []string{laptop.CredentialID()}, changed.Rewrapped)
	assert.Empty(t, changed.Skipped)

	phone.Lock()
	ct.transport.Reset()
	_, err = phone.Unlock(ctx, password)
	require.ErrorIs(t, err, session.ErrWrongPassword)
	res, err = phone.Unlock(ctx, "a new password")
	require.NoError(t, err)
	assert.False(t, res.LoggedIn)
	assert.Zero(t, ct.transport.Calls("/v2/auth/device/login/finish"))

	laptop.Lock()
	ct.transport.Reset()
	res, err = laptop.Unlock(ctx, "a new password")
	require.NoError(t, err)
	assert.True(t, res.LoggedIn)
	assert.False(t, res.Stale)
	assert.Equal(t, 1, ct.transport.Calls("/v2/auth/device/login/finish"))

	// Verify cold-start unlock after reopening from persistent state
	restarted, err := session.Open(cfgA, ct.server, u.userID)
	require.NoError(t, err)
	res, err = restarted.Unlock(ctx, "a new password")
	require.NoError(t, err)
	assert.True(t, res.LoggedIn)

	approveCLIRequest(t, cli, restarted, clientcore.Request{
		Operation: protocolv2.OperationEncrypt,
		KeyLabel:  "backups",
		Algorithm: "A256GCM",
		Value:     base64.RawURLEncoding.EncodeToString(plaintext),
	})
}

func startCLIRequest(t *testing.T, cli *clientcore.Client, req clientcore.Request) (string, <-chan error) {
	t.Helper()

	state, _, _, errCh := startCLIRequestWithResult(t, cli, req)
	return state, errCh
}

func startCLIRequestWithResult(t *testing.T, cli *clientcore.Client, req clientcore.Request) (string, protocolv2.VerificationCode, <-chan []byte, <-chan error) {
	t.Helper()

	type submitted struct {
		state string
		code  protocolv2.VerificationCode
	}
	submittedCh := make(chan submitted, 1)
	resultCh := make(chan []byte, 1)
	errCh := make(chan error, 1)

	req.Timeout = time.Minute
	req.OnSubmitted = func(state string, code protocolv2.VerificationCode) {
		submittedCh <- submitted{state: state, code: code}
	}

	ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
	go func() {
		defer cancel()

		res, err := cli.Execute(ctx, req)
		if err != nil {
			errCh <- err
			return
		}
		resultCh <- res.Payload
		errCh <- nil
	}()

	select {
	case s := <-submittedCh:
		return s.state, s.code, resultCh, errCh
	case err := <-errCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for request submission")
	}
	return "", "", nil, nil
}

func approveCLIRequest(t *testing.T, cli *clientcore.Client, account *session.Account, req clientcore.Request) []byte {
	t.Helper()

	state, code, resultCh, errCh := startCLIRequestWithResult(t, cli, req)
	require.NotEmpty(t, code)

	shown := waitForListedRequest(t, account, state)
	assert.Equal(t, req.Operation, shown.Operation)
	assert.Equal(t, req.Note, shown.Note)

	pending, err := account.OpenRequest(t.Context(), shown)
	require.NoError(t, err)
	assert.Equal(t, code, pending.VerificationCode())

	err = account.Approve(t.Context(), shown, pending)
	require.NoError(t, err)

	select {
	case err = <-errCh:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("timed out waiting for CLI result")
	}
	return <-resultCh
}

func waitForListedRequest(t *testing.T, account *session.Account, state string) *cryptocore.RequestSummary {
	t.Helper()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	var found *cryptocore.RequestSummary
	errFound := errors.New("found")
	err := account.WatchRequests(ctx, func(item *cryptocore.RequestSummary) error {
		if item.State == state && item.Status == "pending" {
			found = item
			return errFound
		}
		return nil
	})
	require.ErrorIs(t, err, errFound)
	require.NotNil(t, found, "request not received on stream")

	return found
}
