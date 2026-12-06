package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"maps"
	"net/http"
	"strconv"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// testWebAuthnConfig is the configuration that makes the server's relying party match the software passkeys of the tests
func testWebAuthnConfig() map[string]any {
	return map[string]any{
		"baseUrl":         testWebAuthnOrigin,
		"webauthnRpId":    testWebAuthnRPID,
		"webauthnOrigins": []string{testWebAuthnOrigin},
	}
}

// testPasskeyUser is a ready user whose passkey is a software authenticator, so tests can confirm sensitive actions with real assertions
type testPasskeyUser struct {
	user         *db.User
	cookie       *http.Cookie
	passkey      *testPasskey
	credentialID string
	userHandle   []byte
	anchor       *testAnchorKeyPair
}

// seedV2PasskeyUser creates a ready user with one software passkey and an anchor, and a session signed in with that passkey
// The server must use testWebAuthnConfig
func seedV2PasskeyUser(t *testing.T, srv *Server, userID string, displayName string) *testPasskeyUser {
	t.Helper()

	pk := newTestPasskey(t, webauthncose.AlgES256)
	credentialID := base64.RawURLEncoding.EncodeToString(pk.credentialID)
	seedV2User(t, srv, userID, displayName, credentialID, testStoredCredentialJSON(t, pk), 0)
	anchor := seedV2AnchorForUser(t, srv, userID)

	user, err := srv.db.AuthStore().GetUserByID(t.Context(), userID)
	require.NoError(t, err)

	return &testPasskeyUser{
		user:         user,
		cookie:       testSessionCookie(t, user, credentialID),
		passkey:      pk,
		credentialID: credentialID,
		userHandle:   []byte("webauthn-" + userID),
		anchor:       anchor,
	}
}

// addPasskey registers another software passkey for the user, directly in the database
func (u *testPasskeyUser) addPasskey(t *testing.T, srv *Server) *testPasskey {
	t.Helper()

	pk := newTestPasskey(t, webauthncose.AlgES256)
	err := srv.db.AuthStore().AddCredential(t.Context(), db.AddCredentialInput{
		UserID:            u.user.ID,
		CredentialID:      base64.RawURLEncoding.EncodeToString(pk.credentialID),
		DisplayName:       "Second passkey",
		PublicKey:         testStoredCredentialJSON(t, pk),
		WrappedPrimaryKey: testValidWrappedPrimaryKeyEnvelope(t),
		WrappedAnchorKey:  testValidWrappedAnchorEnvelope(t),
		WrappedKeyEpoch:   u.user.WrappedKeyEpoch,
	})
	require.NoError(t, err)

	return pk
}

// confirm begins the passkey assertion that authorizes the action, and returns the request field with the assertion of the user's passkey, and the challenge it signed
func (u *testPasskeyUser) confirm(t *testing.T, client *http.Client, action reauthAction) (map[string]any, string) {
	t.Helper()

	return u.confirmWith(t, client, action, u.passkey)
}

// confirmWith is like confirm, but the assertion is made with the given passkey
func (u *testPasskeyUser) confirmWith(t *testing.T, client *http.Client, action reauthAction, pk *testPasskey) (map[string]any, string) {
	t.Helper()

	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": action}, u.cookie)
	require.Equal(t, http.StatusOK, res.StatusCode, "reauth/begin failed: %v", res.Body)

	challenge := stringField(t, res.Body, "challenge")
	return map[string]any{
		"challengeId": stringField(t, res.Body, "challengeId"),
		"credential":  pk.assertionResponse(t, challenge, u.userHandle),
	}, challenge
}

// wrappedKeyUpdateBody returns a valid request to update the wrapped keys of the passkey the user signed in with
func (u *testPasskeyUser) wrappedKeyUpdateBody(t *testing.T, client *http.Client) map[string]any {
	t.Helper()

	reauth, challenge := u.confirm(t, client, reauthActionUpdateWrappedKey)
	wrappedPrimaryKey := testValidWrappedPrimaryKeyEnvelope(t)
	wrappedAnchorKey := testValidWrappedAnchorEnvelope(t)
	sigEs, sigMl := signHybridMessage(t, u.anchor, protocolv2.CanonicalWrappedKeyUpdateMessage(&protocolv2.WrappedKeyUpdatePayload{
		UserID:                u.user.ID,
		CredentialID:          u.credentialID,
		WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash(wrappedPrimaryKey),
		WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash(wrappedAnchorKey),
		Challenge:             challenge,
		V:                     protocolv2.WrappedKeyUpdateVersion,
	}))

	return map[string]any{
		"credentialId":      u.credentialID,
		"wrappedPrimaryKey": wrappedPrimaryKey,
		"wrappedAnchorKey":  wrappedAnchorKey,
		"advanceEpoch":      true,
		"signatureEs384":    sigEs,
		"signatureMldsa87":  sigMl,
		"reauth":            reauth,
	}
}

// testStoredCredentialJSON returns the WebAuthn credential the server stores for a software passkey
func testStoredCredentialJSON(t *testing.T, pk *testPasskey) string {
	t.Helper()

	out, err := json.Marshal(webauthnlib.Credential{
		ID:              pk.credentialID,
		PublicKey:       pk.coseKey,
		AttestationType: "none",
		Flags: webauthnlib.CredentialFlags{
			UserPresent:    true,
			UserVerified:   true,
			BackupEligible: true,
			BackupState:    true,
		},
	})
	require.NoError(t, err)
	return string(out)
}

// deniedReauthReasons returns the reasons of the denied audit events of the given type
func deniedReauthReasons(t *testing.T, srv *Server, userID string, eventType db.EventType) []string {
	t.Helper()

	events, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{UserID: userID, EventTypes: []db.EventType{eventType}}, 100, "")
	require.NoError(t, err)

	var reasons []string
	for _, e := range events {
		if e.Outcome != db.AuditOutcomeDenied {
			continue
		}
		var meta map[string]any
		err = json.Unmarshal(e.Metadata, &meta)
		require.NoError(t, err)
		reason, _ := meta["reason"].(string)
		reasons = append(reasons, reason)
	}
	return reasons
}

func TestServerV2ReauthBegin(t *testing.T) {
	setTestConfig(t, "v2-reauth-begin.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	alice.addPasskey(t, srv)

	t.Run("requires user verification and allows every passkey", func(t *testing.T) {
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": reauthActionDeleteCredential}, alice.cookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		assert.NotEmpty(t, res.Body["challengeId"])
		assert.NotEmpty(t, res.Body["challenge"])

		options, _ := res.Body["options"].(map[string]any)
		publicKey, _ := options["publicKey"].(map[string]any)
		require.NotNil(t, publicKey)
		assert.Equal(t, "required", publicKey["userVerification"])
		allowed, _ := publicKey["allowCredentials"].([]any)
		assert.Len(t, allowed, 2)
	})

	t.Run("allows only the signed-in passkey to update its wrapped keys", func(t *testing.T) {
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": reauthActionUpdateWrappedKey}, alice.cookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		options, _ := res.Body["options"].(map[string]any)
		publicKey, _ := options["publicKey"].(map[string]any)
		allowed, _ := publicKey["allowCredentials"].([]any)
		require.Len(t, allowed, 1)
		desc, _ := allowed[0].(map[string]any)
		assert.Equal(t, alice.credentialID, desc["id"])
	})

	t.Run("rejects invalid actions", func(t *testing.T) {
		for _, action := range []string{"", "login", "update-display-name"} {
			res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": action}, alice.cookie)
			require.Equal(t, http.StatusBadRequest, res.StatusCode, "action %q", action)
		}
	})

	t.Run("requires a session", func(t *testing.T) {
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": reauthActionAllowedIPs}, nil)
		require.Equal(t, http.StatusUnauthorized, res.StatusCode)
	})
}

func TestServerV2ReauthVerification(t *testing.T) {
	setTestConfig(t, "v2-reauth-verify.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	bob := seedV2PasskeyUser(t, srv, "user-bob", "Bob")

	setIPs := func(t *testing.T, reauth any) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/allowed-ips", map[string]any{
			"allowedIps": []string{"10.0.0.1"},
			"reauth":     reauth,
		}, alice.cookie)
	}

	t.Run("a session alone is denied and audited", func(t *testing.T) {
		res := setIPs(t, nil)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "confirmed with a passkey")
		assert.Contains(t, deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange), reauthDeniedMissing)
	})

	t.Run("a confirmation is accepted once only", func(t *testing.T) {
		reauth, _ := alice.confirm(t, client, reauthActionAllowedIPs)
		res := setIPs(t, reauth)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		res = setIPs(t, reauth)
		require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
		assert.Contains(t, deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange), reauthDeniedInvalidChallenge)
	})

	t.Run("too many allowed IPs are rejected", func(t *testing.T) {
		ips := make([]string, 0, db.MaxAllowedIPs+1)
		for i := range db.MaxAllowedIPs + 1 {
			ips = append(ips, "10.0.1."+strconv.Itoa(i))
		}

		reauth, _ := alice.confirm(t, client, reauthActionAllowedIPs)
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/allowed-ips", map[string]any{
			"allowedIps": ips,
			"reauth":     reauth,
		}, alice.cookie)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "at most 32 allowed IP addresses or ranges")
	})

	t.Run("a confirmation for another action is rejected", func(t *testing.T) {
		reauth, _ := alice.confirm(t, client, reauthActionRegenerateRequestKey)
		res := setIPs(t, reauth)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange), reauthDeniedWrongAction)
	})

	t.Run("a new confirmation replaces the previous one", func(t *testing.T) {
		first, _ := alice.confirm(t, client, reauthActionAllowedIPs)
		_, _ = alice.confirm(t, client, reauthActionAllowedIPs)
		res := setIPs(t, first)
		require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	})

	t.Run("another user's passkey is rejected", func(t *testing.T) {
		reauth, _ := alice.confirmWith(t, client, reauthActionAllowedIPs, bob.passkey)
		res := setIPs(t, reauth)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
		assert.Contains(t, deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange), reauthDeniedVerificationFailed)
	})

	t.Run("a passkey used without user verification is rejected", func(t *testing.T) {
		alice.passkey.skipUserVerification = true
		defer func() {
			alice.passkey.skipUserVerification = false
		}()

		reauth, _ := alice.confirm(t, client, reauthActionAllowedIPs)
		res := setIPs(t, reauth)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
	})

	t.Run("a replayed sign count is rejected", func(t *testing.T) {
		reauth, _ := alice.confirm(t, client, reauthActionAllowedIPs)
		res := setIPs(t, reauth)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		// A cloned authenticator would report a sign count that was already used
		alice.passkey.signCount--
		reauth, _ = alice.confirm(t, client, reauthActionAllowedIPs)
		res = setIPs(t, reauth)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
		assert.Contains(t, deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange), reauthDeniedSignCount)
	})

	t.Run("the audit event records the passkey that confirmed the action", func(t *testing.T) {
		events, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{UserID: alice.user.ID, EventTypes: []db.EventType{db.AuditAuthAllowedIPsChange}}, 100, "")
		require.NoError(t, err)

		var found bool
		for _, e := range events {
			if e.Outcome != db.AuditOutcomeSuccess {
				continue
			}
			var meta map[string]any
			err = json.Unmarshal(e.Metadata, &meta)
			require.NoError(t, err)
			assert.Equal(t, alice.credentialID, meta["reauthCredentialId"])
			found = true
		}
		assert.True(t, found)
	})
}

// TestServerV2ReauthRequiredForSensitiveActions checks that each sensitive action is denied with a session alone, and allowed with a fresh passkey assertion
func TestServerV2ReauthRequiredForSensitiveActions(t *testing.T) {
	setTestConfig(t, "v2-reauth-actions.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	alice.addPasskey(t, srv)

	// Deleting a passkey takes the ID of its record
	creds, err := srv.db.AuthStore().ListCredentials(t.Context(), alice.user.ID)
	require.NoError(t, err)
	require.Len(t, creds, 2)
	var firstRecordID, secondRecordID string
	for _, c := range creds {
		if c.CredentialID == alice.credentialID {
			firstRecordID = c.ID
		} else {
			secondRecordID = c.ID
		}
	}

	// Seed a trusted issuer to remove
	seededIssuer, err := db.ExecuteInTransaction(t.Context(), srv.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.RequestOIDCIssuer, error) {
		added, _, aErr := tx.AuthStore().AddRequestOIDCIssuer(ctx, alice.user.ID, db.AddRequestOIDCIssuerInput{
			Issuer:   "https://issuer.example.com",
			Audience: testOIDCAudience,
			Subject:  "seeded",
		})
		return added, aErr
	})
	require.NoError(t, err)

	tests := []struct {
		action    reauthAction
		path      string
		body      map[string]any
		eventType db.EventType
	}{
		{reauthActionAllowedIPs, "/v2/auth/allowed-ips", map[string]any{"allowedIps": []string{}}, db.AuditAuthAllowedIPsChange},
		{reauthActionRegenerateRequestKey, "/v2/auth/regenerate-request-key", map[string]any{}, db.AuditAuthRequestKeyRegen},
		{reauthActionRequestAuthMethods, "/v2/auth/request-auth-methods", map[string]any{"requestKeyEnabled": true, "requestOidcEnabled": true}, db.AuditAuthRequestAuthMethods},
		{reauthActionAddRequestOIDCIssuer, "/v2/auth/request-oidc-issuers/add", map[string]any{
			"issuer":   "https://token.actions.githubusercontent.com",
			"audience": testOIDCAudience,
			"subject":  "repo:example/app:ref:refs/tags/*",
		}, db.AuditAuthOIDCIssuerAdd},
		{reauthActionDeleteRequestOIDCIssuer, "/v2/auth/request-oidc-issuers/delete", map[string]any{"id": seededIssuer.ID}, db.AuditAuthOIDCIssuerDelete},
		{reauthActionDeleteCredential, "/v2/auth/credentials/delete", map[string]any{"id": secondRecordID}, db.AuditAuthCredentialDelete},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			res := doSignupTestRequest(t, client, http.MethodPost, tt.path, tt.body, alice.cookie)
			require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
			assert.Equal(t, []string{reauthDeniedMissing}, deniedReauthReasons(t, srv, alice.user.ID, tt.eventType))

			reauth, _ := alice.confirm(t, client, tt.action)
			body := map[string]any{"reauth": reauth}
			maps.Copy(body, tt.body)
			res = doSignupTestRequest(t, client, http.MethodPost, tt.path, body, alice.cookie)
			require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		})
	}

	// The passkey was deleted
	creds, err = srv.db.AuthStore().ListCredentials(t.Context(), alice.user.ID)
	require.NoError(t, err)
	require.Len(t, creds, 1)
	assert.Equal(t, alice.credentialID, creds[0].CredentialID)

	t.Run("the last passkey can't be deleted", func(t *testing.T) {
		reauth, _ := alice.confirm(t, client, reauthActionDeleteCredential)
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/delete", map[string]any{"id": firstRecordID, "reauth": reauth}, alice.cookie)
		require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	})

	t.Run("only the seeded issuer was removed", func(t *testing.T) {
		user, err := srv.db.AuthStore().GetUserByID(t.Context(), alice.user.ID)
		require.NoError(t, err)
		require.Len(t, user.RequestOIDC, 1)
		assert.NotEqual(t, seededIssuer.ID, user.RequestOIDC[0].ID)
	})
}

func TestServerV2UpdateWrappedKey(t *testing.T) {
	setTestConfig(t, "v2-wrapped-key.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)
	as := srv.db.AuthStore()

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	second := alice.addPasskey(t, srv)

	update := func(t *testing.T, body map[string]any) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", body, alice.cookie)
	}

	t.Run("successful update", func(t *testing.T) {
		body := alice.wrappedKeyUpdateBody(t, client)
		res := update(t, body)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		require.Equal(t, true, res.Body["ok"])

		user, err := as.GetUserByID(t.Context(), alice.user.ID)
		require.NoError(t, err)
		require.EqualValues(t, 2, user.WrappedKeyEpoch)

		cred, err := as.GetCredentialForUser(t.Context(), alice.user.ID, alice.credentialID)
		require.NoError(t, err)
		assert.Equal(t, body["wrappedPrimaryKey"], cred.WrappedPrimaryKey)
		assert.Equal(t, body["wrappedAnchorKey"], cred.WrappedAnchorKey)
		assert.EqualValues(t, 2, cred.WrappedKeyEpoch)
	})

	t.Run("the request can't be replayed", func(t *testing.T) {
		body := alice.wrappedKeyUpdateBody(t, client)
		res := update(t, body)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		res = update(t, body)
		require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	})

	t.Run("requires a passkey confirmation", func(t *testing.T) {
		body := alice.wrappedKeyUpdateBody(t, client)
		delete(body, "reauth")
		res := update(t, body)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
	})

	t.Run("only the signed-in passkey can be updated", func(t *testing.T) {
		body := alice.wrappedKeyUpdateBody(t, client)
		body["credentialId"] = base64.RawURLEncoding.EncodeToString(second.credentialID)
		res := update(t, body)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
	})

	t.Run("the signature must cover the wrappers that are sent", func(t *testing.T) {
		body := alice.wrappedKeyUpdateBody(t, client)
		body["wrappedPrimaryKey"] = testValidWrappedPrimaryKeyEnvelope(t)
		res := update(t, body)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "signature verification failed")
	})

	t.Run("the signature must cover the challenge of the confirmation", func(t *testing.T) {
		// Sign the update over one challenge, then send it with the assertion of another
		body := alice.wrappedKeyUpdateBody(t, client)
		other, _ := alice.confirm(t, client, reauthActionUpdateWrappedKey)
		body["reauth"] = other
		res := update(t, body)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "signature verification failed")
	})

	t.Run("a signature from another anchor is rejected", func(t *testing.T) {
		mallory := seedV2PasskeyUser(t, srv, "user-mallory", "Mallory")
		realAnchor := alice.anchor
		alice.anchor = mallory.anchor
		defer func() {
			alice.anchor = realAnchor
		}()

		body := alice.wrappedKeyUpdateBody(t, client)
		res := update(t, body)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
	})

	t.Run("blocked while a passkey registration is in progress", func(t *testing.T) {
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/add/begin", map[string]any{"credentialName": "New"}, alice.cookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		body := alice.wrappedKeyUpdateBody(t, client)
		res = update(t, body)
		require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "passkey registration is in progress")
	})

	// None of the rejected requests changed the stored wrappers or the epoch
	user, err := as.GetUserByID(t.Context(), alice.user.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 3, user.WrappedKeyEpoch)
}

// TestServerV2UpdateWrappedKeyRejectsInvalidWrappers checks that a passkey's wrappers can't be replaced with values the browser can't unwrap
// It's separate from TestServerV2UpdateWrappedKey so each test stays within the rate limit of the auth routes
func TestServerV2UpdateWrappedKeyRejectsInvalidWrappers(t *testing.T) {
	setTestConfig(t, "v2-wrapped-key-invalid.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")

	update := func(t *testing.T, body map[string]any) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", body, alice.cookie)
	}

	passwordEnvelope := func(m, iterations, p int) string {
		b, err := json.Marshal(map[string]any{
			"v":                1,
			"passwordRequired": true,
			"argon2id":         map[string]any{"m": m, "t": iterations, "p": p, "salt": base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
			"nonce":            base64.RawURLEncoding.EncodeToString(make([]byte, 12)),
			"ciphertext":       base64.RawURLEncoding.EncodeToString(make([]byte, 48)),
		})
		require.NoError(t, err)
		return base64.RawURLEncoding.EncodeToString(b)
	}

	cases := map[string]map[string]any{
		"empty primary key":             {"wrappedPrimaryKey": ""},
		"garbage primary key":           {"wrappedPrimaryKey": "new-key-blob"},
		"argon2id memory too low":       {"wrappedPrimaryKey": passwordEnvelope(4, 1, 1)},
		"argon2id memory above 256 MiB": {"wrappedPrimaryKey": passwordEnvelope(256<<10+1, 1, 1)},
		"argon2id iterations above 8":   {"wrappedPrimaryKey": passwordEnvelope(8, 9, 1)},
		"argon2id parallelism above 4":  {"wrappedPrimaryKey": passwordEnvelope(40, 1, 5)},
		"empty anchor key":              {"wrappedAnchorKey": ""},
		"garbage anchor key":            {"wrappedAnchorKey": "garbage"},
		"missing signature":             {"signatureEs384": ""},
		"truncated ML-DSA leg":          {"signatureMldsa87": "AAAA"},
		"malformed signatures":          {"signatureEs384": "x", "signatureMldsa87": "y"},
	}
	for name, override := range cases {
		t.Run(name, func(t *testing.T) {
			body := alice.wrappedKeyUpdateBody(t, client)
			maps.Copy(body, override)
			res := update(t, body)
			require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		})
	}

	// Accept valid password-protected envelopes up to the maximum Argon2id cost
	err := validateWrappedPrimaryKeyEnvelope(passwordEnvelope(8, 1, 1))
	require.NoError(t, err)
	err = validateWrappedPrimaryKeyEnvelope(passwordEnvelope(256<<10, 8, 4))
	require.NoError(t, err)

	// Nothing was changed
	user, err := srv.db.AuthStore().GetUserByID(t.Context(), alice.user.ID)
	require.NoError(t, err)
	assert.EqualValues(t, 1, user.WrappedKeyEpoch)
}

// TestServerV2SessionCredentialClaims checks that session tokens always record the credential the user signed in with and how the token is sent, which the wrapped key update and reauth rely on
func TestServerV2SessionCredentialClaims(t *testing.T) {
	setTestConfig(t, "v2-session-credential.db")

	newSession := func() *authSessionToken {
		return &authSessionToken{
			UserID:         "user-1",
			DisplayName:    "User",
			Ready:          true,
			CredentialID:   "cred-1",
			CredentialType: protocolv2.CredentialTypePasskey,
			Transport:      sessionTransportCookie,
			ExpiresAt:      time.Now().Add(time.Hour),
		}
	}

	t.Run("claims are preserved", func(t *testing.T) {
		token, err := signAuthSessionToken(newSession())
		require.NoError(t, err)

		parsed, err := parseAuthSessionToken(token)
		require.NoError(t, err)
		assert.Equal(t, "cred-1", parsed.CredentialID)
		assert.Equal(t, protocolv2.CredentialTypePasskey, parsed.CredentialType)
		assert.Equal(t, sessionTransportCookie, parsed.Transport)
	})

	t.Run("incomplete sessions are not signed", func(t *testing.T) {
		tests := map[string]func(sess *authSessionToken){
			"missing credential ID":   func(sess *authSessionToken) { sess.CredentialID = "" },
			"missing credential type": func(sess *authSessionToken) { sess.CredentialType = "" },
			"unknown credential type": func(sess *authSessionToken) { sess.CredentialType = "password" },
			"missing transport":       func(sess *authSessionToken) { sess.Transport = "" },
			"unknown transport":       func(sess *authSessionToken) { sess.Transport = "query" },
		}
		for name, change := range tests {
			t.Run(name, func(t *testing.T) {
				sess := newSession()
				change(sess)
				_, err := signAuthSessionToken(sess)
				require.Error(t, err)
			})
		}
	})

	// Tokens issued before v3 don't have these claims, so their users have to sign in again
	t.Run("tokens without the credential claims are rejected", func(t *testing.T) {
		tests := map[string]struct {
			omit    string
			wantErr bool
		}{
			"all claims":              {omit: "", wantErr: false},
			"missing credential ID":   {omit: sessionClaimCredentialID, wantErr: true},
			"missing credential type": {omit: sessionClaimCredentialType, wantErr: true},
			"missing transport":       {omit: sessionClaimTransport, wantErr: true},
		}
		for name, tc := range tests {
			t.Run(name, func(t *testing.T) {
				claims := map[string]any{
					sessionClaimUserID:         "user-1",
					sessionClaimDisplayName:    "User",
					sessionClaimReady:          true,
					sessionClaimCredentialID:   "cred-1",
					sessionClaimCredentialType: protocolv2.CredentialTypePasskey,
					sessionClaimTransport:      sessionTransportCookie,
				}
				delete(claims, tc.omit)

				now := time.Now().UTC()
				builder := jwt.NewBuilder().
					Subject("user-1").
					IssuedAt(now).
					Expiration(now.Add(time.Hour))
				for k, v := range claims {
					builder = builder.Claim(k, v)
				}
				tok, err := builder.Build()
				require.NoError(t, err)
				signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), config.Get().TokenSigningKey()))
				require.NoError(t, err)

				_, err = parseAuthSessionToken(string(signed))
				if tc.wantErr {
					require.Error(t, err)
				} else {
					require.NoError(t, err)
				}
			})
		}
	})
}
