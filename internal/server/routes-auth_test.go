package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// TestServerV2SignupFlow runs a full signup over HTTP: the user stays in the revaulter.signup actor until finalize-signup creates it in the database
func TestServerV2SignupFlow(t *testing.T) {
	setTestConfig(t, "v2-signup-flow.db", map[string]any{
		"baseUrl":         testWebAuthnOrigin,
		"webauthnRpId":    testWebAuthnRPID,
		"webauthnOrigins": []string{testWebAuthnOrigin},
	})

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)
	pk := newTestPasskey(t, webauthncose.AlgES256)

	// Register the passkey
	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": "Carol"}, nil)
	require.Equal(t, http.StatusOK, res.StatusCode)
	signupID := stringField(t, res.Body, "challengeId")
	userHandle, err := base64.RawURLEncoding.DecodeString(signupID)
	require.NoError(t, err)

	registerBody := map[string]any{
		"challengeId": signupID,
		"credential":  pk.attestationResponse(t, stringField(t, res.Body, "challenge")),
	}
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/finish", registerBody, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "register/finish failed: %v", res.Body)
	session, _ := res.Body["session"].(map[string]any)
	require.NotNil(t, session)
	userID := stringField(t, session, "userId")
	assert.Equal(t, "Carol", session["displayName"])
	assert.Empty(t, session["requestKey"])
	registerCookie := sessionCookieFromResponse(t, res)

	// The registration challenge can be used once only
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/finish", registerBody, nil)
	require.Equal(t, http.StatusConflict, res.StatusCode)

	// The user isn't in the database until the signup is finalized, and the session isn't ready
	assert.Equal(t, false, session["ready"])
	user, err := srv.db.AuthStore().GetUserByID(t.Context(), userID)
	require.NoError(t, err)
	require.Nil(t, user)
	res = doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/session", nil, registerCookie)
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, userID, res.Body["userId"])
	assert.Equal(t, false, res.Body["ready"])
	res = doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/credentials", nil, registerCookie)
	require.Equal(t, http.StatusForbidden, res.StatusCode)

	// Sign in with the passkey before the signup is finalized, as the browser does to derive the wrapping key
	loginBody := signupTestLogin(t, client, pk, userHandle)
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", loginBody, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "login/finish failed: %v", res.Body)
	assert.Equal(t, true, res.Body["authenticated"])
	assert.Empty(t, res.Body["wrappedPrimaryKey"])
	session, _ = res.Body["session"].(map[string]any)
	require.NotNil(t, session)
	assert.Equal(t, userID, session["userId"])
	assert.Equal(t, false, session["ready"])
	loginCookie := sessionCookieFromResponse(t, res)

	// The login challenge can be used once only
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", loginBody, nil)
	require.Equal(t, http.StatusConflict, res.StatusCode)

	// Finalize the signup
	credentialID := base64.RawURLEncoding.EncodeToString(pk.credentialID)
	credentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHash(pk.coseKey)
	require.NoError(t, err)
	finalizeBody := newSignupTestFinalizeBody(t, userID, credentialID, credentialPublicKeyHash)
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/finalize-signup", finalizeBody, loginCookie)
	require.Equal(t, http.StatusOK, res.StatusCode, "finalize-signup failed: %v", res.Body)
	readyCookie := sessionCookieFromResponse(t, res)

	user, err = srv.db.AuthStore().GetUserByID(t.Context(), userID)
	require.NoError(t, err)
	require.NotNil(t, user)
	assert.True(t, user.Ready)
	assert.Equal(t, "Carol", user.DisplayName)
	assert.Equal(t, signupID, user.WebAuthnUserID)

	creds, err := srv.db.AuthStore().ListCredentials(t.Context(), userID)
	require.NoError(t, err)
	require.Len(t, creds, 1)
	assert.Equal(t, credentialID, creds[0].CredentialID)
	assert.EqualValues(t, 1, creds[0].SignCount, "the sign count from the sign-in before finalize must be kept")

	for _, eventType := range []db.EventType{db.AuditAuthRegisterFinish, db.AuditAuthLoginFinish, db.AuditAuthFinalizeSignup} {
		events, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{UserID: userID, EventTypes: []db.EventType{eventType}}, 10, "")
		require.NoError(t, err)
		assert.Len(t, events, 1, "audit events of type %s", eventType)
	}

	// The ready session works, and the signup can't be finalized twice
	res = doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/session", nil, readyCookie)
	require.Equal(t, http.StatusOK, res.StatusCode)
	assert.Equal(t, true, res.Body["ready"])

	// Sessions from before the signup was finalized don't work anymore
	res = doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/session", nil, loginCookie)
	require.Equal(t, http.StatusUnauthorized, res.StatusCode)
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/finalize-signup", newSignupTestFinalizeBody(t, userID, credentialID, credentialPublicKeyHash), loginCookie)
	require.Equal(t, http.StatusConflict, res.StatusCode)

	// Signing in now uses the user in the database, which returns the wrapped primary key
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", signupTestLogin(t, client, pk, userHandle), nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "login/finish failed: %v", res.Body)
	assert.Equal(t, finalizeBody["wrappedPrimaryKey"], res.Body["wrappedPrimaryKey"])
}

// Verifies that unset disableSignup allows only one account, even across concurrent in-flight signups
func TestServerV2SignupOnlyFirstAccountByDefault(t *testing.T) {
	setTestConfig(t, "v2-signup-first-account.db", map[string]any{
		"baseUrl":         testWebAuthnOrigin,
		"webauthnRpId":    testWebAuthnRPID,
		"webauthnOrigins": []string{testWebAuthnOrigin},
	})

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	type signup struct {
		pk         *testPasskey
		signupID   string
		challenge  string
		userID     string
		userHandle []byte
	}
	begin := func(t *testing.T, name string) *signup {
		t.Helper()
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": name}, nil)
		require.Equal(t, http.StatusOK, res.StatusCode, "register/begin failed: %v", res.Body)
		su := &signup{
			pk:        newTestPasskey(t, webauthncose.AlgES256),
			signupID:  stringField(t, res.Body, "challengeId"),
			challenge: stringField(t, res.Body, "challenge"),
		}
		var err error
		su.userHandle, err = base64.RawURLEncoding.DecodeString(su.signupID)
		require.NoError(t, err)
		return su
	}
	finish := func(t *testing.T, su *signup) signupTestResponse {
		t.Helper()
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/finish", map[string]any{
			"challengeId": su.signupID,
			"credential":  su.pk.attestationResponse(t, su.challenge),
		}, nil)
		if res.StatusCode == http.StatusOK {
			session, _ := res.Body["session"].(map[string]any)
			require.NotNil(t, session)
			su.userID = stringField(t, session, "userId")
		}
		return res
	}
	finalize := func(t *testing.T, su *signup) signupTestResponse {
		t.Helper()
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", signupTestLogin(t, client, su.pk, su.userHandle), nil)
		require.Equal(t, http.StatusOK, res.StatusCode, "login/finish failed: %v", res.Body)
		loginCookie := sessionCookieFromResponse(t, res)

		credentialID := base64.RawURLEncoding.EncodeToString(su.pk.credentialID)
		credentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHash(su.pk.coseKey)
		require.NoError(t, err)
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/finalize-signup", newSignupTestFinalizeBody(t, su.userID, credentialID, credentialPublicKeyHash), loginCookie)
	}

	// Three signups start before any account exists
	carol := begin(t, "Carol")
	dan := begin(t, "Dan")
	erin := begin(t, "Erin")
	res := finish(t, carol)
	require.Equal(t, http.StatusOK, res.StatusCode, "register/finish failed: %v", res.Body)
	res = finish(t, dan)
	require.Equal(t, http.StatusOK, res.StatusCode, "register/finish failed: %v", res.Body)

	// Carol creates the first account
	res = finalize(t, carol)
	require.Equal(t, http.StatusOK, res.StatusCode, "finalize-signup failed: %v", res.Body)

	// Now no other signup can go further
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": "Frank"}, nil)
	require.Equal(t, http.StatusForbidden, res.StatusCode)
	res = finish(t, erin)
	require.Equal(t, http.StatusForbidden, res.StatusCode)
	res = finalize(t, dan)
	require.Equal(t, http.StatusForbidden, res.StatusCode)

	user, err := srv.db.AuthStore().GetUserByID(t.Context(), dan.userID)
	require.NoError(t, err)
	require.Nil(t, user)
}

func TestServerV2RegisterValidatesDisplayName(t *testing.T) {
	setTestConfig(t, "v2-register-display-name.db")

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	for name, displayName := range map[string]string{
		"too long":       strings.Repeat("a", db.MaxDisplayNameLength+1),
		"line break":     "Bob\nOpen Revaulter: https://evil.example",
		"control":        "Bob\x07",
		"bidi override":  "Bob\u202etxt.exe",
		"zero-width":     "Bo\u200bb",
		"line separator": "Bob\u2028Alice",
	} {
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": displayName}, nil)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, "display name with %s must be rejected", name)
	}

	// Surrounding whitespace is trimmed, and the limit applies to what's left
	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": "\n " + strings.Repeat("é", db.MaxDisplayNameLength/2) + " \t"}, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "register/begin failed: %v", res.Body)
}

func TestServerV2AuthRejectsUnsupportedRequestEncAlg(t *testing.T) {
	setTestConfig(t, "v2-unsupported-request-enc-alg.db")

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	sessionCookie, user := seedV2SessionCookie(t, srv, "user-request-enc-alg", "Request Enc Alg")

	for _, alg := range []string{"xwing+a256gcm", ""} {
		finalizeBody := newSignupTestFinalizeBody(t, user.ID, "cred-request-enc-alg", "test")
		finalizeBody["requestEncAlg"] = alg
		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/finalize-signup", finalizeBody, sessionCookie)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, "finalize-signup with requestEncAlg %q", alg)
		require.Equal(t, "unsupported requestEncAlg", res.Body["error"], "finalize-signup with requestEncAlg %q", alg)

		bundleBody := map[string]any{
			"requestEncAlg":                alg,
			"requestEncPubkey":             finalizeBody["requestEncPubkey"],
			"pubkeyBundleSignatureEs384":   finalizeBody["pubkeyBundleSignatureEs384"],
			"pubkeyBundleSignatureMldsa87": finalizeBody["pubkeyBundleSignatureMldsa87"],
			"pubkeyBundleVersion":          protocolv2.PubkeyBundleVersion,
		}
		res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/pubkey-bundle", bundleBody, sessionCookie)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, "pubkey-bundle with requestEncAlg %q", alg)
		require.Equal(t, "unsupported requestEncAlg", res.Body["error"], "pubkey-bundle with requestEncAlg %q", alg)
	}
}

// TestServerV2LoginDiscardsPRFResults checks that login/finish verifies the assertion without the PRF output, which the web client keeps in the browser
// Older clients still send the PRF output in several encodings, so the server must discard it rather than reject the login
func TestServerV2LoginDiscardsPRFResults(t *testing.T) {
	setTestConfig(t, "v2-login-prf-results.db", map[string]any{
		"baseUrl":         testWebAuthnOrigin,
		"webauthnRpId":    testWebAuthnRPID,
		"webauthnOrigins": []string{testWebAuthnOrigin},
	})

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)
	pk := newTestPasskey(t, webauthncose.AlgES256)

	// Register the passkey but don't finalize the signup
	// The PRF output is discarded before the handler distinguishes signups from users in the database, and signups are not subject to the wrapped-key rate limit
	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/begin", map[string]any{"displayName": "Dave"}, nil)
	require.Equal(t, http.StatusOK, res.StatusCode)
	signupID := stringField(t, res.Body, "challengeId")
	userHandle, err := base64.RawURLEncoding.DecodeString(signupID)
	require.NoError(t, err)

	registerBody := map[string]any{
		"challengeId": signupID,
		"credential":  pk.attestationResponse(t, stringField(t, res.Body, "challenge")),
	}
	res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/register/finish", registerBody, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "register/finish failed: %v", res.Body)

	login := func(t *testing.T, extensions map[string]any) signupTestResponse {
		t.Helper()

		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/begin", nil, nil)
		require.Equal(t, http.StatusOK, res.StatusCode)

		body := map[string]any{
			"challengeId": stringField(t, res.Body, "challengeId"),
			"credential":  pk.assertionResponseWithExtensions(t, stringField(t, res.Body, "challenge"), userHandle, extensions),
		}
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", body, nil)
	}

	for _, tt := range testLoginExtensionOutputs {
		t.Run(tt.name, func(t *testing.T) {
			res := login(t, tt.extensions)
			require.Equal(t, http.StatusOK, res.StatusCode, "login/finish failed: %v", res.Body)
			assert.Equal(t, true, res.Body["authenticated"])
		})
	}

	t.Run("rejects a malformed PRF output", func(t *testing.T) {
		res := login(t, map[string]any{"prf": []int{1, 2, 3}})
		require.Equal(t, http.StatusBadRequest, res.StatusCode)
	})
}

// signupTestLogin begins a sign-in, and returns the body for login/finish with the passkey's assertion
func signupTestLogin(t *testing.T, client *http.Client, pk *testPasskey, userHandle []byte) map[string]any {
	t.Helper()

	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/begin", nil, nil)
	require.Equal(t, http.StatusOK, res.StatusCode)

	return map[string]any{
		"challengeId": stringField(t, res.Body, "challengeId"),
		"credential":  pk.assertionResponse(t, stringField(t, res.Body, "challenge"), userHandle),
	}
}

// newSignupTestFinalizeBody returns a finalize-signup request with freshly generated keys, signed by a new anchor
func newSignupTestFinalizeBody(t *testing.T, userID string, credentialID string, credentialPublicKeyHash string) map[string]any {
	t.Helper()

	// Request key
	requestKey, err := mlkem1024p384.GenerateKey()
	require.NoError(t, err)
	requestKeyPub := base64.RawURLEncoding.EncodeToString(requestKey.PublicKey().Bytes())

	// Anchor
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	es384JWK, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(t, err)
	anchor := &testAnchorKeyPair{
		Es384Priv:        esPriv,
		Mldsa87Priv:      mlPriv,
		Mldsa87Pub:       mlPriv.PublicKey(),
		Mldsa87PubBytes:  mlPriv.PublicKey().Bytes(),
		Es384JWKBody:     es384JWK.CanonicalBody(),
		Mldsa87PubBase64: base64.RawURLEncoding.EncodeToString(mlPriv.PublicKey().Bytes()),
	}

	bundleSigEs, bundleSigMl := signPubkeyBundle(t, anchor, testPubkeyBundlePayload(t, userID, requestKeyPub, anchor))

	attestation := &protocolv2.AttestationPayload{
		UserID:                  userID,
		CredentialID:            credentialID,
		CredentialPublicKeyHash: credentialPublicKeyHash,
		WrappedKeyEpoch:         1,
		CreatedAt:               time.Now().Unix(),
	}
	attestSigEs, attestSigMl := signHybridMessage(t, anchor, protocolv2.CanonicalAttestationMessage(attestation))

	return map[string]any{
		"requestEncAlg":                protocolv2.TransportAlg,
		"requestEncPubkey":             requestKeyPub,
		"wrappedPrimaryKey":            testValidWrappedPrimaryKeyEnvelope(t),
		"anchorEs384PublicKey":         anchor.Es384JWKBody,
		"anchorMldsa87PublicKey":       anchor.Mldsa87PubBase64,
		"pubkeyBundleSignatureEs384":   bundleSigEs,
		"pubkeyBundleSignatureMldsa87": bundleSigMl,
		"pubkeyBundleVersion":          protocolv2.PubkeyBundleVersion,
		"wrappedAnchorKey":             testValidWrappedAnchorEnvelope(t),
		"attestationPayload":           attestation.CanonicalBody(),
		"attestationSignatureEs384":    attestSigEs,
		"attestationSignatureMldsa87":  attestSigMl,
	}
}

// signupTestResponse is a response from the test server, with its body decoded as a JSON object
type signupTestResponse struct {
	StatusCode int
	Cookies    []*http.Cookie
	Body       map[string]any
}

// doSignupTestRequest sends a request to the test server
func doSignupTestRequest(t *testing.T, client *http.Client, method string, path string, body any, cookie *http.Cookie) signupTestResponse {
	t.Helper()

	var reqBody io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reqBody = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), reqBody)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}

	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()

	out := signupTestResponse{
		StatusCode: res.StatusCode,
		Cookies:    res.Cookies(),
	}
	_ = json.NewDecoder(res.Body).Decode(&out.Body)

	return out
}

// stringField returns a string field of a JSON object
func stringField(t *testing.T, obj map[string]any, key string) string {
	t.Helper()

	val, ok := obj[key].(string)
	require.True(t, ok, "field '%s' is not a string", key)

	return val
}

// sessionCookieFromResponse returns the session cookie set by a response
func sessionCookieFromResponse(t *testing.T, res signupTestResponse) *http.Cookie {
	t.Helper()

	for _, c := range res.Cookies {
		if c.Name == sessionCookieNameSecure && c.Value != "" {
			return c
		}
	}

	t.Fatal("the response didn't set the session cookie")
	return nil
}

func TestServerV2AddCredentialEpoch(t *testing.T) {
	setTestConfig(t, "v2-add-credential-epoch.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)
	as := srv.db.AuthStore()

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")

	// Advance Alice's first passkey to epoch 2 and leave her second passkey at epoch 1
	stale := alice.addPasskey(t, srv)
	staleCredentialID := base64.RawURLEncoding.EncodeToString(stale.credentialID)
	_, err := as.AdvanceWrappedKeyEpoch(t.Context(), alice.user.ID)
	require.NoError(t, err)
	err = as.UpdateCredentialWrappedKey(t.Context(), alice.credentialID, alice.user.ID, testValidWrappedPrimaryKeyEnvelope(t), testValidWrappedAnchorEnvelope(t))
	require.NoError(t, err)
	staleCookie := testSessionCookie(t, alice.user, staleCredentialID)

	// addPasskey adds a new passkey through the API, signing its attestation with the given epoch
	addPasskey := func(t *testing.T, cookie *http.Cookie, epoch int64) (signupTestResponse, string) {
		t.Helper()

		res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/add/begin", map[string]any{"credentialName": "New"}, cookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		pk := newTestPasskey(t, webauthncose.AlgES256)
		credentialID := base64.RawURLEncoding.EncodeToString(pk.credentialID)
		credentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHash(pk.coseKey)
		require.NoError(t, err)
		attestation := &protocolv2.AttestationPayload{
			UserID:                  alice.user.ID,
			CredentialID:            credentialID,
			CredentialPublicKeyHash: credentialPublicKeyHash,
			WrappedKeyEpoch:         epoch,
			CreatedAt:               time.Now().Unix(),
		}
		sigEs, sigMl := signHybridMessage(t, alice.anchor, protocolv2.CanonicalAttestationMessage(attestation))

		res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/add/finish", map[string]any{
			"challengeId":                 stringField(t, res.Body, "challengeId"),
			"credential":                  pk.attestationResponse(t, stringField(t, res.Body, "challenge")),
			"credentialName":              "New",
			"wrappedPrimaryKey":           testValidWrappedPrimaryKeyEnvelope(t),
			"wrappedAnchorKey":            testValidWrappedAnchorEnvelope(t),
			"attestationPayload":          attestation.CanonicalBody(),
			"attestationSignatureEs384":   sigEs,
			"attestationSignatureMldsa87": sigMl,
		}, cookie)

		return res, credentialID
	}

	storedEpoch := func(t *testing.T, credentialID string) int64 {
		t.Helper()

		rec, err := as.GetCredentialByCredentialID(t.Context(), credentialID, alice.user.ID)
		require.NoError(t, err)
		require.NotNil(t, rec)

		return rec.WrappedKeyEpoch
	}

	t.Run("the session reports the epoch of its passkey", func(t *testing.T) {
		res := doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/session", nil, staleCookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		assert.EqualValues(t, 2, res.Body["wrappedKeyEpoch"])
		assert.EqualValues(t, 1, res.Body["credentialWrappedKeyEpoch"])

		res = doSignupTestRequest(t, client, http.MethodGet, "/v2/auth/session", nil, alice.cookie)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		assert.EqualValues(t, 2, res.Body["wrappedKeyEpoch"])
		assert.EqualValues(t, 2, res.Body["credentialWrappedKeyEpoch"])

		// Signing in returns it in the session too
		res = doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", signupTestLogin(t, client, stale, alice.userHandle), nil)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		session, ok := res.Body["session"].(map[string]any)
		require.True(t, ok)
		assert.EqualValues(t, 2, session["wrappedKeyEpoch"])
		assert.EqualValues(t, 1, session["credentialWrappedKeyEpoch"])
		assert.Equal(t, true, res.Body["wrappedKeyStale"])
	})

	t.Run("a passkey added from a stale passkey keeps its epoch", func(t *testing.T) {
		// Signing with the user's epoch would mark a passkey wrapped with the old password as current
		res, _ := addPasskey(t, staleCookie, 2)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "does not match the epoch of the passkey you signed in with")

		res, credentialID := addPasskey(t, staleCookie, 1)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		assert.EqualValues(t, 1, storedEpoch(t, credentialID))

		rec, err := as.GetCredentialByCredentialID(t.Context(), credentialID, alice.user.ID)
		require.NoError(t, err)
		item := findCredentialItem(t, client, alice.cookie, rec.ID)
		assert.Equal(t, true, item["wrappedKeyStale"])
	})

	t.Run("a passkey added from an up-to-date passkey gets the current epoch", func(t *testing.T) {
		res, _ := addPasskey(t, alice.cookie, 1)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)

		res, credentialID := addPasskey(t, alice.cookie, 2)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
		assert.EqualValues(t, 2, storedEpoch(t, credentialID))
	})

	t.Run("a deleted source passkey is refused", func(t *testing.T) {
		deleted := alice.addPasskey(t, srv)
		deletedCredentialID := base64.RawURLEncoding.EncodeToString(deleted.credentialID)
		deletedCookie := testSessionCookie(t, alice.user, deletedCredentialID)
		rec, err := as.GetCredentialByCredentialID(t.Context(), deletedCredentialID, alice.user.ID)
		require.NoError(t, err)
		require.NotNil(t, rec)
		err = as.DeleteCredential(t.Context(), rec.ID, alice.user.ID)
		require.NoError(t, err)

		res, _ := addPasskey(t, deletedCookie, 2)
		require.Equal(t, http.StatusForbidden, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "passkey you signed in with was deleted")
	})

	t.Run("accepts AttestationPayloadV2 for passkeys and rejects device credentialType", func(t *testing.T) {
		addV2 := func(t *testing.T, credType string) signupTestResponse {
			t.Helper()

			begin := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/add/begin", map[string]any{"credentialName": "V2"}, alice.cookie)
			require.Equal(t, http.StatusOK, begin.StatusCode, begin.Body)

			pk := newTestPasskey(t, webauthncose.AlgES256)
			credentialID := base64.RawURLEncoding.EncodeToString(pk.credentialID)
			credentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHash(pk.coseKey)
			require.NoError(t, err)
			attestation := &protocolv2.AttestationPayloadV2{
				UserID:                  alice.user.ID,
				CredentialID:            credentialID,
				CredentialType:          credType,
				CredentialPublicKeyHash: credentialPublicKeyHash,
				WrappedKeyEpoch:         2,
				CreatedAt:               time.Now().Unix(),
				V:                       protocolv2.AttestationVersion2,
			}
			sigEs, sigMl := signHybridMessage(t, alice.anchor, protocolv2.CanonicalAttestationMessageV2(attestation))

			return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/add/finish", map[string]any{
				"challengeId":                 stringField(t, begin.Body, "challengeId"),
				"credential":                  pk.attestationResponse(t, stringField(t, begin.Body, "challenge")),
				"credentialName":              "V2",
				"wrappedPrimaryKey":           testValidWrappedPrimaryKeyEnvelope(t),
				"wrappedAnchorKey":            testValidWrappedAnchorEnvelope(t),
				"attestationPayload":          attestation.CanonicalBody(),
				"attestationSignatureEs384":   sigEs,
				"attestationSignatureMldsa87": sigMl,
			}, alice.cookie)
		}

		bad := addV2(t, protocolv2.CredentialTypeDevice)
		require.Equal(t, http.StatusBadRequest, bad.StatusCode, bad.Body)
		assert.Contains(t, bad.Body["error"], "credentialType must be passkey")

		ok := addV2(t, protocolv2.CredentialTypePasskey)
		require.Equal(t, http.StatusOK, ok.StatusCode, ok.Body)
	})
}

// findCredentialItem fetches /v2/auth/credentials and returns the entry matching id
func findCredentialItem(t *testing.T, client *http.Client, cookie *http.Cookie, id string) map[string]any {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d/v2/auth/credentials", testServerPort), nil)
	require.NoError(t, err)
	req.AddCookie(cookie)

	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)

	var items []map[string]any
	err = json.NewDecoder(res.Body).Decode(&items)
	require.NoError(t, err)

	for _, item := range items {
		if item["id"] == id {
			return item
		}
	}

	require.FailNow(t, "passkey not found in the list", "id %s", id)
	return nil
}
