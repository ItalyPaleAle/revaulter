package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// deviceLoginBegin starts a device login and returns the challenge ID and challenge
func deviceLoginBegin(t *testing.T, client *http.Client, userID string, credentialID string) (string, string) {
	t.Helper()

	status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/begin", protocolv2.DeviceLoginBeginRequest{
		UserID:       userID,
		CredentialID: credentialID,
	}, nil)
	require.Equal(t, http.StatusOK, status, out)

	challengeID, _ := out["challengeId"].(string)
	challenge, _ := out["challenge"].(string)
	require.NotEmpty(t, challengeID)
	require.NotEmpty(t, challenge)

	return challengeID, challenge
}

// signDeviceLogin signs the login message for a challenge with the device's keys
func signDeviceLogin(t *testing.T, device *testDeviceKeys, userID string, challengeID string, challenge string) protocolv2.DeviceLoginFinishRequest {
	t.Helper()

	sigEs384, sigMldsa87 := device.sign(t, protocolv2.CanonicalDeviceLoginMessage(&protocolv2.DeviceLoginPayload{
		Challenge:    challenge,
		CredentialID: device.credentialID,
		UserID:       userID,
		V:            protocolv2.DeviceLoginVersion,
	}))

	return protocolv2.DeviceLoginFinishRequest{
		ChallengeID:      challengeID,
		CredentialID:     device.credentialID,
		SignatureEs384:   sigEs384,
		SignatureMldsa87: sigMldsa87,
	}
}

func TestServerV2DeviceLogin(t *testing.T) {
	setTestConfig(t, "v2-device-login.db")
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	_, _ = seedV2SessionCookie(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, "user-alice")

	finish := func(t *testing.T, req protocolv2.DeviceLoginFinishRequest) (int, map[string]any) {
		t.Helper()
		return doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", req, nil)
	}

	t.Run("logs in and returns a bearer token", func(t *testing.T) {
		// Clear last_used_at so the test can see the login set it
		_, err := srv.db.Exec(t.Context(), `UPDATE v2_user_credentials SET last_used_at = 0 WHERE credential_id = $1`, device.credentialID)
		require.NoError(t, err)

		// No Origin header and no cookie, as the native app sends
		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		status, out := finish(t, signDeviceLogin(t, device, "user-alice", challengeID, challenge))
		require.Equal(t, http.StatusOK, status, out)

		assert.Equal(t, true, out["authenticated"])
		assert.Equal(t, "user-alice", out["userId"])
		assert.Equal(t, "device-wrapped-primary-key", out["wrappedPrimaryKey"])
		assert.Equal(t, testValidWrappedAnchorEnvelope(t), out["wrappedAnchorKey"])
		assert.Equal(t, false, out["wrappedKeyStale"])
		expiresAt, _ := out["sessionExpiresAt"].(float64)
		assert.Greater(t, int64(expiresAt), time.Now().Unix())

		token, _ := out["sessionToken"].(string)
		require.NotEmpty(t, token)

		// The token authenticates as a bearer token
		status, out = doV2JSON(t, client, http.MethodGet, "/v2/auth/session", nil, withBearer(token))
		require.Equal(t, http.StatusOK, status, out)
		assert.Equal(t, "user-alice", out["userId"])

		// The login is recorded against the device credential
		rows := auditByType(t, srv, "user-alice", db.AuditAuthDeviceLoginFinish)
		require.Len(t, rows, 1)
		assert.Equal(t, db.AuditOutcomeSuccess, rows[0].Outcome)
		require.NotNil(t, rows[0].CredentialID)
		assert.Equal(t, device.credentialID, *rows[0].CredentialID)

		// The login updated last_used_at
		cred, err := srv.db.AuthStore().GetCredentialForUser(t.Context(), "user-alice", device.credentialID)
		require.NoError(t, err)
		require.NotNil(t, cred)
		assert.Positive(t, cred.LastUsedAt)
	})

	t.Run("challenge can't be replayed", func(t *testing.T) {
		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		req := signDeviceLogin(t, device, "user-alice", challengeID, challenge)

		status, out := finish(t, req)
		require.Equal(t, http.StatusOK, status, out)

		status, _ = finish(t, req)
		require.Equal(t, http.StatusConflict, status)
	})

	t.Run("expired challenge is refused", func(t *testing.T) {
		// Store a challenge that has already expired, as begin would have stored it
		challenge := base64.RawURLEncoding.EncodeToString(make([]byte, deviceLoginChallengeSize))
		payload, err := json.Marshal(v2DeviceLoginChallengePayload{UserID: "user-alice", CredentialID: device.credentialID, Challenge: challenge})
		require.NoError(t, err)
		challengeID, err := srv.actors.BeginChallenge(t.Context(), actors.ChallengeKindDeviceLogin, "", time.Now().Add(-time.Second), payload)
		require.NoError(t, err)

		status, _ := finish(t, signDeviceLogin(t, device, "user-alice", challengeID, challenge))
		require.Equal(t, http.StatusConflict, status)
	})

	t.Run("each signature is checked", func(t *testing.T) {
		other := newTestDeviceKeys(t)

		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		req := signDeviceLogin(t, device, "user-alice", challengeID, challenge)
		forged := signDeviceLogin(t, other, "user-alice", challengeID, challenge)
		req.SignatureEs384 = forged.SignatureEs384
		status, _ := finish(t, req)
		require.Equal(t, http.StatusUnauthorized, status)

		challengeID, challenge = deviceLoginBegin(t, client, "user-alice", device.credentialID)
		req = signDeviceLogin(t, device, "user-alice", challengeID, challenge)
		forged = signDeviceLogin(t, other, "user-alice", challengeID, challenge)
		req.SignatureMldsa87 = forged.SignatureMldsa87
		status, _ = finish(t, req)
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("signature must cover the issued challenge", func(t *testing.T) {
		challengeID, _ := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		otherChallenge := base64.RawURLEncoding.EncodeToString(make([]byte, deviceLoginChallengeSize))
		status, _ := finish(t, signDeviceLogin(t, device, "user-alice", challengeID, otherChallenge))
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("credential must match the challenge", func(t *testing.T) {
		other := newTestDeviceKeys(t)
		other.addToUser(t, srv, "user-alice")

		// The challenge was issued for device, so other can't use it even with valid signatures
		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		status, _ := finish(t, signDeviceLogin(t, other, "user-alice", challengeID, challenge))
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("unknown user or credential looks the same at begin", func(t *testing.T) {
		stranger := newTestDeviceKeys(t)

		challengeID, challenge := deviceLoginBegin(t, client, "user-nobody", stranger.credentialID)
		status, _ := finish(t, signDeviceLogin(t, stranger, "user-nobody", challengeID, challenge))
		require.Equal(t, http.StatusUnauthorized, status)

		challengeID, challenge = deviceLoginBegin(t, client, "user-alice", stranger.credentialID)
		status, _ = finish(t, signDeviceLogin(t, stranger, "user-alice", challengeID, challenge))
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("passkey credentials can't log in as devices", func(t *testing.T) {
		// A passkey whose ID happens to have the device format
		impostor := newTestDeviceKeys(t)
		_, err := db.ExecuteInTransaction(t.Context(), srv.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
			return struct{}{}, tx.AuthStore().AddCredential(ctx, db.AddCredentialInput{
				UserID:          "user-alice",
				CredentialID:    impostor.credentialID,
				DisplayName:     "Passkey",
				PublicKey:       impostor.publicKeyJSON(t),
				WrappedKeyEpoch: 1,
			})
		})
		require.NoError(t, err)

		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", impostor.credentialID)
		status, _ := finish(t, signDeviceLogin(t, impostor, "user-alice", challengeID, challenge))
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("failures are audited", func(t *testing.T) {
		// Failure rows have no actor, so query by event type only
		all, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{EventTypes: []db.EventType{db.AuditAuthDeviceLoginFinish}}, 50, "")
		require.NoError(t, err)

		var unattributed, attributed int
		for _, ev := range all {
			if ev.Outcome != db.AuditOutcomeFailure {
				continue
			}

			// A failure is attributed to a user only when the credential is one of the user's devices
			if ev.TargetUserID == nil {
				unattributed++
				continue
			}
			attributed++
			assert.Equal(t, "user-alice", *ev.TargetUserID)
			require.NotNil(t, ev.CredentialID)
			assert.JSONEq(t, `{"deviceVerified":false}`, string(ev.Metadata))
		}
		assert.Positive(t, unattributed)
		assert.Positive(t, attributed)
	})
}

func TestServerV2DeviceLoginInvalidInput(t *testing.T) {
	setTestConfig(t, "v2-device-login-input.db")
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	device := newTestDeviceKeys(t)

	beginCases := map[string]protocolv2.DeviceLoginBeginRequest{
		"empty userId":                {UserID: "", CredentialID: device.credentialID},
		"long userId":                 {UserID: string(make([]byte, maxDeviceLoginUserIDLength+1)), CredentialID: device.credentialID},
		"empty credentialId":          {UserID: "user-alice"},
		"short credentialId":          {UserID: "user-alice", CredentialID: base64.RawURLEncoding.EncodeToString([]byte("short"))},
		"padded credentialId":         {UserID: "user-alice", CredentialID: base64.URLEncoding.EncodeToString(make([]byte, protocolv2.DeviceCredentialIDSize))},
		"passkey-shaped credentialId": {UserID: "user-alice", CredentialID: "cred-user-alice"},
	}
	for name, req := range beginCases {
		t.Run("begin "+name, func(t *testing.T) {
			status, _ := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/begin", req, nil)
			require.Equal(t, http.StatusBadRequest, status)
		})
	}

	validEs384 := base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.ES384SignatureSize))
	validMldsa87 := base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.MLDSA87SignatureSize))
	finishCases := map[string]protocolv2.DeviceLoginFinishRequest{
		"missing challengeId":     {CredentialID: device.credentialID, SignatureEs384: validEs384, SignatureMldsa87: validMldsa87},
		"missing credentialId":    {ChallengeID: "x", SignatureEs384: validEs384, SignatureMldsa87: validMldsa87},
		"short ES384 signature":   {ChallengeID: "x", CredentialID: device.credentialID, SignatureEs384: validEs384[:20], SignatureMldsa87: validMldsa87},
		"short ML-DSA signature":  {ChallengeID: "x", CredentialID: device.credentialID, SignatureEs384: validEs384, SignatureMldsa87: validMldsa87[:20]},
		"non-base64url signature": {ChallengeID: "x", CredentialID: device.credentialID, SignatureEs384: "!!!", SignatureMldsa87: validMldsa87},
	}
	for name, req := range finishCases {
		t.Run("finish "+name, func(t *testing.T) {
			status, _ := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", req, nil)
			require.Equal(t, http.StatusBadRequest, status)
		})
	}
}

func TestServerV2DeviceLoginRateLimitsWrappedKey(t *testing.T) {
	setTestConfig(t, "v2-device-login-limit.db")
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	_, _ = seedV2SessionCookie(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, "user-alice")

	// The wrapped-key limiter allows 4 deliveries per user in its window
	for range 4 {
		challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", signDeviceLogin(t, device, "user-alice", challengeID, challenge), nil)
		require.Equal(t, http.StatusOK, status, out)
	}

	challengeID, challenge := deviceLoginBegin(t, client, "user-alice", device.credentialID)
	status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", signDeviceLogin(t, device, "user-alice", challengeID, challenge), nil)
	require.Equal(t, http.StatusTooManyRequests, status)
	assert.Empty(t, out["sessionToken"])
}

func TestServerV2DeviceSessionBoundariesAndRevocation(t *testing.T) {
	setTestConfig(t, "v2-device-boundaries.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, alice.user.ID)
	token := deviceSession(t, client, alice.user.ID, device)

	t.Run("device bearer token is rejected as a cookie and cookie is rejected as bearer", func(t *testing.T) {
		//#nosec G124 -- test cookie
		forgedCookie := &http.Cookie{Name: sessionCookieNameSecure, Value: token, Path: "/"}
		status, _ := doV2JSON(t, client, http.MethodGet, "/v2/auth/session", nil, withCookie(forgedCookie))
		require.Equal(t, http.StatusUnauthorized, status)

		status, _ = doV2JSON(t, client, http.MethodGet, "/v2/auth/session", nil, withBearer(alice.cookie.Value))
		require.Equal(t, http.StatusUnauthorized, status)
	})

	t.Run("device session cannot register WebAuthn passkeys", func(t *testing.T) {
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/credentials/add/begin", map[string]any{"credentialName": "Key"}, withBearer(token))
		require.Equal(t, http.StatusForbidden, status, out)
	})

	t.Run("device login failure body does not leak signature leg details", func(t *testing.T) {
		other := newTestDeviceKeys(t)
		challengeID, challenge := deviceLoginBegin(t, client, alice.user.ID, device.credentialID)
		req := signDeviceLogin(t, device, alice.user.ID, challengeID, challenge)
		forged := signDeviceLogin(t, other, alice.user.ID, challengeID, challenge)
		req.SignatureEs384 = forged.SignatureEs384

		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", req, nil)
		require.Equal(t, http.StatusUnauthorized, status)
		assert.Equal(t, "Invalid login", out["error"])
	})

	t.Run("deleting a device revokes GET /v2/auth/session and POST /v2/auth/reauth/begin", func(t *testing.T) {
		rec, err := srv.db.AuthStore().GetCredentialForUser(t.Context(), alice.user.ID, device.credentialID)
		require.NoError(t, err)
		require.NotNil(t, rec)
		err = srv.db.AuthStore().DeleteCredential(t.Context(), rec.ID, alice.user.ID)
		require.NoError(t, err)

		status, _ := doV2JSON(t, client, http.MethodGet, "/v2/auth/session", nil, withBearer(token))
		require.Equal(t, http.StatusUnauthorized, status)

		status, _ = doV2JSON(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": reauthActionAllowedIPs}, withBearer(token))
		require.Equal(t, http.StatusUnauthorized, status)
	})
}
