package server

import (
	"encoding/json"
	"maps"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// deviceSession logs the device in and returns its bearer token
func deviceSession(t *testing.T, client *http.Client, userID string, device *testDeviceKeys) string {
	t.Helper()

	challengeID, challenge := deviceLoginBegin(t, client, userID, device.credentialID)
	status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/device/login/finish", signDeviceLogin(t, device, userID, challengeID, challenge), nil)
	require.Equal(t, http.StatusOK, status, out)

	token, _ := out["sessionToken"].(string)
	require.NotEmpty(t, token)
	return token
}

// deviceConfirm begins confirming an action from a device session, and returns the signed reauth field and its challenge
func deviceConfirm(t *testing.T, client *http.Client, token string, userID string, device *testDeviceKeys, action reauthAction) (map[string]any, string) {
	t.Helper()

	status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": action}, withBearer(token))
	require.Equal(t, http.StatusOK, status, out)

	// A device session gets no WebAuthn options, since the device signs the challenge itself
	_, hasOptions := out["options"]
	assert.False(t, hasOptions)

	challenge := stringField(t, out, "challenge")
	sigEs384, sigMldsa87 := device.sign(t, protocolv2.CanonicalDeviceReauthMessage(&protocolv2.DeviceReauthPayload{
		Action:       string(action),
		Challenge:    challenge,
		CredentialID: device.credentialID,
		UserID:       userID,
		V:            protocolv2.DeviceReauthVersion,
	}))

	return map[string]any{
		"challengeId":      stringField(t, out, "challengeId"),
		"signatureEs384":   sigEs384,
		"signatureMldsa87": sigMldsa87,
	}, challenge
}

// TestServerV2DeviceReauthActions checks that a device session confirms every sensitive action with its device signatures
func TestServerV2DeviceReauthActions(t *testing.T) {
	setTestConfig(t, "v2-device-reauth-actions.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	alice.addPasskey(t, srv)
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, alice.user.ID)
	token := deviceSession(t, client, alice.user.ID, device)

	// The second passkey is the one the device deletes
	creds, err := srv.db.AuthStore().ListCredentials(t.Context(), alice.user.ID)
	require.NoError(t, err)
	var secondRecordID string
	for _, c := range creds {
		if c.CredentialType == protocolv2.CredentialTypePasskey && c.CredentialID != alice.credentialID {
			secondRecordID = c.ID
		}
	}
	require.NotEmpty(t, secondRecordID)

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
		{reauthActionDeleteCredential, "/v2/auth/credentials/delete", map[string]any{"id": secondRecordID}, db.AuditAuthCredentialDelete},
	}

	for _, tt := range tests {
		t.Run(string(tt.action), func(t *testing.T) {
			// The bearer token alone isn't enough
			status, out := doV2JSON(t, client, http.MethodPost, tt.path, tt.body, withBearer(token))
			require.Equal(t, http.StatusForbidden, status, out)
			assert.Equal(t, []string{reauthDeniedMissing}, deniedReauthReasons(t, srv, alice.user.ID, tt.eventType))

			reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, tt.action)
			body := map[string]any{"reauth": reauth}
			maps.Copy(body, tt.body)
			status, out = doV2JSON(t, client, http.MethodPost, tt.path, body, withBearer(token))
			require.Equal(t, http.StatusOK, status, out)

			// The audit event names the device as the credential that confirmed the action
			var found bool
			for _, e := range auditByType(t, srv, alice.user.ID, tt.eventType) {
				if e.Outcome != db.AuditOutcomeSuccess {
					continue
				}
				var meta map[string]any
				err := json.Unmarshal(e.Metadata, &meta)
				require.NoError(t, err)
				assert.Equal(t, device.credentialID, meta["reauthCredentialId"])
				found = true
			}
			assert.True(t, found)
		})
	}
}

// TestServerV2DeviceReauthVerification checks the device signatures and the challenge of a device confirmation
func TestServerV2DeviceReauthVerification(t *testing.T) {
	setTestConfig(t, "v2-device-reauth-verify.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, alice.user.ID)
	token := deviceSession(t, client, alice.user.ID, device)

	setIPs := func(t *testing.T, reauth any, prepare func(req *http.Request)) (int, map[string]any) {
		t.Helper()
		return doV2JSON(t, client, http.MethodPost, "/v2/auth/allowed-ips", map[string]any{
			"allowedIps": []string{"10.0.0.1"},
			"reauth":     reauth,
		}, prepare)
	}
	reasons := func(t *testing.T) []string {
		t.Helper()
		return deniedReauthReasons(t, srv, alice.user.ID, db.AuditAuthAllowedIPsChange)
	}

	t.Run("a confirmation is accepted once only", func(t *testing.T) {
		reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionAllowedIPs)
		status, out := setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusOK, status, out)

		status, out = setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusConflict, status, out)
		assert.Contains(t, reasons(t), reauthDeniedInvalidChallenge)
	})

	t.Run("a wrong signature is rejected", func(t *testing.T) {
		reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionAllowedIPs)
		_, reauth["signatureMldsa87"] = newTestDeviceKeys(t).sign(t, []byte("not the confirmation message"))
		status, out := setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusForbidden, status, out)
		assert.Contains(t, reasons(t), reauthDeniedVerificationFailed)
	})

	t.Run("signatures for another action are rejected", func(t *testing.T) {
		reauth, challenge := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionAllowedIPs)

		// The device signs the right challenge, but for another action
		sigEs384, sigMldsa87 := device.sign(t, protocolv2.CanonicalDeviceReauthMessage(&protocolv2.DeviceReauthPayload{
			Action:       string(reauthActionRegenerateRequestKey),
			Challenge:    challenge,
			CredentialID: device.credentialID,
			UserID:       alice.user.ID,
			V:            protocolv2.DeviceReauthVersion,
		}))
		reauth["signatureEs384"] = sigEs384
		reauth["signatureMldsa87"] = sigMldsa87
		status, out := setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusForbidden, status, out)
	})

	t.Run("a confirmation for another action is rejected", func(t *testing.T) {
		reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionRegenerateRequestKey)
		status, out := setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusBadRequest, status, out)
		assert.Contains(t, reasons(t), reauthDeniedWrongAction)
	})

	t.Run("signatures are required", func(t *testing.T) {
		reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionAllowedIPs)
		delete(reauth, "signatureMldsa87")
		status, out := setIPs(t, reauth, withBearer(token))
		require.Equal(t, http.StatusForbidden, status, out)
	})

	t.Run("a passkey session can't use the device's challenge", func(t *testing.T) {
		reauth, _ := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionAllowedIPs)
		status, out := setIPs(t, reauth, withCookie(alice.cookie))
		require.Equal(t, http.StatusForbidden, status, out)
		assert.Contains(t, reasons(t), reauthDeniedWrongCredential)
	})

	t.Run("a passkey session still gets WebAuthn options", func(t *testing.T) {
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/reauth/begin", map[string]any{"action": reauthActionAllowedIPs}, withCookie(alice.cookie))
		require.Equal(t, http.StatusOK, status, out)
		assert.NotNil(t, out["options"])
	})
}

// TestServerV2DeviceUpdateWrappedKey checks that a device session replaces its own wrappers, confirmed by the device
func TestServerV2DeviceUpdateWrappedKey(t *testing.T) {
	setTestConfig(t, "v2-device-wrapped-key.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, alice.user.ID)
	other := newTestDeviceKeys(t)
	other.addToUser(t, srv, alice.user.ID)
	token := deviceSession(t, client, alice.user.ID, device)

	// body returns an update of the device's wrappers, with the anchor signature bound to the device's confirmation
	body := func(t *testing.T, wrappedPrimaryKey string) map[string]any {
		t.Helper()

		reauth, challenge := deviceConfirm(t, client, token, alice.user.ID, device, reauthActionUpdateWrappedKey)
		wrappedAnchorKey := testValidWrappedAnchorEnvelope(t)
		sign := func(credentialID string, wrappedPrimaryKey string) (string, string) {
			return signHybridMessage(t, alice.anchor, protocolv2.CanonicalWrappedKeyUpdateMessage(&protocolv2.WrappedKeyUpdatePayload{
				UserID:                alice.user.ID,
				CredentialID:          credentialID,
				WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash(wrappedPrimaryKey),
				WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash(wrappedAnchorKey),
				Challenge:             challenge,
				V:                     protocolv2.WrappedKeyUpdateVersion,
			}))
		}

		sigEs, sigMl := sign(device.credentialID, wrappedPrimaryKey)
		otherWrapped := testDeviceWrappedPrimaryKey(t, other)
		otherEs, otherMl := sign(other.credentialID, otherWrapped)
		return map[string]any{
			"credentialId":      device.credentialID,
			"wrappedPrimaryKey": wrappedPrimaryKey,
			"wrappedAnchorKey":  wrappedAnchorKey,
			"advanceEpoch":      true,
			"signatureEs384":    sigEs,
			"signatureMldsa87":  sigMl,
			"reauth":            reauth,
			"devices": []map[string]any{{
				"credentialId":      other.credentialID,
				"wrappedPrimaryKey": otherWrapped,
				"wrappedAnchorKey":  wrappedAnchorKey,
				"signatureEs384":    otherEs,
				"signatureMldsa87":  otherMl,
			}},
		}
	}

	t.Run("replaces the device's wrapper and the other devices'", func(t *testing.T) {
		wrapped := testDeviceWrappedPrimaryKey(t, device)
		req := body(t, wrapped)
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", req, withBearer(token))
		require.Equal(t, http.StatusOK, status, out)

		cred, err := srv.db.AuthStore().GetCredentialForUser(t.Context(), alice.user.ID, device.credentialID)
		require.NoError(t, err)
		require.NotNil(t, cred)
		assert.Equal(t, wrapped, cred.WrappedPrimaryKey)

		otherCred, err := srv.db.AuthStore().GetCredentialForUser(t.Context(), alice.user.ID, other.credentialID)
		require.NoError(t, err)
		require.NotNil(t, otherCred)
		devices, _ := req["devices"].([]map[string]any)
		require.Len(t, devices, 1)
		assert.Equal(t, devices[0]["wrappedPrimaryKey"], otherCred.WrappedPrimaryKey)
	})

	t.Run("a passkey envelope is refused for a device", func(t *testing.T) {
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", body(t, testValidWrappedPrimaryKeyEnvelope(t)), withBearer(token))
		require.Equal(t, http.StatusBadRequest, status, out)
		assert.Contains(t, out["error"], "not a device envelope")
	})

	t.Run("the passkey's wrappers can't be updated from the device session", func(t *testing.T) {
		req := body(t, testValidWrappedPrimaryKeyEnvelope(t))
		req["credentialId"] = alice.credentialID
		status, out := doV2JSON(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", req, withBearer(token))
		require.Equal(t, http.StatusForbidden, status, out)
	})
}
