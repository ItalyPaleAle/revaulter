package server

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// doV2JSON sends a JSON request and returns the status code and the decoded JSON response
// prepare can add a cookie or headers, and nil sends an unauthenticated request without an Origin header, as the native app does
func doV2JSON(t *testing.T, client *http.Client, method string, path string, body any, prepare func(req *http.Request)) (int, map[string]any) {
	t.Helper()

	var reader io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		require.NoError(t, err)
		reader = bytes.NewReader(b)
	}

	req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), reader)
	require.NoError(t, err)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if prepare != nil {
		prepare(req)
	}

	res, err := client.Do(req)
	require.NoError(t, err)
	defer func() {
		_, _ = io.Copy(io.Discard, res.Body)
		res.Body.Close()
	}()

	var out map[string]any
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func withCookie(cookie *http.Cookie) func(req *http.Request) {
	return func(req *http.Request) {
		req.AddCookie(cookie)
	}
}

func withBearer(token string) func(req *http.Request) {
	return func(req *http.Request) {
		req.Header.Set("Authorization", protocolv2.AuthSchemeBearer+" "+token)
	}
}

func addTestDeviceCredential(t *testing.T, srv *Server, in db.AddCredentialInput) {
	t.Helper()

	in.CredentialType = protocolv2.CredentialTypeDevice
	if in.WrappedKeyEpoch == 0 {
		in.WrappedKeyEpoch = 1
	}
	_, err := db.ExecuteInTransaction(t.Context(), srv.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		return struct{}{}, tx.AuthStore().AddCredential(ctx, in)
	})
	require.NoError(t, err)
}

// testDeviceKeys holds the four private keys of a device credential, standing in for the Secure Enclave
type testDeviceKeys struct {
	credentialID string
	signP256     *ecdsa.PrivateKey
	kaP256       *ecdh.PrivateKey
	signMldsa65  *mldsa.PrivateKey
	kem          *mlkem.DecapsulationKey768
	public       protocolv2.DevicePublicKeys
}

func newTestDeviceKeys(t *testing.T) *testDeviceKeys {
	t.Helper()

	credentialID := make([]byte, protocolv2.DeviceCredentialIDSize)
	_, err := rand.Read(credentialID)
	require.NoError(t, err)

	signP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	kaP256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signMldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	kem, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	signP256Bytes, err := signP256.PublicKey.Bytes()
	require.NoError(t, err)

	return &testDeviceKeys{
		credentialID: base64.RawURLEncoding.EncodeToString(credentialID),
		signP256:     signP256,
		kaP256:       kaP256,
		signMldsa65:  signMldsa65,
		kem:          kem,
		public: protocolv2.DevicePublicKeys{
			SignP256:    base64.RawURLEncoding.EncodeToString(signP256Bytes),
			KaP256:      base64.RawURLEncoding.EncodeToString(kaP256.PublicKey().Bytes()),
			SignMldsa65: base64.RawURLEncoding.EncodeToString(signMldsa65.PublicKey().Bytes()),
			KemMlkem768: base64.RawURLEncoding.EncodeToString(kem.EncapsulationKey().Bytes()),
		},
	}
}

// sign returns the base64url raw r||s P-256 signature and ML-DSA-65 signature of msg, in the formats CryptoKit produces
func (d *testDeviceKeys) sign(t *testing.T, msg []byte) (sigP256 string, sigMldsa65 string) {
	t.Helper()

	digest := sha256.Sum256(msg)
	r, s, err := ecdsa.Sign(rand.Reader, d.signP256, digest[:])
	require.NoError(t, err)
	sig := make([]byte, protocolv2.P256SignatureSize)
	r.FillBytes(sig[:protocolv2.P256SignatureSize/2])
	s.FillBytes(sig[protocolv2.P256SignatureSize/2:])

	mlSig, err := d.signMldsa65.Sign(rand.Reader, msg, nil)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(sig), base64.RawURLEncoding.EncodeToString(mlSig)
}

// publicKeyJSON returns the device public keys in the format stored in the credential's public_key column
func (d *testDeviceKeys) publicKeyJSON(t *testing.T) string {
	t.Helper()

	b, err := json.Marshal(d.public)
	require.NoError(t, err)

	return string(b)
}

// addToUser stores the device as a credential of userID
func (d *testDeviceKeys) addToUser(t *testing.T, srv *Server, userID string) {
	t.Helper()

	addTestDeviceCredential(t, srv, db.AddCredentialInput{
		UserID:            userID,
		CredentialID:      d.credentialID,
		DisplayName:       "iPhone",
		PublicKey:         d.publicKeyJSON(t),
		WrappedPrimaryKey: "device-wrapped-primary-key",
		WrappedAnchorKey:  testValidWrappedAnchorEnvelope(t),
	})
}

func TestLoadWebAuthnUserSkipsDeviceCredentials(t *testing.T) {
	setTestConfig(t, "v2-load-webauthn-user.db")
	srv := newTestServer(t, nil, nil, nil)

	_, user := seedV2SessionCookie(t, srv, "user-alice", "Alice")
	addTestDeviceCredential(t, srv, db.AddCredentialInput{
		UserID:       "user-alice",
		CredentialID: "device-1",
		DisplayName:  "iPhone",
		PublicKey:    `{"signP256":"a","kaP256":"b","signMldsa65":"c","kemMlkem768":"d"}`,
	})

	// Two credentials are stored, but only the passkey is a WebAuthn credential
	records, err := srv.db.AuthStore().ListCredentials(t.Context(), "user-alice")
	require.NoError(t, err)
	require.Len(t, records, 2)

	userRecord, err := loadWebAuthnUser(t.Context(), srv.db.AuthStore(), user)
	require.NoError(t, err)
	require.NotNil(t, userRecord)
	require.Len(t, userRecord.WebAuthnCredentials(), 1)
}

func TestServerV2UpdateWrappedKeyRefusedWhilePairing(t *testing.T) {
	setTestConfig(t, "v2-wrapped-key-pairing.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	update := func(t *testing.T) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", alice.wrappedKeyUpdateBody(t, client), alice.cookie)
	}

	pairing := srv.actors.Pairing(alice.user.ID)
	sessionID, err := actors.NewPairingSessionID()
	require.NoError(t, err)
	_, err = pairing.Create(t.Context(), sessionID, "https://vault.example.com", protocolv2.PairingTTL, nil)
	require.NoError(t, err)

	res := update(t)
	require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	require.Contains(t, res.Body["error"], "device is being paired")

	// Once the pairing session ends, the password change goes through
	_, err = pairing.Cancel(t.Context(), sessionID, nil)
	require.NoError(t, err)

	res = update(t)
	require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
}

func TestServerV2ListCredentialsTypes(t *testing.T) {
	setTestConfig(t, "v2-list-credential-types.db")
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	cookie, _ := seedV2SessionCookie(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	addTestDeviceCredential(t, srv, db.AddCredentialInput{
		UserID:                      "user-alice",
		CredentialID:                device.credentialID,
		DisplayName:                 "iPhone",
		PublicKey:                   device.publicKeyJSON(t),
		WrappedPrimaryKey:           testDeviceWrappedPrimaryKey(t, device),
		WrappedAnchorKey:            testValidWrappedAnchorEnvelope(t),
		AttestationPayload:          "test-attestation-payload",
		AttestationSignatureEs384:   "test-es384-signature",
		AttestationSignatureMldsa87: "test-mldsa87-signature",
	})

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
	require.Len(t, items, 2)

	byType := map[string]map[string]any{}
	for _, item := range items {
		typ, _ := item["type"].(string)
		byType[typ] = item
	}

	passkey := byType[protocolv2.CredentialTypePasskey]
	require.NotNil(t, passkey)
	assert.Equal(t, "cred-user-alice", passkey["credentialId"])
	assert.NotContains(t, passkey, "publicKeys")
	assert.NotContains(t, passkey, "attestationPayload")

	dev := byType[protocolv2.CredentialTypeDevice]
	require.NotNil(t, dev)
	assert.Equal(t, device.credentialID, dev["credentialId"])
	assert.Equal(t, "iPhone", dev["displayName"])
	assert.Equal(t, "test-attestation-payload", dev["attestationPayload"])
	assert.Equal(t, "test-es384-signature", dev["attestationSignatureEs384"])
	assert.Equal(t, "test-mldsa87-signature", dev["attestationSignatureMldsa87"])
	assert.Equal(t, map[string]any{
		"signP256":    device.public.SignP256,
		"kaP256":      device.public.KaP256,
		"signMldsa65": device.public.SignMldsa65,
		"kemMlkem768": device.public.KemMlkem768,
	}, dev["publicKeys"])

	// The wrappers are never listed
	assert.NotContains(t, dev, "wrappedPrimaryKey")
	assert.NotContains(t, dev, "wrappedAnchorKey")
}

func TestServerV2UpdateWrappedKeyDevices(t *testing.T) {
	setTestConfig(t, "v2-wrapped-key-devices.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	device1 := newTestDeviceKeys(t)
	device1.addToUser(t, srv, alice.user.ID)
	device2 := newTestDeviceKeys(t)
	device2.addToUser(t, srv, alice.user.ID)
	as := srv.db.AuthStore()

	// body returns an update of alice's passkey that also re-wraps the given credentials, with every anchor signature bound to a fresh passkey assertion
	body := func(t *testing.T, credentialIDs ...string) (map[string]any, map[string]string) {
		t.Helper()

		reauth, challenge := alice.confirm(t, client, reauthActionUpdateWrappedKey)
		sign := func(credentialID string, wrappedPrimaryKey string, wrappedAnchorKey string) (string, string) {
			return signHybridMessage(t, alice.anchor, protocolv2.CanonicalWrappedKeyUpdateMessage(&protocolv2.WrappedKeyUpdatePayload{
				UserID:                alice.user.ID,
				CredentialID:          credentialID,
				WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash(wrappedPrimaryKey),
				WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash(wrappedAnchorKey),
				Challenge:             challenge,
				V:                     protocolv2.WrappedKeyUpdateVersion,
			}))
		}

		wrappedPrimaryKey := testValidWrappedPrimaryKeyEnvelope(t)
		wrappedAnchorKey := testValidWrappedAnchorEnvelope(t)
		sigEs, sigMl := sign(alice.credentialID, wrappedPrimaryKey, wrappedAnchorKey)
		wrappers := map[string]string{alice.credentialID: wrappedPrimaryKey}

		devices := make([]map[string]any, 0, len(credentialIDs))
		for _, id := range credentialIDs {
			deviceKey := testDeviceWrappedPrimaryKey(t, device1)
			deviceEs, deviceMl := sign(id, deviceKey, wrappedAnchorKey)
			devices = append(devices, map[string]any{
				"credentialId":      id,
				"wrappedPrimaryKey": deviceKey,
				"wrappedAnchorKey":  wrappedAnchorKey,
				"signatureEs384":    deviceEs,
				"signatureMldsa87":  deviceMl,
			})
			wrappers[id] = deviceKey
		}

		return map[string]any{
			"credentialId":      alice.credentialID,
			"wrappedPrimaryKey": wrappedPrimaryKey,
			"wrappedAnchorKey":  wrappedAnchorKey,
			"advanceEpoch":      true,
			"signatureEs384":    sigEs,
			"signatureMldsa87":  sigMl,
			"reauth":            reauth,
			"devices":           devices,
		}, wrappers
	}
	update := func(t *testing.T, body map[string]any) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/update-wrapped-key", body, alice.cookie)
	}
	state := func(t *testing.T) (int64, string) {
		t.Helper()
		user, err := as.GetUserByID(t.Context(), alice.user.ID)
		require.NoError(t, err)
		cred, err := as.GetCredentialForUser(t.Context(), alice.user.ID, device1.credentialID)
		require.NoError(t, err)
		return user.WrappedKeyEpoch, cred.WrappedPrimaryKey
	}

	t.Run("re-wraps the passkey and every device with the epoch advance", func(t *testing.T) {
		epoch, _ := state(t)

		req, wrappers := body(t, device1.credentialID, device2.credentialID)
		res := update(t, req)
		require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

		for id, want := range wrappers {
			cred, err := as.GetCredentialForUser(t.Context(), alice.user.ID, id)
			require.NoError(t, err)
			require.NotNil(t, cred)
			assert.Equal(t, want, cred.WrappedPrimaryKey, id)
			assert.Equal(t, epoch+1, cred.WrappedKeyEpoch, id)
		}

		rows := auditByType(t, srv, alice.user.ID, db.AuditAuthWrappedKeyUpdate)
		assert.Len(t, rows, 3)
	})

	t.Run("a device signature must cover that device", func(t *testing.T) {
		epoch, wrapper := state(t)

		req, _ := body(t, device1.credentialID, device2.credentialID)
		devices, _ := req["devices"].([]map[string]any)
		devices[0]["signatureEs384"], devices[1]["signatureEs384"] = devices[1]["signatureEs384"], devices[0]["signatureEs384"]
		res := update(t, req)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "devices[0]")

		newEpoch, newWrapper := state(t)
		assert.Equal(t, epoch, newEpoch)
		assert.Equal(t, wrapper, newWrapper)
	})

	t.Run("an unknown device rolls back the whole update", func(t *testing.T) {
		epoch, wrapper := state(t)

		stranger := newTestDeviceKeys(t)
		req, _ := body(t, device1.credentialID, stranger.credentialID)
		res := update(t, req)
		require.Equal(t, http.StatusNotFound, res.StatusCode, res.Body)

		newEpoch, newWrapper := state(t)
		assert.Equal(t, epoch, newEpoch)
		assert.Equal(t, wrapper, newWrapper)
	})

	t.Run("passkeys can't be re-wrapped as devices", func(t *testing.T) {
		epoch, wrapper := state(t)

		second := alice.addPasskey(t, srv)
		req, _ := body(t, device1.credentialID, base64.RawURLEncoding.EncodeToString(second.credentialID))
		res := update(t, req)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
		assert.Contains(t, res.Body["error"], "is not a device")

		newEpoch, newWrapper := state(t)
		assert.Equal(t, epoch, newEpoch)
		assert.Equal(t, wrapper, newWrapper)
	})

	t.Run("invalid device lists", func(t *testing.T) {
		cases := map[string]func(req map[string]any){
			"duplicate device": func(req map[string]any) {
				devices, _ := req["devices"].([]map[string]any)
				req["devices"] = append(devices, devices[0])
			},
			"the session's passkey": func(req map[string]any) {
				devices, _ := req["devices"].([]map[string]any)
				devices[0]["credentialId"] = alice.credentialID
			},
			"passkey envelope": func(req map[string]any) {
				devices, _ := req["devices"].([]map[string]any)
				devices[0]["wrappedPrimaryKey"] = testValidWrappedPrimaryKeyEnvelope(t)
			},
			"too many devices": func(req map[string]any) {
				devices, _ := req["devices"].([]map[string]any)
				many := make([]map[string]any, maxDeviceWrappedKeyUpdates+1)
				for i := range many {
					many[i] = devices[0]
				}
				req["devices"] = many
			},
		}
		for name, mutate := range cases {
			t.Run(name, func(t *testing.T) {
				req, _ := body(t, device1.credentialID)
				mutate(req)
				res := update(t, req)
				require.Equal(t, http.StatusBadRequest, res.StatusCode, res.Body)
			})
		}
	})
}

func TestServerV2DeleteLastPasskey(t *testing.T) {
	setTestConfig(t, "v2-delete-last-passkey.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	device := newTestDeviceKeys(t)
	device.addToUser(t, srv, alice.user.ID)

	records, err := srv.db.AuthStore().ListCredentials(t.Context(), alice.user.ID)
	require.NoError(t, err)
	var passkeyID, deviceID string
	for _, rec := range records {
		switch rec.CredentialType {
		case protocolv2.CredentialTypePasskey:
			passkeyID = rec.ID
		case protocolv2.CredentialTypeDevice:
			deviceID = rec.ID
		}
	}
	require.NotEmpty(t, passkeyID)
	require.NotEmpty(t, deviceID)

	deleteCredential := func(t *testing.T, id string) signupTestResponse {
		t.Helper()
		reauth, _ := alice.confirm(t, client, reauthActionDeleteCredential)
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/credentials/delete", map[string]any{"id": id, "reauth": reauth}, alice.cookie)
	}

	// The only passkey can't go while a device remains
	res := deleteCredential(t, passkeyID)
	require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	assert.Equal(t, "An account must keep at least one passkey", res.Body["error"])

	// The device can
	res = deleteCredential(t, deviceID)
	require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

	// Now the passkey is the last credential
	res = deleteCredential(t, passkeyID)
	require.Equal(t, http.StatusConflict, res.StatusCode, res.Body)
	assert.Equal(t, "Cannot delete the last credential", res.Body["error"])
}
