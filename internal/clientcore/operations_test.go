package clientcore

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// newTestClient returns a client that talks to the test server
func newTestClient(t *testing.T, srv *httptest.Server, requestKey string) *Client {
	t.Helper()

	client, err := NewClient(Config{
		Server:       srv.URL,
		RequestKey:   requestKey,
		HTTPClient:   srv.Client(),
		NoTrustStore: true,
	})
	require.NoError(t, err)

	return client
}

// newTestRequestKey returns a test MLKEM1024-P384 key and an unsigned pubkey response (for NoTrustStore clients)
func newTestRequestKey(t *testing.T) (*mlkem1024p384.PrivateKey, map[string]any) {
	t.Helper()

	priv, err := mlkem1024p384.GenerateKey()
	require.NoError(t, err)

	return priv, map[string]any{
		"requestEncAlg":       protocolv2.TransportAlg,
		"requestEncPubkey":    base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
		"pubkeyBundleVersion": protocolv2.PubkeyBundleVersion,
	}
}

func decryptTestRequest(priv *mlkem1024p384.PrivateKey, req operationRequestBody, aad []byte) (*protocolv2.RequestPayloadInner, error) {
	kemCT, err := base64.RawURLEncoding.DecodeString(req.KemCiphertext)
	if err != nil {
		return nil, err
	}
	sharedSecret, err := priv.Decapsulate(kemCT)
	if err != nil {
		return nil, err
	}
	key, err := DeriveRequestEncKey(sharedSecret)
	if err != nil {
		return nil, err
	}

	nonce, err := base64.RawURLEncoding.DecodeString(req.EncryptedPayloadNonce)
	if err != nil {
		return nil, err
	}
	ct, err := base64.RawURLEncoding.DecodeString(req.EncryptedPayload)
	if err != nil {
		return nil, err
	}
	plaintext, err := testAESGCM(key).Open(nil, nonce, ct, aad)
	if err != nil {
		return nil, err
	}

	var inner protocolv2.RequestPayloadInner
	err = json.Unmarshal(plaintext, &inner)
	if err != nil {
		return nil, err
	}
	if inner.ClientTransportKey == "" {
		return nil, errors.New("missing client transport key")
	}

	return &inner, nil
}

func encryptTestResponse(clientTransportKey string, state string, plaintext, aad []byte) (*protocolv2.ResponseEnvelope, error) {
	pub, err := ParseRequestEncPubkey(clientTransportKey)
	if err != nil {
		return nil, err
	}
	sharedSecret, kemCT, err := pub.Encapsulate()
	if err != nil {
		return nil, err
	}
	key, err := DeriveTransportKey(sharedSecret, state)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, protocolv2.EnvelopeNonceSize)
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, err
	}
	ct := testAESGCM(key).Seal(nil, nonce, plaintext, aad)

	return &protocolv2.ResponseEnvelope{
		TransportAlg:  protocolv2.TransportAlg,
		KemCiphertext: base64.RawURLEncoding.EncodeToString(kemCT),
		Nonce:         base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext:    base64.RawURLEncoding.EncodeToString(ct),
		ResultType:    "bytes",
	}, nil
}

func testAESGCM(key []byte) cipher.AEAD {
	block, err := aes.NewCipher(key)
	if err != nil {
		panic(err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		panic(err)
	}
	return gcm
}

// testResponseEnvelope returns a size-valid dummy envelope that fails decryption
func testResponseEnvelope() *protocolv2.ResponseEnvelope {
	return &protocolv2.ResponseEnvelope{
		TransportAlg:  protocolv2.TransportAlg,
		KemCiphertext: base64.RawURLEncoding.EncodeToString(make([]byte, mlkem1024p384.CiphertextSize)),
		Nonce:         base64.RawURLEncoding.EncodeToString([]byte("123456789012")),
		Ciphertext:    base64.RawURLEncoding.EncodeToString(make([]byte, 32)),
	}
}

func TestClientExecuteRoundTrip(t *testing.T) {
	var createSeen atomic.Bool
	var capturedClientTransportKey string
	var capturedVerificationCode protocolv2.VerificationCode
	state := "state-test-1"
	plainResp := []byte(`{"ok":true,"value":"hello"}`)

	requestKey, pubkeyResp := newTestRequestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v2/request/pubkey"):
			authHeader := r.Header.Get("Authorization")
			if authHeader != "RequestKey request-key-123" {
				http.Error(w, "missing or wrong Authorization header: "+authHeader, http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(pubkeyResp)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v2/request/encrypt"):
			authHeader := r.Header.Get("Authorization")
			if authHeader != "RequestKey request-key-123" {
				http.Error(w, "missing or wrong Authorization header: "+authHeader, http.StatusUnauthorized)
				return
			}
			defer r.Body.Close()
			createSeen.Store(true)

			var req operationRequestBody
			err := json.NewDecoder(r.Body).Decode(&req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if req.KeyLabel != "disk-key" || req.Algorithm != "A256GCM" || req.RequestEncAlg != protocolv2.TransportAlg {
				http.Error(w, "unexpected request fields", http.StatusBadRequest)
				return
			}

			inner, err := decryptTestRequest(requestKey, req, BuildRequestEncAAD("A256GCM", "disk-key", "encrypt"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}
			capturedClientTransportKey = inner.ClientTransportKey
			capturedVerificationCode = inner.VerificationCode

			w.Header().Set("Content-Type", "application/json")
			err = json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
				State:   state,
				Pending: true,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/result/"+state):
			if !createSeen.Load() {
				http.Error(w, "create not seen yet", http.StatusInternalServerError)
				return
			}

			env, err := encryptTestResponse(capturedClientTransportKey, state, plainResp, BuildTransportAAD(state, "encrypt", "A256GCM"))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			w.Header().Set("Content-Type", "application/json")
			err = json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
				State:            state,
				Done:             true,
				ResponseEnvelope: env,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	var submittedState string
	var submittedCode protocolv2.VerificationCode
	client := newTestClient(t, srv, "request-key-123")
	res, err := client.Execute(t.Context(), Request{
		Operation: "encrypt",
		KeyLabel:  "disk-key",
		Algorithm: "A256GCM",
		Value:     base64.RawURLEncoding.EncodeToString([]byte("hello")),
		OnSubmitted: func(state string, code protocolv2.VerificationCode) {
			submittedState = state
			submittedCode = code
		},
	})
	require.NoError(t, err)
	require.Equal(t, state, res.State)
	require.Equal(t, state, submittedState)

	_, err = protocolv2.ParseVerificationCode(string(submittedCode))
	require.NoError(t, err)
	require.Equal(t, submittedCode, capturedVerificationCode)
	require.JSONEq(t, string(plainResp), string(res.Payload))
	require.True(t, createSeen.Load())
}

func TestClientRefusesOtherPubkeyBundleVersions(t *testing.T) {
	tests := []struct {
		name    string
		resp    map[string]any
		errMsg  string
		created bool
	}{
		{
			name:   "server from an older release",
			resp:   map[string]any{"userId": "user-1", "pubkeyBundleVersion": 2},
			errMsg: "older Revaulter release",
		},
		{
			name:   "server that predates bundle versions",
			resp:   map[string]any{"userId": "user-1"},
			errMsg: "older Revaulter release",
		},
		{
			name:   "server from a newer release",
			resp:   map[string]any{"userId": "user-1", "pubkeyBundleVersion": 4},
			errMsg: "upgrade the client",
		},
		{
			name:   "unsupported requestEncAlg",
			resp:   map[string]any{"userId": "user-1", "pubkeyBundleVersion": 3, "requestEncAlg": "xwing+a256gcm", "requestEncPubkey": "AAAA"},
			errMsg: "unsupported requestEncAlg",
		},
		{
			name:   "invalid key",
			resp:   map[string]any{"userId": "user-1", "pubkeyBundleVersion": 3, "requestEncAlg": protocolv2.TransportAlg, "requestEncPubkey": "AAAA"},
			errMsg: "invalid request public key",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var created atomic.Bool
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					created.Store(true)
				}
				err := json.NewEncoder(w).Encode(tt.resp)
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}))
			defer srv.Close()
			client := newTestClient(t, srv, "request-key-123")

			kp, err := NewTransportKeyPair()
			require.NoError(t, err)
			_, err = client.CreateRequest(t.Context(), Request{
				Operation: "encrypt",
				KeyLabel:  "disk-key",
				Algorithm: "A256GCM",
			}, kp)
			require.ErrorContains(t, err, tt.errMsg)
			require.False(t, created.Load())
		})
	}
}

func TestClientHintsOnUnsupportedRequestEncAlg(t *testing.T) {
	_, pubkeyResp := newTestRequestKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(`{"error":"Invalid request: unsupported requestEncAlg"}`))
			return
		}
		err := json.NewEncoder(w).Encode(pubkeyResp)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()
	client := newTestClient(t, srv, "request-key-123")

	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = client.CreateRequest(t.Context(), Request{
		Operation: "encrypt",
		KeyLabel:  "disk-key",
		Algorithm: "A256GCM",
	}, kp)
	require.ErrorContains(t, err, "unsupported requestEncAlg")
	require.ErrorContains(t, err, "upgrade both to the same release")
}

func TestClientGetResultFailed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
			State:  "s1",
			Failed: true,
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()
	client := newTestClient(t, srv, "request-key-123")

	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = client.GetResult(t.Context(), &PendingRequest{State: "s1"}, kp, BuildTransportAAD("s1", "", "A256GCM"), 0)
	require.ErrorContains(t, err, "canceled, denied, or failed")
}

func TestClientGetResultNotApproved(t *testing.T) {
	tests := []struct {
		name        string
		reason      string
		expectedErr error
		expectedMsg string
	}{
		{name: "declined", reason: protocolv2.RequestResultReasonCanceled, expectedErr: ErrRequestDeclined},
		{name: "expired", reason: protocolv2.RequestResultReasonExpired, expectedErr: ErrRequestExpired},
		{name: "server without a reason", expectedMsg: "declined, or it expired"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// The server answers 409 when a request ends without being approved
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				w.WriteHeader(http.StatusConflict)
				_ = json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
					State:  "s1",
					Failed: true,
					Reason: tt.reason,
				})
			}))
			defer srv.Close()
			client := newTestClient(t, srv, "request-key-123")

			kp, err := NewTransportKeyPair()
			require.NoError(t, err)
			_, err = client.GetResult(t.Context(), &PendingRequest{State: "s1"}, kp, BuildTransportAAD("s1", "", "A256GCM"), 0)
			require.Error(t, err)
			if tt.expectedErr != nil {
				require.ErrorIs(t, err, tt.expectedErr)
			} else {
				require.NotErrorIs(t, err, ErrRequestDeclined)
				require.NotErrorIs(t, err, ErrRequestExpired)
				require.ErrorContains(t, err, tt.expectedMsg)
			}
		})
	}
}

func TestClientGetResultCredential(t *testing.T) {
	tests := []struct {
		name        string
		resultToken string
		expected    string
	}{
		{
			name:        "uses the result token when the server issued one",
			resultToken: "rvr_abc",
			expected:    "ResultToken rvr_abc",
		},
		{
			name:     "falls back to the request key",
			expected: "RequestKey request-key-123",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var gotAuth atomic.Value
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				gotAuth.Store(r.Header.Get("Authorization"))
				err := json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
					State:  "s1",
					Failed: true,
				})
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}))
			defer srv.Close()
			client := newTestClient(t, srv, "request-key-123")

			kp, err := NewTransportKeyPair()
			require.NoError(t, err)
			_, err = client.GetResult(t.Context(), &PendingRequest{State: "s1", ResultToken: tt.resultToken}, kp, BuildTransportAAD("s1", "", "A256GCM"), 0)
			require.Error(t, err)
			require.Equal(t, tt.expected, gotAuth.Load())
		})
	}
}

func TestClientOIDCToken(t *testing.T) {
	var gotUser, gotAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUser.Store(r.Header.Get(protocolv2.UserIDHeader))
		gotAuth.Store(r.Header.Get("Authorization"))
		err := json.NewEncoder(w).Encode(PubkeyResponse{UserID: "other-user"})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	// #nosec G101 -- test JWT fixture
	const token = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"
	client, err := NewClient(Config{
		Server:       srv.URL,
		OIDCToken:    token,
		UserID:       "user-1",
		HTTPClient:   srv.Client(),
		NoTrustStore: true,
	})
	require.NoError(t, err)

	// The server returns another user's keys, which the client must refuse
	_, err = client.FetchPubkeyBundle(t.Context())
	require.ErrorContains(t, err, `public keys of user "other-user"`)
	require.Equal(t, "user-1", gotUser.Load())
	require.Equal(t, "Bearer "+token, gotAuth.Load())
}

func TestNewClientCredentials(t *testing.T) {
	// #nosec G101 -- test JWT fixture
	const token = "eyJhbGciOiJFUzI1NiJ9.e30.c2ln"
	provider := func(context.Context) string {
		return token
	}

	tests := []struct {
		name   string
		cfg    Config
		errMsg string
	}{
		{name: "request key", cfg: Config{RequestKey: "rvk_abc"}},
		{name: "OIDC token with user ID", cfg: Config{OIDCToken: token, UserID: "user-1"}},
		{name: "OIDC token provider with user ID", cfg: Config{OIDCTokenProvider: provider, UserID: "user-1"}},
		{name: "no credential", cfg: Config{}, errMsg: "one of the properties RequestKey, OIDCToken, or OIDCTokenProvider is required"},
		{name: "request key and OIDC token", cfg: Config{RequestKey: "rvk_abc", OIDCToken: token, UserID: "user-1"}, errMsg: "mutually exclusive"},
		{name: "OIDC token and provider", cfg: Config{OIDCToken: token, OIDCTokenProvider: provider, UserID: "user-1"}, errMsg: "mutually exclusive"},
		{name: "OIDC token without user ID", cfg: Config{OIDCToken: token}, errMsg: "UserID is required"},
		{name: "OIDC token provider without user ID", cfg: Config{OIDCTokenProvider: provider}, errMsg: "UserID is required"},
		{name: "OIDC token that isn't a JWT", cfg: Config{OIDCToken: "rvk_abc", UserID: "user-1"}, errMsg: "does not contain a JWT"},
		{name: "JWT as request key", cfg: Config{RequestKey: token}, errMsg: "pass OIDC tokens in the OIDCToken property"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := tt.cfg
			cfg.Server = "https://revaulter.example.com"
			cfg.NoTrustStore = true
			_, err := NewClient(cfg)
			if tt.errMsg == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.errMsg)
			}
		})
	}
}

func TestClientOIDCTokenProvider(t *testing.T) {
	var gotAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		err := json.NewEncoder(w).Encode(PubkeyResponse{UserID: "user-1"})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	// The provider returns a different token on each call, like one that refreshes an expired token
	tokens := []string{"eyJhbGciOiJFUzI1NiJ9.eyJuIjoxfQ.c2ln", "eyJhbGciOiJFUzI1NiJ9.eyJuIjoyfQ.c2ln", "", "not-a-jwt"}
	var calls atomic.Int32
	client, err := NewClient(Config{
		Server: srv.URL,
		OIDCTokenProvider: func(ctx context.Context) string {
			require.NotNil(t, ctx)
			return tokens[calls.Add(1)-1]
		},
		UserID:       "user-1",
		HTTPClient:   srv.Client(),
		NoTrustStore: true,
	})
	require.NoError(t, err)

	// The provider is invoked for every request
	_, err = client.FetchPubkeyBundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, "Bearer "+tokens[0], gotAuth.Load())

	_, err = client.FetchPubkeyBundle(t.Context())
	require.NoError(t, err)
	require.Equal(t, "Bearer "+tokens[1], gotAuth.Load())

	// Invalid tokens fail the request before it's sent
	_, err = client.FetchPubkeyBundle(t.Context())
	require.ErrorContains(t, err, "empty token")
	_, err = client.FetchPubkeyBundle(t.Context())
	require.ErrorContains(t, err, "not a JWT")
	require.Equal(t, "Bearer "+tokens[1], gotAuth.Load())
	require.EqualValues(t, 4, calls.Load())
}

func TestClientGetResultStateMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		err := json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
			State:            "other",
			Done:             true,
			ResponseEnvelope: testResponseEnvelope(),
		})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()
	client := newTestClient(t, srv, "request-key-123")

	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = client.GetResult(t.Context(), &PendingRequest{State: "expected"}, kp, BuildTransportAAD("expected", "", "A256GCM"), 0)
	require.ErrorContains(t, err, "response state mismatch")
}

// TestClientSignAndVerify exercises the full sign flow end to end:
// the client sends an encrypted digest, the simulated browser signs it with a
// freshly generated ECDSA P-256 key, the CLI decrypts the response envelope,
// and the test verifies the signature against that same public key
func TestClientSignAndVerify(t *testing.T) {
	var createSeen atomic.Bool
	var capturedClientTransportKey string
	var capturedDigest []byte
	state := "state-sign-1"
	keyLabel := "sign-label"

	// Generate the simulated browser's derived signing key (ECDSA P-256)
	signingKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// Prepare the digest the CLI will request to sign
	message := []byte("hello sign integration test")
	digest := sha256.Sum256(message)
	digestB64 := base64.RawURLEncoding.EncodeToString(digest[:])

	requestKey, pubkeyResp := newTestRequestKey(t)

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/v2/request/pubkey"):
			authHeader := r.Header.Get("Authorization")
			if authHeader != "RequestKey request-key-sign" {
				http.Error(w, "missing or wrong Authorization header: "+authHeader, http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			err := json.NewEncoder(w).Encode(pubkeyResp)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

		case r.Method == http.MethodPost && strings.HasSuffix(r.URL.Path, "/v2/request/sign"):
			authHeader := r.Header.Get("Authorization")
			if authHeader != "RequestKey request-key-sign" {
				http.Error(w, "missing or wrong Authorization header: "+authHeader, http.StatusUnauthorized)
				return
			}
			defer r.Body.Close()
			createSeen.Store(true)

			var req operationRequestBody
			err := json.NewDecoder(r.Body).Decode(&req)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			if req.KeyLabel != keyLabel || req.Algorithm != protocolv2.SigningAlgES256 || req.RequestEncAlg != protocolv2.TransportAlg {
				http.Error(w, "unexpected request fields", http.StatusBadRequest)
				return
			}

			inner, err := decryptTestRequest(requestKey, req, BuildRequestEncAAD(protocolv2.SigningAlgES256, keyLabel, protocolv2.OperationSign))
			if err != nil {
				http.Error(w, err.Error(), http.StatusBadRequest)
				return
			}

			// Capture the digest that the CLI asked the browser to sign
			gotDigest, err := base64.RawURLEncoding.DecodeString(inner.Value)
			if err != nil {
				http.Error(w, "invalid digest b64: "+err.Error(), http.StatusBadRequest)
				return
			}
			if len(gotDigest) != sha256.Size {
				http.Error(w, "unexpected digest length", http.StatusBadRequest)
				return
			}
			capturedDigest = gotDigest
			capturedClientTransportKey = inner.ClientTransportKey

			w.Header().Set("Content-Type", "application/json")
			err = json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
				State:   state,
				Pending: true,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

		case r.Method == http.MethodGet && strings.HasSuffix(r.URL.Path, "/result/"+state):
			if !createSeen.Load() {
				http.Error(w, "create not seen yet", http.StatusInternalServerError)
				return
			}

			// Simulate the browser signing the digest with the derived key
			// ES256 uses r||s raw encoding (not ASN.1) — each coordinate is padded to 32 bytes
			sigR, sigS, err := ecdsa.Sign(rand.Reader, signingKey, capturedDigest)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			rs := make([]byte, 64)
			sigR.FillBytes(rs[:32])
			sigS.FillBytes(rs[32:])

			respPayload, err := json.Marshal(map[string]any{
				"state":     state,
				"operation": protocolv2.OperationSign,
				"algorithm": protocolv2.SigningAlgES256,
				"keyLabel":  keyLabel,
				"signature": base64.RawURLEncoding.EncodeToString(rs),
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			// Transport encryption back to the CLI
			env, err := encryptTestResponse(capturedClientTransportKey, state, respPayload, BuildTransportAAD(state, protocolv2.OperationSign, protocolv2.SigningAlgES256))
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}

			w.Header().Set("Content-Type", "application/json")
			err = json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
				State:            state,
				Done:             true,
				ResponseEnvelope: env,
			})
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	client := newTestClient(t, srv, "request-key-sign")
	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	pending, err := client.CreateRequest(t.Context(), Request{
		Operation: protocolv2.OperationSign,
		KeyLabel:  keyLabel,
		Algorithm: protocolv2.SigningAlgES256,
		Value:     digestB64,
	}, kp)
	require.NoError(t, err)
	require.Equal(t, state, pending.State)

	aad := BuildTransportAAD(pending.State, protocolv2.OperationSign, protocolv2.SigningAlgES256)
	got, err := client.GetResult(t.Context(), pending, kp, aad, 0)
	require.NoError(t, err)
	require.True(t, createSeen.Load())

	// Decode the decrypted JSON envelope and verify each field
	var resp struct {
		State     string `json:"state"`
		Operation string `json:"operation"`
		Algorithm string `json:"algorithm"`
		KeyLabel  string `json:"keyLabel"`
		Signature string `json:"signature"`
	}
	err = json.Unmarshal(got, &resp)
	require.NoError(t, err)
	require.Equal(t, state, resp.State)
	require.Equal(t, protocolv2.OperationSign, resp.Operation)
	require.Equal(t, protocolv2.SigningAlgES256, resp.Algorithm)
	require.Equal(t, keyLabel, resp.KeyLabel)

	sig, err := base64.RawURLEncoding.DecodeString(resp.Signature)
	require.NoError(t, err)
	require.Len(t, sig, 64, "ES256 raw r||s must be exactly 64 bytes")

	// Verify the signature with the same public key used to sign — the whole
	// point of the test: a round-trip through the E2E encryption transport
	// must not corrupt or tamper with the signature
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	require.True(t, ecdsa.Verify(&signingKey.PublicKey, digest[:], r, s), "signature must verify against the signing public key and the original digest")

	// Sanity check: verify fails on a tampered digest
	tampered := make([]byte, len(digest))
	copy(tampered, digest[:])
	tampered[0] ^= 0xFF
	require.False(t, ecdsa.Verify(&signingKey.PublicKey, tampered, r, s), "signature must not verify against a different digest")
}

func TestClientGetResultRejectsMalformedEnvelope(t *testing.T) {
	tests := []struct {
		name   string
		modify func(env *protocolv2.ResponseEnvelope)
		errMsg string
	}{
		{name: "transport algorithm from an older release", modify: func(env *protocolv2.ResponseEnvelope) { env.TransportAlg = "ecdh-p256+mlkem768+a256gcm" }, errMsg: "unsupported transportAlg"},
		{name: "short KEM ciphertext", modify: func(env *protocolv2.ResponseEnvelope) {
			env.KemCiphertext = base64.RawURLEncoding.EncodeToString(make([]byte, mlkem1024p384.CiphertextSize-1))
		}, errMsg: "kemCiphertext must be"},
		{name: "short nonce", modify: func(env *protocolv2.ResponseEnvelope) {
			env.Nonce = base64.RawURLEncoding.EncodeToString(make([]byte, 8))
		}, errMsg: "nonce must be"},
		{name: "ciphertext shorter than the tag", modify: func(env *protocolv2.ResponseEnvelope) {
			env.Ciphertext = base64.RawURLEncoding.EncodeToString(make([]byte, 15))
		}, errMsg: "ciphertext must be"},
		{name: "invalid P-384 point", modify: func(env *protocolv2.ResponseEnvelope) {}, errMsg: "invalid P-384 ciphertext"},
		{name: "envelope encrypted to another key", modify: func(env *protocolv2.ResponseEnvelope) {
			other, err := NewTransportKeyPair()
			require.NoError(t, err)
			encrypted, err := encryptTestResponse(other.Public, "s1", []byte("{}"), BuildTransportAAD("s1", "", "A256GCM"))
			require.NoError(t, err)
			*env = *encrypted
		}, errMsg: "failed to decrypt envelope"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := testResponseEnvelope()
			tt.modify(env)
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				err := json.NewEncoder(w).Encode(protocolv2.RequestResultResponse{
					State:            "s1",
					Done:             true,
					ResponseEnvelope: env,
				})
				if err != nil {
					http.Error(w, err.Error(), http.StatusInternalServerError)
					return
				}
			}))
			defer srv.Close()
			client := newTestClient(t, srv, "request-key-123")

			kp, err := NewTransportKeyPair()
			require.NoError(t, err)
			_, err = client.GetResult(t.Context(), &PendingRequest{State: "s1"}, kp, BuildTransportAAD("s1", "", "A256GCM"), 0)
			require.ErrorContains(t, err, tt.errMsg)
		})
	}
}

func TestNormalizeRequest(t *testing.T) {
	t.Run("canonical forms", func(t *testing.T) {
		got, err := normalizeRequest(Request{Operation: protocolv2.OperationSign, KeyLabel: "Disk-Key", Algorithm: "ed25519"})
		require.NoError(t, err)
		require.Equal(t, "disk-key", got.KeyLabel)
		require.Equal(t, protocolv2.SigningAlgEd25519, got.Algorithm)

		// The server stores encryption algorithms as they're sent
		got, err = normalizeRequest(Request{Operation: protocolv2.OperationEncrypt, KeyLabel: "DISK", Algorithm: "aes-256-gcm"})
		require.NoError(t, err)
		require.Equal(t, "disk", got.KeyLabel)
		require.Equal(t, "aes-256-gcm", got.Algorithm)
	})

	tests := map[string]Request{
		"unknown operation":            {Operation: "wrap", KeyLabel: "disk", Algorithm: "A256GCM"},
		"operation in another case":    {Operation: "Encrypt", KeyLabel: "disk", Algorithm: "A256GCM"},
		"operation that is a path":     {Operation: "../result/x", KeyLabel: "disk", Algorithm: "A256GCM"},
		"unsupported signing alg":      {Operation: protocolv2.OperationSign, KeyLabel: "disk", Algorithm: "RS256"},
		"encryption alg for signing":   {Operation: protocolv2.OperationSign, KeyLabel: "disk", Algorithm: "A256GCM"},
		"unsupported encryption alg":   {Operation: protocolv2.OperationDecrypt, KeyLabel: "disk", Algorithm: "ES256"},
		"invalid key label":            {Operation: protocolv2.OperationEncrypt, KeyLabel: "disk key", Algorithm: "A256GCM"},
		"empty key label":              {Operation: protocolv2.OperationEncrypt, Algorithm: "A256GCM"},
		"key label that is too long":   {Operation: protocolv2.OperationEncrypt, KeyLabel: strings.Repeat("a", protocolv2.MaxKeyLabelLength+1), Algorithm: "A256GCM"},
		"line break in the key label":  {Operation: protocolv2.OperationEncrypt, KeyLabel: "disk\nv=2", Algorithm: "A256GCM"},
		"line break in the algorithm":  {Operation: protocolv2.OperationSign, KeyLabel: "disk", Algorithm: "ES256\nv=2"},
		"missing operation and fields": {},
	}
	for name, req := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := normalizeRequest(req)
			require.Error(t, err)
		})
	}
}

func TestClientRefusesInvalidState(t *testing.T) {
	_, pubkeyResp := newTestRequestKey(t)
	var posts atomic.Int32
	var paths []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		paths = append(paths, r.URL.Path)
		var err error
		if r.Method == http.MethodPost {
			posts.Add(1)
			err = json.NewEncoder(w).Encode(protocolv2.RequestCreateResponse{State: "../pubkey?x=", Pending: true})
		} else {
			err = json.NewEncoder(w).Encode(pubkeyResp)
		}
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()
	client := newTestClient(t, srv, "request-key-123")

	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = client.CreateRequest(t.Context(), Request{Operation: "encrypt", KeyLabel: "disk-key", Algorithm: "A256GCM"}, kp)
	require.ErrorContains(t, err, "invalid create response")
	require.EqualValues(t, 1, posts.Load())

	_, err = client.GetResult(t.Context(), &PendingRequest{State: "../pubkey"}, kp, nil, 0)
	require.ErrorContains(t, err, "invalid request state")

	require.Equal(t, []string{"/v2/request/pubkey", "/v2/request/encrypt"}, paths)
}

func TestClientRefusesOversizedResponses(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"state":"s1","error":"`))
		_, _ = w.Write([]byte(strings.Repeat("a", maxResponseBodySize)))
		_, _ = w.Write([]byte(`"}`))
	}))
	defer srv.Close()
	client := newTestClient(t, srv, "request-key-123")

	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = client.GetResult(t.Context(), &PendingRequest{State: "s1"}, kp, nil, 0)
	require.ErrorContains(t, err, "response is larger than")
}
