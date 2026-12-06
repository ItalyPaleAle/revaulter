//go:build unit

package clienttest

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/chacha20poly1305"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	// RequestKey is the request key the server accepts
	RequestKey = "request-key-abc"
	// OIDCToken is the OIDC token the server accepts, together with UserID in the X-Revaulter-User header
	// The server only compares it, so it doesn't need a valid signature
	// #nosec G101 -- test JWT fixture
	OIDCToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.c2lnbmF0dXJl"
	// RenewedOIDCToken is a second OIDC token, which tests can pass to SetOIDCToken to simulate the renewal of OIDCToken
	// #nosec G101 -- test JWT fixture
	RenewedOIDCToken = "eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJyZW5ld2VkIn0.c2lnbmF0dXJl"
	// UserID is the ID of the simulated user
	UserID = "user-1"
)

// Server simulates a Revaulter server and the browser attached to it
// It performs the real cryptographic operations, so tests exercise the full request path: E2EE request payload, operation, and E2EE response envelope
// Approval in the browser is implicit: every request is approved as soon as its result is requested
type Server struct {
	// Address of the server
	URL string

	t   *testing.T
	srv *httptest.Server

	// Static MLKEM1024-P384 request-encryption key of the simulated user
	requestKey *mlkem1024p384.PrivateKey

	// Hybrid anchor of the simulated user, and the pubkey bundle it signed
	anchorFingerprint string
	pubkeyBundle      map[string]any

	// Key material the simulated browser holds
	contentKey []byte
	ecdsaKeys  map[string]*ecdsa.PrivateKey
	ed25519Key ed25519.PrivateKey
	mldsaKeys  map[string]*mldsa.PrivateKey

	mu             sync.Mutex
	encryptAAD     *string
	hideMLDSAKeys  bool
	oidcToken      string
	counter        int
	pending        map[string]*pendingRequest
	lastNote       string
	lastCode       protocolv2.VerificationCode
	lastAgent      string
	lastResultAuth string
}

// pendingRequest is a request the simulated browser has received but not yet performed
type pendingRequest struct {
	Operation   string
	Algorithm   string
	KeyLabel    string
	Inner       protocolv2.RequestPayloadInner
	ResultToken string
}

// NewServer starts a simulated Revaulter server, which is stopped when the test ends
func NewServer(t *testing.T) *Server {
	t.Helper()

	requestKey, err := mlkem1024p384.GenerateKey()
	require.NoError(t, err)
	ecdsaKeys := map[string]*ecdsa.PrivateKey{}
	for _, alg := range []string{protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512} {
		params, _ := protocolv2.ECDSAParameters(alg)
		ecdsaKeys[alg], err = ecdsa.GenerateKey(params.Curve, rand.Reader)
		require.NoError(t, err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	mldsaKeys := map[string]*mldsa.PrivateKey{}
	for _, alg := range []string{protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87} {
		params, _ := protocolv2.MLDSAParameters(alg)
		mldsaKeys[alg], err = mldsa.GenerateKey(params)
		require.NoError(t, err)
	}

	contentKey := make([]byte, 32)
	_, err = rand.Read(contentKey)
	require.NoError(t, err)

	f := &Server{
		t:          t,
		requestKey: requestKey,
		contentKey: contentKey,
		ecdsaKeys:  ecdsaKeys,
		ed25519Key: ed25519Key,
		mldsaKeys:  mldsaKeys,
		pending:    make(map[string]*pendingRequest),
		oidcToken:  OIDCToken,
	}

	// The server also accepts HTTP/2 over cleartext, which is what clients built by clientcore.NewHTTPClient use for http:// addresses
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(f.handle))
	f.srv.Config.Protocols = &http.Protocols{}
	f.srv.Config.Protocols.SetHTTP1(true)
	f.srv.Config.Protocols.SetUnencryptedHTTP2(true)
	f.srv.Start()
	f.URL = f.srv.URL
	t.Cleanup(f.srv.Close)

	f.signPubkeyBundle()

	return f
}

// signPubkeyBundle creates the user's hybrid anchor, and signs the bundle of request public keys with it, like the browser does at signup
func (f *Server) signPubkeyBundle() {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(f.t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(f.t, err)

	esJWK, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(f.t, err)
	mlPubBytes := mlPriv.PublicKey().Bytes()
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPubBytes)

	f.anchorFingerprint, err = protocolv2.AnchorFingerprint(&esPriv.PublicKey, mlPubBytes)
	require.NoError(f.t, err)

	requestEncB64 := base64.RawURLEncoding.EncodeToString(f.requestKey.PublicKey().Bytes())

	msg := protocolv2.CanonicalPubkeyBundleMessage(&protocolv2.PubkeyBundlePayload{
		UserID:                 UserID,
		RequestEncAlg:          protocolv2.TransportAlg,
		RequestEncPubkey:       requestEncB64,
		AnchorEs384Crv:         esJWK.Crv,
		AnchorEs384Kty:         esJWK.Kty,
		AnchorEs384X:           esJWK.X,
		AnchorEs384Y:           esJWK.Y,
		AnchorMldsa87PublicKey: mlPubB64,
		V:                      protocolv2.PubkeyBundleVersion,
	})

	// The ES384 signature is the raw r||s encoding
	digest := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, esPriv, digest[:])
	require.NoError(f.t, err)
	esSig := make([]byte, protocolv2.ES384SignatureSize)
	r.FillBytes(esSig[:protocolv2.ES384SignatureSize/2])
	s.FillBytes(esSig[protocolv2.ES384SignatureSize/2:])

	mlSig, err := mlPriv.Sign(rand.Reader, msg, nil)
	require.NoError(f.t, err)

	f.pubkeyBundle = map[string]any{
		"userId":                       UserID,
		"requestEncAlg":                protocolv2.TransportAlg,
		"requestEncPubkey":             requestEncB64,
		"anchorEs384PublicKey":         esJWK.CanonicalBody(),
		"anchorMldsa87PublicKey":       mlPubB64,
		"pubkeyBundleVersion":          protocolv2.PubkeyBundleVersion,
		"pubkeyBundleSignatureEs384":   base64.RawURLEncoding.EncodeToString(esSig),
		"pubkeyBundleSignatureMldsa87": base64.RawURLEncoding.EncodeToString(mlSig),
	}
}

// AnchorFingerprint returns the fingerprint of the simulated user's anchor, as the web interface shows it
func (f *Server) AnchorFingerprint() string {
	return f.anchorFingerprint
}

// HTTPClient returns an HTTP client that can reach the server
func (f *Server) HTTPClient() *http.Client {
	return f.srv.Client()
}

// ECDSAPublicKey returns the public part of the ECDSA signing key the simulated browser signs with, for a canonical ECDSA algorithm
func (f *Server) ECDSAPublicKey(algorithm string) *ecdsa.PublicKey {
	key, ok := f.ecdsaKeys[algorithm]
	if !ok {
		return nil
	}

	return &key.PublicKey
}

// Ed25519PublicKey returns the public part of the Ed25519 signing key the simulated browser signs with
func (f *Server) Ed25519PublicKey() ed25519.PublicKey {
	pub, _ := f.ed25519Key.Public().(ed25519.PublicKey)
	return pub
}

// MLDSAPublicKey returns the public part of the ML-DSA signing key the simulated browser signs with, for a canonical ML-DSA algorithm
func (f *Server) MLDSAPublicKey(algorithm string) *mldsa.PublicKey {
	key, ok := f.mldsaKeys[algorithm]
	if !ok {
		return nil
	}

	return key.PublicKey()
}

// HideMLDSAPublicKeys makes the server answer requests for ML-DSA signing public keys with 404, as if the user hadn't created them
func (f *Server) HideMLDSAPublicKeys() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.hideMLDSAKeys = true
}

// LastNote returns the note attached to the most recent request
func (f *Server) LastNote() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lastNote
}

// LastVerificationCode returns the verification code inside the encrypted payload of the most recent request
func (f *Server) LastVerificationCode() protocolv2.VerificationCode {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lastCode
}

// LastUserAgent returns the User-Agent header of the most recent request
func (f *Server) LastUserAgent() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lastAgent
}

// SetEncryptAdditionalData makes the simulated browser echo aad as the additional data of encrypt results, instead of the requested one
// An empty value omits it
func (f *Server) SetEncryptAdditionalData(aad string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.encryptAAD = &aad
}

// SetOIDCToken replaces the OIDC token the server accepts
// From then on, the previous token is rejected, as if it had expired
func (f *Server) SetOIDCToken(token string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.oidcToken = token
}

// LastResultAuthorization returns the Authorization header sent with the most recent request for a result
func (f *Server) LastResultAuthorization() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.lastResultAuth
}

func (f *Server) handle(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/v2/request/")
	kind, credential := protocolv2.ParseAuthorization(r.Header.Get("Authorization"))

	f.mu.Lock()
	f.lastAgent = r.Header.Get("User-Agent")
	authorized := (kind == protocolv2.CredentialRequestKey && credential == RequestKey) ||
		(kind == protocolv2.CredentialJWT && credential == f.oidcToken && r.Header.Get(protocolv2.UserIDHeader) == UserID)
	if strings.HasPrefix(path, "result/") {
		// Results can also be retrieved with the request's result token
		f.lastResultAuth = r.Header.Get("Authorization")
		req, ok := f.pending[strings.TrimPrefix(path, "result/")]
		authorized = authorized || (ok && kind == protocolv2.CredentialResultToken && credential == req.ResultToken)
	}
	f.mu.Unlock()

	if !authorized {
		http.Error(w, "invalid request key", http.StatusUnauthorized)
		return
	}

	// Like the real server, the user ID header is optional with a request key, but must match when set
	userID := r.Header.Get(protocolv2.UserIDHeader)
	if userID != "" && userID != UserID {
		http.Error(w, "user ID does not match", http.StatusForbidden)
		return
	}

	switch {
	case r.Method == http.MethodGet && path == "pubkey":
		f.handlePubkey(w)
	case r.Method == http.MethodGet && path == "signing-pubkey":
		f.handleSigningPubkey(w, r)
	case r.Method == http.MethodGet && strings.HasPrefix(path, "result/"):
		f.handleResult(w, strings.TrimPrefix(path, "result/"))
	case r.Method == http.MethodPost:
		f.handleCreate(w, r, path)
	default:
		http.NotFound(w, r)
	}
}

func (f *Server) handlePubkey(w http.ResponseWriter) {
	writeJSON(w, f.pubkeyBundle)
}

func (f *Server) handleSigningPubkey(w http.ResponseWriter, r *http.Request) {
	algorithm := r.URL.Query().Get("algorithm")
	keyLabel := r.URL.Query().Get("label")

	var jwk any
	switch algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512:
		signingJWK, err := protocolv2.ECSigningJWKFromECDSA(f.ECDSAPublicKey(algorithm))
		if !assert.NoError(f.t, err) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwk = signingJWK
	case protocolv2.SigningAlgEd25519, protocolv2.SigningAlgEd25519ph:
		signingJWK, err := protocolv2.Ed25519SigningJWKFromPublicKey(f.Ed25519PublicKey())
		if !assert.NoError(f.t, err) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		jwk = signingJWK
	case protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87:
		f.mu.Lock()
		hide := f.hideMLDSAKeys
		f.mu.Unlock()
		if hide {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte(`{"error":"signing key not found"}`))
			return
		}

		signingJWK, err := protocolv2.AKPSigningJWKFromPublicKey(f.MLDSAPublicKey(algorithm))
		if !assert.NoError(f.t, err) {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}

		jwk = signingJWK
	default:
		http.Error(w, "unsupported algorithm", http.StatusBadRequest)
		return
	}

	jwkJSON, err := json.Marshal(jwk)
	if !assert.NoError(f.t, err) {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	writeJSON(w, map[string]any{
		"id":        "key-1",
		"algorithm": algorithm,
		"keyLabel":  keyLabel,
		"jwk":       json.RawMessage(jwkJSON),
	})
}

// handleCreate decrypts the E2EE request payload and stores it until the result is requested
func (f *Server) handleCreate(w http.ResponseWriter, r *http.Request, operation string) {
	defer r.Body.Close()

	var body struct {
		KeyLabel              string `json:"keyLabel"`
		Algorithm             string `json:"algorithm"`
		Timeout               string `json:"timeout"`
		Note                  string `json:"note"`
		RequestEncAlg         string `json:"requestEncAlg"`
		KemCiphertext         string `json:"kemCiphertext"`
		EncryptedPayloadNonce string `json:"encryptedPayloadNonce"`
		EncryptedPayload      string `json:"encryptedPayload"`
	}
	err := json.NewDecoder(r.Body).Decode(&body)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	if body.RequestEncAlg != protocolv2.TransportAlg {
		http.Error(w, "unexpected requestEncAlg", http.StatusBadRequest)
		return
	}

	// Derive the request encryption key from the MLKEM1024-P384 shared secret
	kemCT, err := base64.RawURLEncoding.DecodeString(body.KemCiphertext)
	require.NoError(f.t, err)
	sharedSecret, err := f.requestKey.Decapsulate(kemCT)
	require.NoError(f.t, err)

	key, err := hkdf.Key(sha256.New, sharedSecret, nil, "revaulter/v2/request-enc", 32)
	require.NoError(f.t, err)

	nonce, err := base64.RawURLEncoding.DecodeString(body.EncryptedPayloadNonce)
	require.NoError(f.t, err)
	ct, err := base64.RawURLEncoding.DecodeString(body.EncryptedPayload)
	require.NoError(f.t, err)

	aad := clientcore.BuildRequestEncAAD(body.Algorithm, body.KeyLabel, operation)
	plaintext, err := aesGCMOpen(key, nonce, ct, aad)
	if err != nil {
		http.Error(w, "failed to decrypt request payload: "+err.Error(), http.StatusBadRequest)
		return
	}

	var inner protocolv2.RequestPayloadInner
	err = json.Unmarshal(plaintext, &inner)
	require.NoError(f.t, err)

	f.mu.Lock()
	f.counter++
	state := "state-" + strconv.Itoa(f.counter)
	resultToken := "rvr_result-" + strconv.Itoa(f.counter)
	f.pending[state] = &pendingRequest{
		Operation:   operation,
		Algorithm:   body.Algorithm,
		KeyLabel:    body.KeyLabel,
		Inner:       inner,
		ResultToken: resultToken,
	}
	f.lastNote = body.Note
	f.lastCode = inner.VerificationCode
	f.mu.Unlock()

	writeJSON(w, protocolv2.RequestCreateResponse{State: state, Pending: true, ResultToken: resultToken})
}

// handleResult performs the requested operation and returns the E2EE response envelope
func (f *Server) handleResult(w http.ResponseWriter, state string) {
	f.mu.Lock()
	req, ok := f.pending[state]
	f.mu.Unlock()
	if !ok {
		http.Error(w, "unknown state", http.StatusNotFound)
		return
	}

	payload, err := f.performOperation(state, req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	// Encrypt the response to the client's ephemeral transport key
	clientTransportKey, err := clientcore.ParseRequestEncPubkey(req.Inner.ClientTransportKey)
	require.NoError(f.t, err)
	sharedSecret, kemCT, err := clientTransportKey.Encapsulate()
	require.NoError(f.t, err)

	key, err := clientcore.DeriveTransportKey(sharedSecret, state)
	require.NoError(f.t, err)

	aad := clientcore.BuildTransportAAD(state, req.Operation, req.Algorithm)
	nonce, ct, err := aesGCMSeal(key, payload, aad)
	require.NoError(f.t, err)

	writeJSON(w, protocolv2.RequestResultResponse{
		State: state,
		Done:  true,
		ResponseEnvelope: &protocolv2.ResponseEnvelope{
			TransportAlg:  protocolv2.TransportAlg,
			KemCiphertext: base64.RawURLEncoding.EncodeToString(kemCT),
			Nonce:         base64.RawURLEncoding.EncodeToString(nonce),
			Ciphertext:    base64.RawURLEncoding.EncodeToString(ct),
		},
	})
}

// performOperation runs the operation the browser would perform locally, and returns the JSON payload it produces
func (f *Server) performOperation(state string, req *pendingRequest) ([]byte, error) {
	value, err := base64.RawURLEncoding.DecodeString(req.Inner.Value)
	if err != nil {
		return nil, err
	}
	aad, err := base64.RawURLEncoding.DecodeString(req.Inner.AdditionalData)
	if err != nil {
		return nil, err
	}

	switch req.Operation {
	case protocolv2.OperationEncrypt:
		nonce, combined, err := operationSeal(req.Algorithm, f.contentKey, value, aad)
		if err != nil {
			return nil, err
		}

		// The browser splits the tag out of the combined AEAD output
		ciphertext := combined[:len(combined)-16]
		tag := combined[len(combined)-16:]
		out := map[string]any{
			"state":     state,
			"operation": req.Operation,
			"algorithm": req.Algorithm,
			"value":     base64.RawURLEncoding.EncodeToString(ciphertext),
			"nonce":     base64.RawURLEncoding.EncodeToString(nonce),
			"tag":       base64.RawURLEncoding.EncodeToString(tag),
		}
		echoedAAD := req.Inner.AdditionalData
		f.mu.Lock()
		if f.encryptAAD != nil {
			echoedAAD = *f.encryptAAD
		}
		f.mu.Unlock()
		if echoedAAD != "" {
			out["additionalData"] = echoedAAD
		}
		return json.Marshal(out)

	case protocolv2.OperationDecrypt:
		nonce, err := base64.RawURLEncoding.DecodeString(req.Inner.Nonce)
		if err != nil {
			return nil, err
		}
		tag, err := base64.RawURLEncoding.DecodeString(req.Inner.Tag)
		if err != nil {
			return nil, err
		}

		plaintext, err := operationOpen(req.Algorithm, f.contentKey, nonce, append(append([]byte{}, value...), tag...), aad)
		if err != nil {
			return nil, err
		}

		return json.Marshal(map[string]any{
			"state":     state,
			"operation": req.Operation,
			"algorithm": req.Algorithm,
			"value":     base64.RawURLEncoding.EncodeToString(plaintext),
		})

	case protocolv2.OperationSign:
		signature, keyID, err := f.sign(req.Algorithm, value)
		if err != nil {
			return nil, err
		}

		return json.Marshal(map[string]any{
			"state":        state,
			"operation":    req.Operation,
			"algorithm":    req.Algorithm,
			"keyLabel":     req.KeyLabel,
			"signature":    base64.RawURLEncoding.EncodeToString(signature),
			"signingKeyId": keyID,
		})

	default:
		return nil, errUnsupportedOperation
	}
}

// sign produces a signature the same way the browser does, and returns it alongside the thumbprint of the signing key
func (f *Server) sign(algorithm string, value []byte) ([]byte, string, error) {
	// ML-DSA requests carry μ
	if protocolv2.IsMLDSASigningAlgorithm(algorithm) {
		key := f.mldsaKeys[algorithm]
		sig, err := key.Sign(nil, value, crypto.MLDSAMu)
		if err != nil {
			return nil, "", err
		}

		jwk, err := protocolv2.AKPSigningJWKFromPublicKey(key.PublicKey())
		if err != nil {
			return nil, "", err
		}

		keyID, err := jwk.Thumbprint()
		if err != nil {
			return nil, "", err
		}

		return sig, keyID, nil
	}

	switch algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512:
		params, _ := protocolv2.ECDSAParameters(algorithm)
		key := f.ecdsaKeys[algorithm]
		r, s, err := ecdsa.Sign(rand.Reader, key, value)
		if err != nil {
			return nil, "", err
		}
		sig := make([]byte, params.SignatureSize())
		r.FillBytes(sig[:params.CoordinateSize])
		s.FillBytes(sig[params.CoordinateSize:])

		jwk, err := protocolv2.ECSigningJWKFromECDSA(&key.PublicKey)
		if err != nil {
			return nil, "", err
		}
		keyID, err := jwk.Thumbprint()
		if err != nil {
			return nil, "", err
		}

		return sig, keyID, nil

	case protocolv2.SigningAlgEd25519, protocolv2.SigningAlgEd25519ph:
		opts := crypto.SignerOpts(crypto.Hash(0))
		if algorithm == protocolv2.SigningAlgEd25519ph {
			opts = &ed25519.Options{Hash: crypto.SHA512}
		}
		sig, err := f.ed25519Key.Sign(rand.Reader, value, opts)
		if err != nil {
			return nil, "", err
		}

		jwk, err := protocolv2.Ed25519SigningJWKFromPublicKey(f.Ed25519PublicKey())
		if err != nil {
			return nil, "", err
		}
		keyID, err := jwk.Thumbprint()
		if err != nil {
			return nil, "", err
		}

		return sig, keyID, nil

	default:
		return nil, "", errUnsupportedOperation
	}
}

var errUnsupportedOperation = &unsupportedOperationError{}

type unsupportedOperationError struct{}

func (e *unsupportedOperationError) Error() string {
	return "unsupported operation"
}

func operationAEAD(algorithm string, key []byte) (cipher.AEAD, error) {
	canonical, ok := protocolv2.NormalizeEncryptionAlgorithm(algorithm)
	if !ok {
		return nil, errUnsupportedOperation
	}

	switch canonical {
	case protocolv2.EncryptionAlgXC20P:
		return chacha20poly1305.NewX(key)
	case protocolv2.EncryptionAlgC20P:
		return chacha20poly1305.New(key)
	default:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	}
}

func operationSeal(algorithm string, key, plaintext, aad []byte) (nonce []byte, ciphertext []byte, err error) {
	aead, err := operationAEAD(algorithm, key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, nil, err
	}

	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

func operationOpen(algorithm string, key, nonce, ciphertext, aad []byte) ([]byte, error) {
	aead, err := operationAEAD(algorithm, key)
	if err != nil {
		return nil, err
	}

	return aead.Open(nil, nonce, ciphertext, aad)
}

func aesGCMSeal(key, plaintext, aad []byte) (nonce []byte, ciphertext []byte, err error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, gcm.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, nil, err
	}

	return nonce, gcm.Seal(nil, nonce, plaintext, aad), nil
}

func aesGCMOpen(key, nonce, ciphertext, aad []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	return gcm.Open(nil, nonce, ciphertext, aad)
}

func writeJSON(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}
