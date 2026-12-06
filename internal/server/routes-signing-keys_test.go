package server

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

type testSigningKeyMaterial struct {
	Algorithm string
	Priv      *ecdsa.PrivateKey
	JWK       protocolv2.ECSigningJWK
	JWKJSON   json.RawMessage
	PEM       string
	ID        string
}

// newSigningKeyMaterial returns an ES256 signing key with the JWK and PEM the web client sends for it
func newSigningKeyMaterial(t *testing.T) testSigningKeyMaterial {
	t.Helper()

	return newECSigningKeyMaterial(t, protocolv2.SigningAlgES256)
}

// newECSigningKeyMaterial returns a signing key for an ECDSA algorithm, with the JWK and PEM the web client sends for it
func newECSigningKeyMaterial(t *testing.T, algorithm string) testSigningKeyMaterial {
	t.Helper()

	params, ok := protocolv2.ECDSAParameters(algorithm)
	require.True(t, ok)
	priv, err := ecdsa.GenerateKey(params.Curve, rand.Reader)
	require.NoError(t, err)

	jwk, err := protocolv2.ECSigningJWKFromECDSA(&priv.PublicKey)
	require.NoError(t, err)
	jwkJSON, err := json.Marshal(jwk)
	require.NoError(t, err)

	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})

	id, err := jwk.Thumbprint()
	require.NoError(t, err)

	return testSigningKeyMaterial{
		Algorithm: algorithm,
		Priv:      priv,
		JWK:       jwk,
		JWKJSON:   jwkJSON,
		PEM:       string(pemBytes),
		ID:        id,
	}
}

// possession signs canonicalBody with km.Priv to build a possessionSignature
func (km testSigningKeyMaterial) possession(t *testing.T, canonicalBody string) string {
	t.Helper()

	params, ok := protocolv2.ECDSAParameters(km.Algorithm)
	require.True(t, ok)
	payload, err := protocolv2.ParseSigningKeyPublicationPayload(canonicalBody)
	require.NoError(t, err)
	h := params.Hash.New()
	_, _ = h.Write(protocolv2.CanonicalSigningKeyPossessionMessage(&payload))
	r, s, err := ecdsa.Sign(rand.Reader, km.Priv, h.Sum(nil))
	require.NoError(t, err)

	sig := make([]byte, params.SignatureSize())
	r.FillBytes(sig[:params.CoordinateSize])
	s.FillBytes(sig[params.CoordinateSize:])
	return base64.RawURLEncoding.EncodeToString(sig)
}

func TestV2SigningKeyRequestsHaveProofOnlyWhenComplete(t *testing.T) {
	createReq := &v2SigningKeyCreateRequest{}
	createReq.PublicationPayload = "payload"
	require.False(t, createReq.HasProof())

	createReq.PublicationSignatureEs384 = "es384"
	require.False(t, createReq.HasProof())

	createReq.PublicationSignatureMldsa87 = "mldsa87"
	require.True(t, createReq.HasProof())

	setPublishedReq := &v2SigningKeySetPublishedRequest{}
	setPublishedReq.PublicationPayload = "payload"
	require.False(t, setPublishedReq.HasProof())

	setPublishedReq.PublicationSignatureEs384 = "es384"
	require.False(t, setPublishedReq.HasProof())

	setPublishedReq.PublicationSignatureMldsa87 = "mldsa87"
	require.True(t, setPublishedReq.HasProof())
}

func TestServerV2SigningKeyPublishAndFetch(t *testing.T) {
	setTestConfig(t, "v2-signing-keys.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-sign-1", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doPost := func(t *testing.T, path string, body any, cookies ...*http.Cookie) (int, http.Header, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, res.Header, raw
	}
	doGet := func(t *testing.T, path string, cookies ...*http.Cookie) (int, http.Header, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
		require.NoError(t, err)
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, res.Header, raw
	}

	km := newSigningKeyMaterial(t)

	// Helper that builds a fresh proof bound to the specific (user, algorithm, label, keyId, epoch) tuple
	buildProofFor := func(label, kid string) (string, string, string) {
		return buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, label, kid, aliceUser.WrappedKeyEpoch)
	}
	mainPayload, mainSigEs, mainSigMl := buildProofFor("main", km.ID)

	// Unauthenticated publish is rejected
	status, _, _ := doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "main",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          mainPayload,
		"publicationSignatureEs384":   mainSigEs,
		"publicationSignatureMldsa87": mainSigMl,
		"possessionSignature":         km.possession(t, mainPayload),
	})
	require.Equal(t, http.StatusUnauthorized, status)

	// Publishing without a proof is rejected at the create handler
	status, _, body := doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm": protocolv2.SigningAlgES256,
		"keyLabel":  "main",
		"jwk":       km.JWKJSON,
		"pem":       km.PEM,
		"published": true,
	}, aliceCookie)
	require.Equal(t, http.StatusBadRequest, status, "publishing without a proof must be rejected: %s", body)

	// Successful create — returns 201 Created
	status, _, body = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "main",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          mainPayload,
		"publicationSignatureEs384":   mainSigEs,
		"publicationSignatureMldsa87": mainSigMl,
		"possessionSignature":         km.possession(t, mainPayload),
	}, aliceCookie)
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)
	var pubResp map[string]any
	require.NoError(t, json.Unmarshal(body, &pubResp))
	require.Equal(t, km.ID, pubResp["id"])
	require.Equal(t, protocolv2.SigningAlgES256, pubResp["algorithm"])
	require.Equal(t, "main", pubResp["keyLabel"])
	require.Equal(t, true, pubResp["published"])

	// A second create for the same (algorithm, keyLabel) is rejected with 409 — insert-only semantics
	dupPayload, dupSigEs, dupSigMl := buildProofFor("main", km.ID)
	status, _, body = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "main",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          dupPayload,
		"publicationSignatureEs384":   dupSigEs,
		"publicationSignatureMldsa87": dupSigMl,
		"possessionSignature":         km.possession(t, dupPayload),
	}, aliceCookie)
	require.Equal(t, http.StatusConflict, status, "unexpected body: %s", body)

	// Unauthenticated JWK fetch works and includes required metadata
	status, header, body := doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	require.Equal(t, "public, max-age=600", header.Get("Cache-Control"))
	var jwkResp map[string]any
	require.NoError(t, json.Unmarshal(body, &jwkResp))
	require.Equal(t, km.ID, jwkResp["id"])
	require.Equal(t, protocolv2.SigningAlgES256, jwkResp["algorithm"])
	require.Equal(t, "main", jwkResp["keyLabel"])
	require.NotZero(t, jwkResp["createdAt"])
	require.NotNil(t, jwkResp["jwk"])
	// JWK must match what was submitted
	jwkOut, err := json.Marshal(jwkResp["jwk"])
	require.NoError(t, err)
	var origJWK, returnedJWK map[string]any
	require.NoError(t, json.Unmarshal(km.JWKJSON, &origJWK))
	require.NoError(t, json.Unmarshal(jwkOut, &returnedJWK))
	require.Equal(t, origJWK, returnedJWK)
	// The public JSON also carries the publication proof and the user's anchor pubkeys so external clients can verify the binding
	require.Equal(t, mainPayload, jwkResp["publicationPayload"])
	require.Equal(t, mainSigEs, jwkResp["publicationSignatureEs384"])
	require.Equal(t, mainSigMl, jwkResp["publicationSignatureMldsa87"])
	require.Equal(t, aliceAnchor.Es384JWKBody, jwkResp["anchorEs384PublicKey"])
	require.Equal(t, aliceAnchor.Mldsa87PubBase64, jwkResp["anchorMldsa87PublicKey"])

	// Unauthenticated PEM fetch returns the re-encoded key as application/x-pem-file, which for a canonical submission is the same bytes
	// Browsers must never run it as a page, since anyone can publish a key on this origin
	status, header, body = doGet(t, "/v2/signing-keys/"+km.ID+".pem")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "public, max-age=600", header.Get("Cache-Control"))
	require.Contains(t, header.Get("Content-Type"), "application/x-pem-file")
	require.Equal(t, "nosniff", header.Get("X-Content-Type-Options"))
	require.Equal(t, "same-origin", header.Get("Referrer-Policy"))
	require.Equal(t, "same-origin", header.Get("Cross-Origin-Opener-Policy"))
	require.Equal(t, "same-origin", header.Get("Cross-Origin-Resource-Policy"))
	require.Equal(t, "default-src 'none'; sandbox", header.Get("Content-Security-Policy"))
	require.Equal(t, km.PEM, string(body))

	// Unknown ids return 404 without leaking whether a user/label exists
	status, _, _ = doGet(t, "/v2/signing-keys/"+"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"+".jwk")
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = doGet(t, "/v2/signing-keys/"+"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"+".pem")
	require.Equal(t, http.StatusNotFound, status)

	// The .json alias for .jwk returns the same body as .jwk
	status, _, body = doGet(t, "/v2/signing-keys/"+km.ID+".json")
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var jsonResp map[string]any
	require.NoError(t, json.Unmarshal(body, &jsonResp))
	require.Equal(t, km.ID, jsonResp["id"])

	// Unknown extensions return 404
	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".xml")
	require.Equal(t, http.StatusNotFound, status)

	// No public listing endpoint (404 at the parent path)
	status, _, _ = doGet(t, "/v2/signing-keys")
	require.NotEqual(t, http.StatusOK, status)
	status, _, _ = doGet(t, "/v2/signing-keys/")
	require.NotEqual(t, http.StatusOK, status)

	// Authenticated list returns the user's keys (metadata only — no jwk/pem fields)
	status, _, body = doGet(t, "/v2/api/signing-keys", aliceCookie)
	require.Equal(t, http.StatusOK, status, "body: %s", body)
	var items []map[string]any
	require.NoError(t, json.Unmarshal(body, &items))
	require.Len(t, items, 1)
	require.Equal(t, km.ID, items[0]["id"])
	require.Equal(t, "main", items[0]["keyLabel"])
	require.Nil(t, items[0]["jwk"], "list must not include JWK bytes")
	require.Nil(t, items[0]["pem"], "list must not include PEM bytes")

	// Timestamps must be RFC3339 strings that new Date() can parse on the client
	createdStr, createdOK := items[0]["createdAt"].(string)
	require.True(t, createdOK, "createdAt must be a JSON string, got %T (%v)", items[0]["createdAt"], items[0]["createdAt"])
	_, err = time.Parse(time.RFC3339, createdStr)
	require.NoError(t, err, "createdAt must be RFC3339, got %q", createdStr)
	updatedStr, updatedOK := items[0]["updatedAt"].(string)
	require.True(t, updatedOK, "updatedAt must be a JSON string, got %T (%v)", items[0]["updatedAt"], items[0]["updatedAt"])
	_, err = time.Parse(time.RFC3339, updatedStr)
	require.NoError(t, err, "updatedAt must be RFC3339, got %q", updatedStr)

	// Another user cannot unpublish Alice's key with her id — returns 404 since the row doesn't belong to Eve
	eveCookie, _ := seedV2SessionCookie(t, srv, "user-sign-2", "Eve")
	status, _, _ = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": false}, eveCookie)
	require.Equal(t, http.StatusNotFound, status, "Eve must not be able to flip Alice's key")

	// Key is still publicly fetchable
	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusOK, status)

	// Alice unpublishes by setting published=false — the row stays but the public endpoint stops serving it
	status, _, body = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": false}, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var item map[string]any
	require.NoError(t, json.Unmarshal(body, &item))
	require.Equal(t, km.ID, item["id"])
	require.Equal(t, false, item["published"])

	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".pem")
	require.Equal(t, http.StatusNotFound, status)

	// Re-publishing the same row via SetPublished brings it back without resubmitting key material
	status, _, body = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true}, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	require.NoError(t, json.Unmarshal(body, &item))
	require.Equal(t, true, item["published"])

	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusOK, status)

	// DELETE /v2/api/signing-keys/:id hard-deletes the row
	// Cross-user delete returns 404 so a guessed id can't probe another user's keys
	doDelete := func(t *testing.T, path string, cookies ...*http.Cookie) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
		require.NoError(t, err)
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	status, _ = doDelete(t, "/v2/api/signing-keys/"+km.ID, eveCookie)
	require.Equal(t, http.StatusNotFound, status, "Eve must not be able to delete Alice's key")

	status, body = doDelete(t, "/v2/api/signing-keys/"+km.ID, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var delResp map[string]any
	require.NoError(t, json.Unmarshal(body, &delResp))
	require.Equal(t, true, delResp["deleted"])

	// Row is gone — a second DELETE is a 404, and the public endpoint stops serving it
	status, _ = doDelete(t, "/v2/api/signing-keys/"+km.ID, aliceCookie)
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusNotFound, status)
	status, _, _ = doGet(t, "/v2/signing-keys/"+km.ID+".pem")
	require.Equal(t, http.StatusNotFound, status)

	// After delete, Alice can re-create under the same (algorithm, keyLabel)
	rePayload, reSigEs, reSigMl := buildProofFor("main", km.ID)
	status, _, body = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "main",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          rePayload,
		"publicationSignatureEs384":   reSigEs,
		"publicationSignatureMldsa87": reSigMl,
		"possessionSignature":         km.possession(t, rePayload),
	}, aliceCookie)
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)
}

func TestServerV2SigningKeyPublishValidatesInputs(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-validate.db")

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, _ := seedV2SessionCookie(t, srv, "validator-user", "Alice")

	doPost := func(t *testing.T, body any) int {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d/v2/api/signing-keys", testServerPort), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}

	km := newSigningKeyMaterial(t)

	// Unsupported algorithm rejected
	status := doPost(t, map[string]any{"algorithm": "RS256", "keyLabel": "k", "jwk": km.JWKJSON, "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// A P-256 key can't be stored for another ECDSA algorithm
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES384, "keyLabel": "k", "jwk": km.JWKJSON, "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// Missing keyLabel
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "jwk": km.JWKJSON, "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// Missing jwk
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": "k", "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// Missing pem
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": "k", "jwk": km.JWKJSON})
	require.Equal(t, http.StatusBadRequest, status)

	// JWK and PEM mismatch (different key material) — rejected
	other := newSigningKeyMaterial(t)
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": "k", "jwk": km.JWKJSON, "pem": other.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// Invalid JWK (wrong curve)
	bad := map[string]any{"kty": "EC", "crv": "P-384", "x": "aa", "y": "bb"}
	badJSON, err := json.Marshal(bad)
	require.NoError(t, err)
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": "k", "jwk": json.RawMessage(badJSON), "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// Long keyLabel
	longLabel := strings.Repeat("a", 130)
	status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": longLabel, "jwk": km.JWKJSON, "pem": km.PEM})
	require.Equal(t, http.StatusBadRequest, status)

	// A PEM with anything besides the key block is rejected, since the server would otherwise publish those bytes from its own origin
	for name, pemStr := range map[string]string{
		"data before the block": "<html><script>alert(1)</script></html>\n" + km.PEM,
		"data after the block":  km.PEM + "<html><script>alert(1)</script></html>\n",
		"a second block":        km.PEM + other.PEM,
		"headers":               strings.Replace(km.PEM, "-----\n", "-----\nComment: hello\n\n", 1),
	} {
		status = doPost(t, map[string]any{"algorithm": protocolv2.SigningAlgES256, "keyLabel": "k", "jwk": km.JWKJSON, "pem": pemStr})
		require.Equal(t, http.StatusBadRequest, status, "PEM with %s must be rejected", name)
	}
}

func TestValidateSigningJWKAndPEMReencodesPEM(t *testing.T) {
	km := newSigningKeyMaterial(t)

	// Whitespace differences are allowed, but the stored PEM is always the canonical encoding
	submitted := "\r\n\n" + strings.ReplaceAll(km.PEM, "\n", "\r\n") + "\n\n"
	key, err := validateSigningJWKAndPEM(protocolv2.SigningAlgES256, km.JWKJSON, submitted)
	require.NoError(t, err)
	require.Equal(t, km.ID, key.ID)
	require.Equal(t, km.PEM, key.PEM)

	// Same for Ed25519 keys
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edJWK, err := protocolv2.Ed25519SigningJWKFromPublicKey(pub)
	require.NoError(t, err)
	edJWKJSON, err := json.Marshal(edJWK)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki}))

	key, err = validateSigningJWKAndPEM(protocolv2.SigningAlgEd25519, edJWKJSON, strings.ReplaceAll(edPEM, "\n", "\r\n"))
	require.NoError(t, err)
	require.Equal(t, edPEM, key.PEM)
}

// TestServerV2SigningKeyAutoStoreOnSign exercises the full auto-store flow:
// a sign request is confirmed with a publicKey, which causes the server to
// store the key as published=false. The key must not be served from the
// public endpoint until the user explicitly publishes it
func TestServerV2SigningKeyAutoStoreOnSign(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-autostore.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-auto-sign", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doPost := func(t *testing.T, path string, body any, cookies ...*http.Cookie) (int, []byte) {
		t.Helper()

		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)

		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}

		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()

		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		return res.StatusCode, raw
	}

	doGet := func(t *testing.T, path string, cookies ...*http.Cookie) (int, []byte) {
		t.Helper()

		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
		require.NoError(t, err)

		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}

		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()

		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)

		return res.StatusCode, raw
	}

	// Build the ECDH transport JWK used only to satisfy the create-request body schema; the sign inner payload is opaque to the server

	// Create a sign request; keyLabel is the discriminator the auto-store keys on
	keyLabel := "auto-sign-label"
	createBody := newV2CreateRequestBody(keyLabel, protocolv2.SigningAlgES256)
	//nolint:bodyclose // Body is drained and closed inside doRequestKeyJSON
	createRes, createResp := doRequestKeyJSON(t, client, http.MethodPost, "sign", aliceUser.RequestKey, createBody)
	require.Equal(t, http.StatusAccepted, createRes.StatusCode, "unexpected body: %v", createResp)
	state, _ := createResp["state"].(string)
	require.NotEmpty(t, state)

	// Prepare the derived signing key material the browser would send alongside confirm
	km := newSigningKeyMaterial(t)

	// Confirm with both responseEnvelope and publicKey
	status, body := doPost(t, "/v2/api/confirm", map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": newV2ResponseEnvelope(),
		"publicKey": map[string]any{
			"jwk": km.JWKJSON,
			"pem": km.PEM,
		},
	}, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var confirmResp map[string]any
	require.NoError(t, json.Unmarshal(body, &confirmResp))
	require.Equal(t, true, confirmResp["confirmed"])

	// The key must appear in the user's list as published=false
	status, body = doGet(t, "/v2/api/signing-keys", aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var items []map[string]any
	require.NoError(t, json.Unmarshal(body, &items))
	require.Len(t, items, 1)
	require.Equal(t, km.ID, items[0]["id"])
	require.Equal(t, keyLabel, items[0]["keyLabel"])
	require.Equal(t, false, items[0]["published"], "auto-stored key must start as unpublished")

	// The public endpoint must NOT serve the auto-stored key (404)
	status, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusNotFound, status, "auto-stored but unpublished key must not be publicly fetchable")
	status, _ = doGet(t, "/v2/signing-keys/"+km.ID+".pem")
	require.Equal(t, http.StatusNotFound, status)

	// Posting the same material via create is rejected with 409 under insert-only semantics — promotion is done via SetPublished on the :id route
	dupPayload, dupSigEs, dupSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, keyLabel, km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    keyLabel,
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          dupPayload,
		"publicationSignatureEs384":   dupSigEs,
		"publicationSignatureMldsa87": dupSigMl,
		"possessionSignature":         km.possession(t, dupPayload),
	}, aliceCookie)
	require.Equal(t, http.StatusConflict, status, "unexpected body: %s", body)

	// Promoting the unproven auto-stored row to published requires a fresh proof on the request
	bareStatus, _ := doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true}, aliceCookie)
	require.Equal(t, http.StatusBadRequest, bareStatus, "POST /:id without proof must be rejected when the row has none")

	// Promote the auto-stored row via POST /v2/api/signing-keys/:id with {published:true} + a publication proof
	promotePayload, promoteSigEs, promoteSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, keyLabel, km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{
		"published":                   true,
		"publicationPayload":          promotePayload,
		"publicationSignatureEs384":   promoteSigEs,
		"publicationSignatureMldsa87": promoteSigMl,
		"possessionSignature":         km.possession(t, promotePayload),
	}, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var pubResp map[string]any
	require.NoError(t, json.Unmarshal(body, &pubResp))
	require.Equal(t, km.ID, pubResp["id"], "promotion must preserve the thumbprint id")
	require.Equal(t, true, pubResp["published"])

	// List now reports it as published
	status, body = doGet(t, "/v2/api/signing-keys", aliceCookie)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, json.Unmarshal(body, &items))
	require.Len(t, items, 1)
	require.Equal(t, true, items[0]["published"])

	// Public endpoint now serves the JWK and PEM
	status, body = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var jwkResp map[string]any
	require.NoError(t, json.Unmarshal(body, &jwkResp))
	require.Equal(t, km.ID, jwkResp["id"])
	status, body = doGet(t, "/v2/signing-keys/"+km.ID+".pem")
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, km.PEM, string(body))
}

func TestServerV2RequestSigningPubkeyReturnsAutoStoredKey(t *testing.T) {
	setTestConfig(t, "v2-request-signing-pubkey.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	_, aliceUser := seedV2SessionCookie(t, srv, "user-request-signing-pubkey", "Alice")

	keyLabel := "prod+ssh"
	km := newSigningKeyMaterial(t)
	_, err := srv.db.SigningKeyStore().AutoStoreUnpublished(t.Context(), db.InsertSigningKeyInput{
		ID:        km.ID,
		UserID:    aliceUser.ID,
		Algorithm: protocolv2.SigningAlgES256,
		KeyLabel:  keyLabel,
		JWK:       string(km.JWKJSON),
		PEM:       km.PEM,
		Published: false,
	})
	require.NoError(t, err)

	// The label contains '+', so this route must work when the client URL-encodes the query string
	//nolint:bodyclose
	res, out := doRequestKeyJSON(t, client, http.MethodGet, "signing-pubkey?label=prod%2Bssh&algorithm=ES256", aliceUser.RequestKey, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "unexpected body: %v", out)
	require.Equal(t, km.ID, out["id"])
	require.Equal(t, keyLabel, out["keyLabel"])
	require.Equal(t, protocolv2.SigningAlgES256, out["algorithm"])
	require.NotNil(t, out["jwk"])

	// Auto-stored rows carry no publication proof, so the proof fields must be absent
	// Clients that bind the key to a pinned anchor (the SSH agent) rely on this to tell a proven key from an unproven one
	require.NotContains(t, out, "publicationPayload")
	require.NotContains(t, out, "publicationSignatureEs384")
	require.NotContains(t, out, "publicationSignatureMldsa87")
}

// TestServerV2RequestSigningPubkeyReturnsPublicationProof asserts the endpoint surfaces the stored proof
func TestServerV2RequestSigningPubkeyReturnsPublicationProof(t *testing.T) {
	setTestConfig(t, "v2-request-signing-pubkey-proof.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	_, aliceUser := seedV2SessionCookie(t, srv, "user-request-signing-pubkey-proof", "Alice")

	keyLabel := "ssh-main"
	km := newSigningKeyMaterial(t)
	_, err := srv.db.SigningKeyStore().Create(t.Context(), db.InsertSigningKeyInput{
		ID:                          km.ID,
		UserID:                      aliceUser.ID,
		Algorithm:                   protocolv2.SigningAlgES256,
		KeyLabel:                    keyLabel,
		JWK:                         string(km.JWKJSON),
		PEM:                         km.PEM,
		Published:                   true,
		PublicationPayload:          "canonical-payload",
		PublicationSignatureEs384:   "sig-es384",
		PublicationSignatureMldsa87: "sig-mldsa87",
	})
	require.NoError(t, err)

	//nolint:bodyclose
	res, out := doRequestKeyJSON(t, client, http.MethodGet, "signing-pubkey?label=ssh-main&algorithm=ES256", aliceUser.RequestKey, nil)
	require.Equal(t, http.StatusOK, res.StatusCode, "unexpected body: %v", out)
	require.Equal(t, km.ID, out["id"])
	require.Equal(t, "canonical-payload", out["publicationPayload"])
	require.Equal(t, "sig-es384", out["publicationSignatureEs384"])
	require.Equal(t, "sig-mldsa87", out["publicationSignatureMldsa87"])
}

func TestServerV2RequestSigningPubkeyRejectsInvalidRequests(t *testing.T) {
	setTestConfig(t, "v2-request-signing-pubkey-invalid.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	_, aliceUser := seedV2SessionCookie(t, srv, "user-request-signing-pubkey-invalid", "Alice")

	tests := []struct {
		name   string
		query  string
		status int
	}{
		{name: "missing label", query: "signing-pubkey", status: http.StatusBadRequest},
		{name: "invalid label", query: "signing-pubkey?label=bad%20label", status: http.StatusBadRequest},
		{name: "unsupported algorithm", query: "signing-pubkey?label=missing&algorithm=HS256", status: http.StatusBadRequest},
		{name: "not found", query: "signing-pubkey?label=missing&algorithm=ES256", status: http.StatusNotFound},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			//nolint:bodyclose
			res, _ := doRequestKeyJSON(t, client, http.MethodGet, tt.query, aliceUser.RequestKey, nil)
			require.Equal(t, tt.status, res.StatusCode)
		})
	}
}

// TestServerV2SigningKeyAutoStoreSkippedOnNonSign confirms that auto-store only
// fires for sign operations — an encrypt confirm with a publicKey payload must
// not cause a row to be written
func TestServerV2SigningKeyAutoStoreSkippedOnNonSign(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-autostore-skip.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-skip-sign", "Alice")

	//nolint:bodyclose // Body is drained and closed inside doRequestKeyJSON
	res, createResp := doRequestKeyJSON(t, client, http.MethodPost, "encrypt", aliceUser.RequestKey, newV2CreateRequestBody("disk-key", "A256GCM"))
	require.Equal(t, http.StatusAccepted, res.StatusCode, "unexpected body: %v", createResp)
	state, _ := createResp["state"].(string)
	require.NotEmpty(t, state)

	km := newSigningKeyMaterial(t)

	confirmBody, err := json.Marshal(map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": newV2ResponseEnvelope(),
		// publicKey sent on a non-sign op must be ignored rather than fail the confirm
		"publicKey": map[string]any{
			"jwk": km.JWKJSON,
			"pem": km.PEM,
		},
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d/v2/api/confirm", testServerPort), bytes.NewReader(confirmBody))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(aliceCookie)
	confirmRes, err := client.Do(req)
	require.NoError(t, err)
	body, err := io.ReadAll(confirmRes.Body)
	confirmRes.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, confirmRes.StatusCode, "unexpected body: %s", body)

	// No auto-stored row must exist for an encrypt op
	listReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d/v2/api/signing-keys", testServerPort), nil)
	require.NoError(t, err)
	listReq.AddCookie(aliceCookie)
	listRes, err := client.Do(listReq)
	require.NoError(t, err)
	listBody, err := io.ReadAll(listRes.Body)
	listRes.Body.Close()
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, listRes.StatusCode)
	var items []map[string]any
	require.NoError(t, json.Unmarshal(listBody, &items))
	require.Empty(t, items, "encrypt op must not trigger auto-store")
}

// TestServerV2SigningKeyUniqueLabelRejectsDuplicate verifies the insert-only semantics of POST /v2/api/signing-keys:
// creating a second key under the same (user, algorithm, keyLabel) returns 409 Conflict and does NOT replace the existing key
// The caller must DELETE the existing row first if they want to store different material under the same label
func TestServerV2SigningKeyUniqueLabelRejectsDuplicate(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-duplicate.db")

	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "duplicate-user", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	km1 := newSigningKeyMaterial(t)
	km2 := newSigningKeyMaterial(t)
	require.NotEqual(t, km1.ID, km2.ID)

	create := func(km testSigningKeyMaterial) int {
		payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "shared", km.ID, aliceUser.WrappedKeyEpoch)
		body, err := json.Marshal(map[string]any{
			"algorithm":                   protocolv2.SigningAlgES256,
			"keyLabel":                    "shared",
			"jwk":                         km.JWKJSON,
			"pem":                         km.PEM,
			"published":                   true,
			"publicationPayload":          payload,
			"publicationSignatureEs384":   sigEs,
			"publicationSignatureMldsa87": sigMl,
			"possessionSignature":         km.possession(t, payload),
		})
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d/v2/api/signing-keys", testServerPort), bytes.NewReader(body))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	del := func(id string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodDelete, fmt.Sprintf("https://localhost:%d/v2/api/signing-keys/%s", testServerPort, id), nil)
		require.NoError(t, err)
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}
	getJWK := func(id string) int {
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d/v2/signing-keys/%s.jwk", testServerPort, id), nil)
		require.NoError(t, err)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		_, _ = io.Copy(io.Discard, res.Body)
		return res.StatusCode
	}

	// First create succeeds
	require.Equal(t, http.StatusCreated, create(km1))

	// Second create under the same label is rejected — the existing row is not replaced
	require.Equal(t, http.StatusConflict, create(km2))

	// The original key remains reachable; the second key's id was never stored
	require.Equal(t, http.StatusOK, getJWK(km1.ID))
	require.Equal(t, http.StatusNotFound, getJWK(km2.ID))

	// After deleting the existing row, a new create under the same label succeeds with the new material
	require.Equal(t, http.StatusOK, del(km1.ID))
	require.Equal(t, http.StatusCreated, create(km2))
	require.Equal(t, http.StatusOK, getJWK(km2.ID))
	require.Equal(t, http.StatusNotFound, getJWK(km1.ID))
}

// TestServerV2SigningKeyGetForUser exercises GET /v2/api/signing-keys/:id:
// - requires authentication
// - returns 404 for unknown ids and for ids owned by a different user
// - returns the row (including jwk and pem) regardless of the published flag
func TestServerV2SigningKeyGetForUser(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-get.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-get-sign", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)
	eveCookie, _ := seedV2SessionCookie(t, srv, "user-get-sign-eve", "Eve")

	doGet := func(t *testing.T, path string, cookies ...*http.Cookie) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
		require.NoError(t, err)
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}
	doPost := func(t *testing.T, path string, body any, cookies ...*http.Cookie) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		for _, c := range cookies {
			if c != nil {
				req.AddCookie(c)
			}
		}
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	// A fresh created key must be fetchable via the authenticated GET endpoint
	published := newSigningKeyMaterial(t)
	pubPayload, pubSigEs, pubSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "get-published", published.ID, aliceUser.WrappedKeyEpoch)
	status, body := doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "get-published",
		"jwk":                         published.JWKJSON,
		"pem":                         published.PEM,
		"published":                   true,
		"publicationPayload":          pubPayload,
		"publicationSignatureEs384":   pubSigEs,
		"publicationSignatureMldsa87": pubSigMl,
		"possessionSignature":         published.possession(t, pubPayload),
	}, aliceCookie)
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// Unauthenticated GET is rejected (this route requires a session — it exposes PEM/JWK for an auto-stored, unpublished row)
	status, _ = doGet(t, "/v2/api/signing-keys/"+published.ID)
	require.Equal(t, http.StatusUnauthorized, status)

	// Authenticated GET returns the full record including jwk and pem
	status, body = doGet(t, "/v2/api/signing-keys/"+published.ID, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var detail map[string]any
	require.NoError(t, json.Unmarshal(body, &detail))
	require.Equal(t, published.ID, detail["id"])
	require.Equal(t, protocolv2.SigningAlgES256, detail["algorithm"])
	require.Equal(t, "get-published", detail["keyLabel"])
	require.Equal(t, true, detail["published"])
	require.Equal(t, published.PEM, detail["pem"])
	// JWK must match what was submitted
	jwkOut, err := json.Marshal(detail["jwk"])
	require.NoError(t, err)
	var origJWK, returnedJWK map[string]any
	require.NoError(t, json.Unmarshal(published.JWKJSON, &origJWK))
	require.NoError(t, json.Unmarshal(jwkOut, &returnedJWK))
	require.Equal(t, origJWK, returnedJWK)

	// Cross-user fetch returns 404 so a guessed id can't probe another user's keys
	status, _ = doGet(t, "/v2/api/signing-keys/"+published.ID, eveCookie)
	require.Equal(t, http.StatusNotFound, status)

	// Unknown id returns 404 for the authenticated owner too
	status, _ = doGet(t, "/v2/api/signing-keys/"+"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef", aliceCookie)
	require.Equal(t, http.StatusNotFound, status)

	// Auto-stored rows (published=false) must also be returned by the authenticated GET — the UI uses this to re-export an auto-stored key without publishing it
	createBody := newV2CreateRequestBody("get-auto", protocolv2.SigningAlgES256)
	//nolint:bodyclose // Body is drained and closed inside doRequestKeyJSON
	createRes, createResp := doRequestKeyJSON(t, client, http.MethodPost, "sign", aliceUser.RequestKey, createBody)
	require.Equal(t, http.StatusAccepted, createRes.StatusCode, "unexpected body: %v", createResp)
	state, _ := createResp["state"].(string)
	require.NotEmpty(t, state)

	auto := newSigningKeyMaterial(t)
	status, body = doPost(t, "/v2/api/confirm", map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": newV2ResponseEnvelope(),
		"publicKey": map[string]any{
			"jwk": auto.JWKJSON,
			"pem": auto.PEM,
		},
	}, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)

	status, body = doGet(t, "/v2/api/signing-keys/"+auto.ID, aliceCookie)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	require.NoError(t, json.Unmarshal(body, &detail))
	require.Equal(t, auto.ID, detail["id"])
	require.Equal(t, "get-auto", detail["keyLabel"])
	require.Equal(t, false, detail["published"], "auto-stored row must still be fetchable and report published=false")
	require.Equal(t, auto.PEM, detail["pem"])

	// Eve cannot reach the auto-stored row either
	status, _ = doGet(t, "/v2/api/signing-keys/"+auto.ID, eveCookie)
	require.Equal(t, http.StatusNotFound, status)
}

// TestServerV2SigningKeyProofRejectsTampered confirms that the proof verifier rejects payloads bound to mismatched fields, stale createdAt, and bad signatures
func TestServerV2SigningKeyProofRejectsTampered(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-proof-rejects.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-proof-rej", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doPost := func(t *testing.T, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d/v2/api/signing-keys", testServerPort), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	km := newSigningKeyMaterial(t)

	// Build a wrong-keyId payload (signed but for a different thumbprint)
	other := newSigningKeyMaterial(t)
	wrongKidPayload, wrongKidSigEs, wrongKidSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "rej", other.ID, aliceUser.WrappedKeyEpoch)
	status, body := doPost(t, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "rej",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          wrongKidPayload,
		"publicationSignatureEs384":   wrongKidSigEs,
		"publicationSignatureMldsa87": wrongKidSigMl,
		"possessionSignature":         km.possession(t, wrongKidPayload),
	})
	require.Equal(t, http.StatusBadRequest, status, "wrong keyId must be rejected: %s", body)

	// Stale createdAt (outside ±2 min window): handcraft a payload + signature
	stalePayload := &protocolv2.SigningKeyPublicationPayload{
		UserID:          aliceUser.ID,
		Algorithm:       protocolv2.SigningAlgES256,
		KeyLabel:        "rej",
		KeyID:           km.ID,
		WrappedKeyEpoch: aliceUser.WrappedKeyEpoch,
		CreatedAt:       time.Now().Add(-10 * time.Minute).Unix(),
		V:               protocolv2.SigningKeyPublicationVersion,
	}
	staleBody, staleEs, staleMl := signSigningKeyPublication(t, aliceAnchor, stalePayload)
	status, body = doPost(t, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "rej",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          staleBody,
		"publicationSignatureEs384":   staleEs,
		"publicationSignatureMldsa87": staleMl,
		"possessionSignature":         km.possession(t, staleBody),
	})
	require.Equal(t, http.StatusBadRequest, status, "stale createdAt must be rejected: %s", body)

	// Tampered signature: mutate one byte after signing
	goodPayload, goodSigEs, _ := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "rej", km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "rej",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          goodPayload,
		"publicationSignatureEs384":   goodSigEs,
		"publicationSignatureMldsa87": "AAAA",
		"possessionSignature":         km.possession(t, goodPayload),
	})
	require.Equal(t, http.StatusBadRequest, status, "bad ML-DSA signature must be rejected: %s", body)

	// A valid anchor proof without a proof of possession is rejected
	goodPayload, goodSigEs, goodSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "rej", km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "rej",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          goodPayload,
		"publicationSignatureEs384":   goodSigEs,
		"publicationSignatureMldsa87": goodSigMl,
	})
	require.Equal(t, http.StatusBadRequest, status, "missing proof of possession must be rejected: %s", body)
	require.Contains(t, string(body), "possessionSignature is required")

	// A proof of possession made by a different key is rejected
	status, body = doPost(t, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "rej",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          goodPayload,
		"publicationSignatureEs384":   goodSigEs,
		"publicationSignatureMldsa87": goodSigMl,
		"possessionSignature":         other.possession(t, goodPayload),
	})
	require.Equal(t, http.StatusBadRequest, status, "proof of possession by another key must be rejected: %s", body)
	require.Contains(t, string(body), "proof of possession failed")

	// Nothing was stored
	rec, err := srv.db.SigningKeyStore().GetForUser(t.Context(), aliceUser.ID, km.ID)
	require.NoError(t, err)
	require.Nil(t, rec)
}

func TestServerV2SigningKeyCannotClaimAnotherUsersKey(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-claim.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-claim-alice", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)
	eveCookie, eveUser := seedV2SessionCookie(t, srv, "user-claim-eve", "Eve")
	eveAnchor := seedV2AnchorForUser(t, srv, eveUser.ID)

	doPost := func(t *testing.T, path string, cookie *http.Cookie, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(cookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}
	getPublic := func(t *testing.T, id string) (int, map[string]any) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d/v2/signing-keys/%s.jwk", testServerPort, id), nil)
		require.NoError(t, err)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		var out map[string]any
		_ = json.NewDecoder(res.Body).Decode(&out)
		return res.StatusCode, out
	}

	km := newSigningKeyMaterial(t)

	// Eve stores it first, unpublished, which needs no proof
	status, body := doPost(t, "/v2/api/signing-keys", eveCookie, map[string]any{
		"algorithm": protocolv2.SigningAlgES256,
		"keyLabel":  "stolen",
		"jwk":       km.JWKJSON,
		"pem":       km.PEM,
		"published": false,
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// Eve can't publish it: her anchor signs the payload, but she can't make the proof of possession
	evePayload, eveSigEs, eveSigMl := buildSigningKeyPublicationProof(t, eveAnchor, eveUser.ID, protocolv2.SigningAlgES256, "stolen", km.ID, eveUser.WrappedKeyEpoch)
	eveKey := newSigningKeyMaterial(t)
	status, body = doPost(t, "/v2/api/signing-keys/"+km.ID, eveCookie, map[string]any{
		"published":                   true,
		"publicationPayload":          evePayload,
		"publicationSignatureEs384":   eveSigEs,
		"publicationSignatureMldsa87": eveSigMl,
		"possessionSignature":         eveKey.possession(t, evePayload),
	})
	require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)
	require.Contains(t, string(body), "proof of possession failed")
	status, _ = getPublic(t, km.ID)
	require.Equal(t, http.StatusNotFound, status)

	// Alice can still store and publish her key
	payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "main", km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, "/v2/api/signing-keys", aliceCookie, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "main",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          payload,
		"publicationSignatureEs384":   sigEs,
		"publicationSignatureMldsa87": sigMl,
		"possessionSignature":         km.possession(t, payload),
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// The public endpoint serves Alice's key with Alice's anchor
	status, out := getPublic(t, km.ID)
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, "main", out["keyLabel"])
	require.Equal(t, aliceAnchor.Es384JWKBody, out["anchorEs384PublicKey"])

	// A legacy key published by another user without PoP returns 409 on publish
	legacy := newSigningKeyMaterial(t)
	_, err := srv.db.SigningKeyStore().Create(t.Context(), db.InsertSigningKeyInput{
		ID: legacy.ID, UserID: eveUser.ID, Algorithm: protocolv2.SigningAlgES256, KeyLabel: "legacy",
		JWK: string(legacy.JWKJSON), PEM: legacy.PEM, Published: true,
		PublicationPayload: "payload", PublicationSignatureEs384: "es", PublicationSignatureMldsa87: "ml",
	})
	require.NoError(t, err)
	payload, sigEs, sigMl = buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "legacy", legacy.ID, aliceUser.WrappedKeyEpoch)
	status, body = doPost(t, "/v2/api/signing-keys", aliceCookie, map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "legacy",
		"jwk":                         legacy.JWKJSON,
		"pem":                         legacy.PEM,
		"published":                   false,
		"publicationPayload":          payload,
		"publicationSignatureEs384":   sigEs,
		"publicationSignatureMldsa87": sigMl,
		"possessionSignature":         legacy.possession(t, payload),
	})
	require.Equal(t, http.StatusCreated, status, "storing it unpublished still works: %s", body)
	status, body = doPost(t, "/v2/api/signing-keys/"+legacy.ID, aliceCookie, map[string]any{"published": true})
	require.Equal(t, http.StatusConflict, status, "unexpected body: %s", body)
	require.Contains(t, string(body), "already published by another user")

	// Storing an unpublished copy still returns 201 without revealing Alice's row
	malloryCookie, _ := seedV2SessionCookie(t, srv, "user-claim-mallory", "Mallory")
	status, body = doPost(t, "/v2/api/signing-keys", malloryCookie, map[string]any{
		"algorithm": protocolv2.SigningAlgES256,
		"keyLabel":  "probe",
		"jwk":       km.JWKJSON,
		"pem":       km.PEM,
		"published": false,
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)
}

// TestServerV2SigningKeyEpochRotationKeepsExistingProof confirms the published-toggle invariant across rotations:
//   - storing a proof and publishing succeeds at epoch N
//   - after AdvanceWrappedKeyEpoch, SetPublished still works without re-signing (the stored proof is trusted once persisted)
//   - after rotation, a new key requires a proof signed against the new epoch
func TestServerV2SigningKeyEpochRotationKeepsExistingProof(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-epoch.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-epoch", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doPost := func(t *testing.T, path string, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}
	doGet := func(t *testing.T, path string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
		require.NoError(t, err)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	km := newSigningKeyMaterial(t)
	payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "epoch-key", km.ID, aliceUser.WrappedKeyEpoch)

	status, body := doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "epoch-key",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          payload,
		"publicationSignatureEs384":   sigEs,
		"publicationSignatureMldsa87": sigMl,
		"possessionSignature":         km.possession(t, payload),
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// Rotate the user's epoch directly via the AuthStore — a real rotation happens on credential add or wrapped-key update
	_, err := srv.db.AuthStore().AdvanceWrappedKeyEpoch(t.Context(), aliceUser.ID)
	require.NoError(t, err)

	// SetPublished(false) → SetPublished(true) on the proven row must keep working — the stored proof was verified at insert time and is no longer re-checked
	status, body = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": false})
	require.Equal(t, http.StatusOK, status, "unpublishing a proven row must not re-verify the proof: %s", body)

	status, body = doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true})
	require.Equal(t, http.StatusOK, status, "re-publishing a proven row must not re-verify the proof: %s", body)

	status, _ = doGet(t, "/v2/signing-keys/"+km.ID+".jwk")
	require.Equal(t, http.StatusOK, status, "public endpoint must still serve the proven row across rotations")

	// Creating a brand-new row now requires a proof signed against the new epoch (the old epoch is not accepted)
	other := newSigningKeyMaterial(t)
	oldEpochPayload, oldEpochSigEs, oldEpochSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "after-rotation", other.ID, aliceUser.WrappedKeyEpoch)
	status, _ = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "after-rotation",
		"jwk":                         other.JWKJSON,
		"pem":                         other.PEM,
		"published":                   true,
		"publicationPayload":          oldEpochPayload,
		"publicationSignatureEs384":   oldEpochSigEs,
		"publicationSignatureMldsa87": oldEpochSigMl,
		"possessionSignature":         other.possession(t, oldEpochPayload),
	})
	require.Equal(t, http.StatusBadRequest, status, "a fresh row needs a proof signed against the new epoch")

	// Sign with the new epoch and the create succeeds
	newEpoch := aliceUser.WrappedKeyEpoch + 1
	newPayload, newSigEs, newSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "after-rotation", other.ID, newEpoch)
	status, body = doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "after-rotation",
		"jwk":                         other.JWKJSON,
		"pem":                         other.PEM,
		"published":                   true,
		"publicationPayload":          newPayload,
		"publicationSignatureEs384":   newSigEs,
		"publicationSignatureMldsa87": newSigMl,
		"possessionSignature":         other.possession(t, newPayload),
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)
}

// TestServerV2SigningKeyAutoStoreCannotOverwriteProvenUnpublished mirrors the DB-layer test at the HTTP boundary
// A proven-but-unpublished row must lock the slot just as effectively as a published row
func TestServerV2SigningKeyAutoStoreCannotOverwriteProvenUnpublished(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-proven-unpublished.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-proven-unpub", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doPost := func(t *testing.T, path string, body any) (int, []byte) {
		t.Helper()
		b, err := json.Marshal(body)
		require.NoError(t, err)
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), bytes.NewReader(b))
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	km := newSigningKeyMaterial(t)
	payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "locked", km.ID, aliceUser.WrappedKeyEpoch)

	// Create as proven-but-unpublished
	status, body := doPost(t, "/v2/api/signing-keys", map[string]any{
		"algorithm":                   protocolv2.SigningAlgES256,
		"keyLabel":                    "locked",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   false,
		"publicationPayload":          payload,
		"publicationSignatureEs384":   sigEs,
		"publicationSignatureMldsa87": sigMl,
		"possessionSignature":         km.possession(t, payload),
	})
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// Now exercise the auto-store path with a hostile thumbprint and confirm it cannot overwrite the proven row

	createBody := newV2CreateRequestBody("locked", protocolv2.SigningAlgES256)
	//nolint:bodyclose // Body is drained and closed inside doRequestKeyJSON
	createRes, createResp := doRequestKeyJSON(t, client, http.MethodPost, "sign", aliceUser.RequestKey, createBody)
	require.Equal(t, http.StatusAccepted, createRes.StatusCode, "unexpected body: %v", createResp)
	state, _ := createResp["state"].(string)
	require.NotEmpty(t, state)

	hostile := newSigningKeyMaterial(t)
	confirmStatus, confirmBody := doPost(t, "/v2/api/confirm", map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": newV2ResponseEnvelope(),
		"publicKey": map[string]any{
			"jwk": hostile.JWKJSON,
			"pem": hostile.PEM,
		},
	})
	require.Equal(t, http.StatusOK, confirmStatus, "unexpected body: %s", confirmBody)

	// The proven slot must still hold the original material — the hostile thumbprint never made it in
	getStatus, getBody := doPost(t, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true})
	require.Equal(t, http.StatusOK, getStatus, "unexpected body: %s", getBody)
}

func TestServerV2LegacyUnpublishedSigningKeyRequiresFreshProof(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-legacy-unpublished.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-legacy-unpub", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doReq := func(t *testing.T, method string, path string, body any) (int, []byte) {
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
		req.AddCookie(aliceCookie)
		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	km := newSigningKeyMaterial(t)
	legacyPayload, legacySigEs, legacySigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "legacy-draft", km.ID, aliceUser.WrappedKeyEpoch)
	_, err := srv.db.SigningKeyStore().Create(t.Context(), db.InsertSigningKeyInput{
		ID:                          km.ID,
		UserID:                      aliceUser.ID,
		Algorithm:                   protocolv2.SigningAlgES256,
		KeyLabel:                    "legacy-draft",
		JWK:                         string(km.JWKJSON),
		PEM:                         km.PEM,
		Published:                   false,
		PublicationPayload:          legacyPayload,
		PublicationSignatureEs384:   legacySigEs,
		PublicationSignatureMldsa87: legacySigMl,
		PossessionVerified:          false,
	})
	require.NoError(t, err)

	status, body := doReq(t, http.MethodGet, "/v2/api/signing-keys", nil)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var list []v2SigningKeyItemResponse
	err = json.Unmarshal(body, &list)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.True(t, list[0].HasProof)
	require.False(t, list[0].PossessionVerified)

	status, body = doReq(t, http.MethodGet, "/v2/api/signing-keys/"+km.ID, nil)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var detail v2SigningKeyDetailResponse
	err = json.Unmarshal(body, &detail)
	require.NoError(t, err)
	require.True(t, detail.HasProof)
	require.False(t, detail.PossessionVerified)

	// Publishing without a fresh proof is rejected because possession was never verified
	status, body = doReq(t, http.MethodPost, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true})
	require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)
	require.Contains(t, string(body), "publication proof is required to publish this key")

	pubReq, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d/v2/signing-keys/%s.jwk", testServerPort, km.ID), nil)
	require.NoError(t, err)
	pubRes, err := client.Do(pubReq)
	require.NoError(t, err)
	_ = pubRes.Body.Close()
	require.Equal(t, http.StatusNotFound, pubRes.StatusCode)

	// Supplying a fresh v3 proof with possessionSignature upgrades the row and publishes it
	freshPayload, freshSigEs, freshSigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, protocolv2.SigningAlgES256, "legacy-draft", km.ID, aliceUser.WrappedKeyEpoch)
	status, body = doReq(t, http.MethodPost, "/v2/api/signing-keys/"+km.ID, map[string]any{
		"published":                   true,
		"publicationPayload":          freshPayload,
		"publicationSignatureEs384":   freshSigEs,
		"publicationSignatureMldsa87": freshSigMl,
		"possessionSignature":         km.possession(t, freshPayload),
	})
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var updated v2SigningKeyItemResponse
	err = json.Unmarshal(body, &updated)
	require.NoError(t, err)
	require.True(t, updated.Published)
	require.True(t, updated.HasProof)
	require.True(t, updated.PossessionVerified)

	// Once possession is verified, unpublishing and re-publishing no longer needs a fresh proof
	status, body = doReq(t, http.MethodPost, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": false})
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	status, body = doReq(t, http.MethodPost, "/v2/api/signing-keys/"+km.ID, map[string]any{"published": true})
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
}

// testMLDSAKeyMaterial is an ML-DSA signing key with the JWK and PEM the web client sends for it
type testMLDSAKeyMaterial struct {
	Algorithm string
	Priv      *mldsa.PrivateKey
	JWKJSON   json.RawMessage
	PEM       string
	ID        string
}

func newMLDSAKeyMaterial(t *testing.T, algorithm string) testMLDSAKeyMaterial {
	t.Helper()

	params, ok := protocolv2.MLDSAParameters(algorithm)
	require.True(t, ok)
	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)

	jwk, err := protocolv2.AKPSigningJWKFromPublicKey(priv.PublicKey())
	require.NoError(t, err)
	jwkJSON, err := json.Marshal(jwk)
	require.NoError(t, err)
	pemStr, err := protocolv2.EncodeSigningPublicKeyPEM(priv.PublicKey())
	require.NoError(t, err)
	id, err := jwk.Thumbprint()
	require.NoError(t, err)

	return testMLDSAKeyMaterial{
		Algorithm: algorithm,
		Priv:      priv,
		JWKJSON:   jwkJSON,
		PEM:       pemStr,
		ID:        id,
	}
}

// possession signs the possession message for canonicalBody with pure ML-DSA, as the web client does
func (km testMLDSAKeyMaterial) possession(t *testing.T, canonicalBody string) string {
	t.Helper()

	payload, err := protocolv2.ParseSigningKeyPublicationPayload(canonicalBody)
	require.NoError(t, err)
	sig, err := km.Priv.Sign(nil, protocolv2.CanonicalSigningKeyPossessionMessage(&payload), nil)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(sig)
}

func TestValidateSigningJWKAndPEMMLDSA(t *testing.T) {
	for _, alg := range []string{protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87} {
		t.Run(alg, func(t *testing.T) {
			km := newMLDSAKeyMaterial(t, alg)

			key, err := validateSigningJWKAndPEM(alg, km.JWKJSON, strings.ReplaceAll(km.PEM, "\n", "\r\n"))
			require.NoError(t, err)
			require.Equal(t, km.ID, key.ID)
			require.Equal(t, km.PEM, key.PEM)
			require.JSONEq(t, string(km.JWKJSON), string(key.JWK))
		})
	}

	km := newMLDSAKeyMaterial(t, protocolv2.SigningAlgMLDSA65)
	other := newMLDSAKeyMaterial(t, protocolv2.SigningAlgMLDSA65)
	otherSet := newMLDSAKeyMaterial(t, protocolv2.SigningAlgMLDSA87)

	_, err := validateSigningJWKAndPEM(protocolv2.SigningAlgMLDSA87, km.JWKJSON, km.PEM)
	require.ErrorContains(t, err, "invalid jwk")

	_, err = validateSigningJWKAndPEM(protocolv2.SigningAlgMLDSA65, km.JWKJSON, other.PEM)
	require.ErrorContains(t, err, "jwk and pem do not match")

	_, err = validateSigningJWKAndPEM(protocolv2.SigningAlgMLDSA65, km.JWKJSON, otherSet.PEM)
	require.ErrorContains(t, err, "invalid pem")

	// A JWK that carries the private key is never stored
	var withPriv map[string]any
	err = json.Unmarshal(km.JWKJSON, &withPriv)
	require.NoError(t, err)
	withPriv["priv"] = base64.RawURLEncoding.EncodeToString(km.Priv.Bytes())
	withPrivJSON, err := json.Marshal(withPriv)
	require.NoError(t, err)
	_, err = validateSigningJWKAndPEM(protocolv2.SigningAlgMLDSA65, withPrivJSON, km.PEM)
	require.ErrorContains(t, err, "private member")
}

func TestServerV2SigningKeyPublishMLDSA(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-mldsa.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-sign-mldsa", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doRequest := func(t *testing.T, method string, path string, body any) (int, []byte) {
		t.Helper()

		var reqBody io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			reqBody = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), reqBody)
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)

		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	km := newMLDSAKeyMaterial(t, protocolv2.SigningAlgMLDSA87)
	payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, km.Algorithm, "release", km.ID, aliceUser.WrappedKeyEpoch)
	createBody := map[string]any{
		"algorithm":                   km.Algorithm,
		"keyLabel":                    "release",
		"jwk":                         km.JWKJSON,
		"pem":                         km.PEM,
		"published":                   true,
		"publicationPayload":          payload,
		"publicationSignatureEs384":   sigEs,
		"publicationSignatureMldsa87": sigMl,
	}

	// A possession signature of the wrong size, like a 64-byte classical signature, is rejected
	createBody["possessionSignature"] = base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.SignatureSize))
	status, body := doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
	require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)

	// A possession signature by another key is rejected
	createBody["possessionSignature"] = newMLDSAKeyMaterial(t, km.Algorithm).possession(t, payload)
	status, body = doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
	require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)

	createBody["possessionSignature"] = km.possession(t, payload)
	status, body = doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
	require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

	// The public endpoints serve the AKP JWK, with a publication proof that verifies against the anchor, and the PEM
	status, body = doRequest(t, http.MethodGet, "/v2/signing-keys/"+km.ID+".jwk", nil)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	var jwkResp struct {
		Algorithm                   string          `json:"algorithm"`
		JWK                         json.RawMessage `json:"jwk"`
		PublicationPayload          string          `json:"publicationPayload"`
		PublicationSignatureEs384   string          `json:"publicationSignatureEs384"`
		PublicationSignatureMldsa87 string          `json:"publicationSignatureMldsa87"`
	}
	err := json.Unmarshal(body, &jwkResp)
	require.NoError(t, err)
	require.Equal(t, km.Algorithm, jwkResp.Algorithm)
	require.JSONEq(t, string(km.JWKJSON), string(jwkResp.JWK))

	_, err = protocolv2.VerifySigningKeyPublicResponse(jwkResp.PublicationPayload, jwkResp.PublicationSignatureEs384, jwkResp.PublicationSignatureMldsa87, protocolv2.SigningKeyPublicResponseVerifyOptions{
		Es384Pub:          &aliceAnchor.Es384Priv.PublicKey,
		Mldsa87PubBytes:   aliceAnchor.Mldsa87PubBytes,
		ExpectedUserID:    aliceUser.ID,
		ExpectedAlgorithm: km.Algorithm,
		ExpectedKeyLabel:  "release",
		ExpectedKeyID:     km.ID,
	})
	require.NoError(t, err)

	status, body = doRequest(t, http.MethodGet, "/v2/signing-keys/"+km.ID+".pem", nil)
	require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
	require.Equal(t, km.PEM, string(body))
}

func TestValidateSigningJWKAndPEMECDSA(t *testing.T) {
	algorithms := []string{protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512}
	for _, alg := range algorithms {
		t.Run(alg, func(t *testing.T) {
			km := newECSigningKeyMaterial(t, alg)

			key, err := validateSigningJWKAndPEM(alg, km.JWKJSON, strings.ReplaceAll(km.PEM, "\n", "\r\n"))
			require.NoError(t, err)
			require.Equal(t, km.ID, key.ID)
			require.Equal(t, km.PEM, key.PEM)
			require.JSONEq(t, string(km.JWKJSON), string(key.JWK))

			// The PEM of another key on the same curve doesn't match the JWK
			other := newECSigningKeyMaterial(t, alg)
			_, err = validateSigningJWKAndPEM(alg, km.JWKJSON, other.PEM)
			require.ErrorContains(t, err, "jwk and pem do not match")

			// Each algorithm accepts only keys on its own curve
			for _, otherAlg := range algorithms {
				if otherAlg == alg {
					continue
				}
				otherCurve := newECSigningKeyMaterial(t, otherAlg)

				_, err = validateSigningJWKAndPEM(otherAlg, km.JWKJSON, otherCurve.PEM)
				require.ErrorContains(t, err, "invalid jwk")

				_, err = validateSigningJWKAndPEM(alg, km.JWKJSON, otherCurve.PEM)
				require.ErrorContains(t, err, "invalid pem")
			}
		})
	}
}

func TestServerV2SigningKeyPublishECDSA(t *testing.T) {
	setTestConfig(t, "v2-signing-keys-ecdsa.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	aliceCookie, aliceUser := seedV2SessionCookie(t, srv, "user-sign-ecdsa", "Alice")
	aliceAnchor := seedV2AnchorForUser(t, srv, aliceUser.ID)

	doRequest := func(t *testing.T, method string, path string, body any) (int, []byte) {
		t.Helper()

		var reqBody io.Reader
		if body != nil {
			b, err := json.Marshal(body)
			require.NoError(t, err)
			reqBody = bytes.NewReader(b)
		}
		req, err := http.NewRequestWithContext(t.Context(), method, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), reqBody)
		require.NoError(t, err)
		req.Header.Set("Content-Type", "application/json")
		req.AddCookie(aliceCookie)

		res, err := client.Do(req)
		require.NoError(t, err)
		defer res.Body.Close()
		raw, err := io.ReadAll(res.Body)
		require.NoError(t, err)
		return res.StatusCode, raw
	}

	for _, alg := range []string{protocolv2.SigningAlgES384, protocolv2.SigningAlgES512} {
		t.Run(alg, func(t *testing.T) {
			km := newECSigningKeyMaterial(t, alg)
			keyLabel := "release-" + strings.ToLower(alg)
			payload, sigEs, sigMl := buildSigningKeyPublicationProof(t, aliceAnchor, aliceUser.ID, km.Algorithm, keyLabel, km.ID, aliceUser.WrappedKeyEpoch)
			createBody := map[string]any{
				"algorithm":                   km.Algorithm,
				"keyLabel":                    keyLabel,
				"jwk":                         km.JWKJSON,
				"pem":                         km.PEM,
				"published":                   true,
				"publicationPayload":          payload,
				"publicationSignatureEs384":   sigEs,
				"publicationSignatureMldsa87": sigMl,
			}

			// Reject a 64-byte (ES256-sized) possession signature for ES384/ES512
			createBody["possessionSignature"] = base64.RawURLEncoding.EncodeToString(make([]byte, 64))
			status, body := doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
			require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)

			createBody["possessionSignature"] = newECSigningKeyMaterial(t, km.Algorithm).possession(t, payload)
			status, body = doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
			require.Equal(t, http.StatusBadRequest, status, "unexpected body: %s", body)

			createBody["possessionSignature"] = km.possession(t, payload)
			status, body = doRequest(t, http.MethodPost, "/v2/api/signing-keys", createBody)
			require.Equal(t, http.StatusCreated, status, "unexpected body: %s", body)

			// Verify the public JWK, anchor publication proof, and PEM endpoints
			status, body = doRequest(t, http.MethodGet, "/v2/signing-keys/"+km.ID+".jwk", nil)
			require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
			var jwkResp struct {
				Algorithm                   string          `json:"algorithm"`
				JWK                         json.RawMessage `json:"jwk"`
				PublicationPayload          string          `json:"publicationPayload"`
				PublicationSignatureEs384   string          `json:"publicationSignatureEs384"`
				PublicationSignatureMldsa87 string          `json:"publicationSignatureMldsa87"`
			}
			err := json.Unmarshal(body, &jwkResp)
			require.NoError(t, err)
			require.Equal(t, km.Algorithm, jwkResp.Algorithm)
			require.JSONEq(t, string(km.JWKJSON), string(jwkResp.JWK))

			_, err = protocolv2.VerifySigningKeyPublicResponse(jwkResp.PublicationPayload, jwkResp.PublicationSignatureEs384, jwkResp.PublicationSignatureMldsa87, protocolv2.SigningKeyPublicResponseVerifyOptions{
				Es384Pub:          &aliceAnchor.Es384Priv.PublicKey,
				Mldsa87PubBytes:   aliceAnchor.Mldsa87PubBytes,
				ExpectedUserID:    aliceUser.ID,
				ExpectedAlgorithm: km.Algorithm,
				ExpectedKeyLabel:  keyLabel,
				ExpectedKeyID:     km.ID,
			})
			require.NoError(t, err)

			status, body = doRequest(t, http.MethodGet, "/v2/signing-keys/"+km.ID+".pem", nil)
			require.Equal(t, http.StatusOK, status, "unexpected body: %s", body)
			require.Equal(t, km.PEM, string(body))
		})
	}
}
