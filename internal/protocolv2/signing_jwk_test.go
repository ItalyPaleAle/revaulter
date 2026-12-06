package protocolv2

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECSigningJWKFromECDSARoundTrip(t *testing.T) {
	for _, alg := range []string{SigningAlgES256, SigningAlgES384, SigningAlgES512} {
		t.Run(alg, func(t *testing.T) {
			params, ok := ECDSAParameters(alg)
			require.True(t, ok)

			// Seed of zeroes gives scalar 1, ensuring deterministic coverage of P-521's leading zero byte
			priv, err := params.KeyFromSeed(make([]byte, params.SeedSize()))
			require.NoError(t, err)
			privBytes, err := priv.PublicKey.Bytes()
			require.NoError(t, err)

			jwk, err := ECSigningJWKFromECDSA(&priv.PublicKey)
			require.NoError(t, err)
			require.Equal(t, "EC", jwk.Kty)
			require.Equal(t, params.JWKCurve, jwk.Crv)
			require.Empty(t, jwk.D, "public JWK must not carry the private scalar")

			x, err := base64.RawURLEncoding.DecodeString(jwk.X)
			require.NoError(t, err)
			require.Len(t, x, params.CoordinateSize)
			y, err := base64.RawURLEncoding.DecodeString(jwk.Y)
			require.NoError(t, err)
			require.Len(t, y, params.CoordinateSize)

			ecdsaPub, err := jwk.ToECDSAPublicKey()
			require.NoError(t, err)
			require.Equal(t, params.Curve, ecdsaPub.Curve)
			gotBytes, err := ecdsaPub.Bytes()
			require.NoError(t, err)
			require.Equal(t, privBytes, gotBytes)

			gotAlg, err := jwk.Algorithm()
			require.NoError(t, err)
			require.Equal(t, alg, gotAlg)
		})
	}
}

func TestECSigningJWKFromECDSARejectsOtherKeys(t *testing.T) {
	_, err := ECSigningJWKFromECDSA(nil)
	require.Error(t, err)

	_, err = ECSigningJWKFromECDSA(&ecdsa.PublicKey{})
	require.Error(t, err)

	priv, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	require.NoError(t, err)
	_, err = ECSigningJWKFromECDSA(&priv.PublicKey)
	require.ErrorContains(t, err, "not on P-256, P-384, or P-521")
}

// TestECSigningJWKThumbprintKnownAnswer asserts the thumbprint follows RFC 7638: base64url(SHA-256(canonical-JWK)) over the required members (crv, kty, x, y) in lexicographic order
// The hash is computed independently here so any drift in the implementation is caught
func TestECSigningJWKThumbprintKnownAnswer(t *testing.T) {
	jwk := ECSigningJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y:   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}
	canonical := `{"crv":"P-256","kty":"EC","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}`
	h := sha256.Sum256([]byte(canonical))
	expected := base64.RawURLEncoding.EncodeToString(h[:])

	got, err := jwk.Thumbprint()
	require.NoError(t, err)
	require.Equal(t, expected, got)

	// base64url (unpadded) length for 32 bytes is 43 chars
	require.Len(t, got, 43)
}

func TestECSigningJWKThumbprintDeterministic(t *testing.T) {
	jwk := ECSigningJWK{
		Kty: "EC",
		Crv: "P-256",
		X:   "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
		Y:   "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
	}
	tp1, err := jwk.Thumbprint()
	require.NoError(t, err)
	tp2, err := jwk.Thumbprint()
	require.NoError(t, err)
	require.Equal(t, tp1, tp2)

	// Re-publication of the same key material must yield the same id, even when optional metadata differs
	jwk2 := jwk
	jwk2.Alg = "ES256"
	jwk2.Use = "sig"
	jwk2.Kid = "whatever"
	tp3, err := jwk2.Thumbprint()
	require.NoError(t, err)
	require.Equal(t, tp1, tp3)
}

func TestECSigningJWKValidateRejectsInvalid(t *testing.T) {
	validX := "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	validY := "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

	tests := []struct {
		name string
		jwk  ECSigningJWK
	}{
		{"wrong-kty", ECSigningJWK{Kty: "OKP", Crv: "P-256", X: validX, Y: validY}},
		{"unknown-crv", ECSigningJWK{Kty: "EC", Crv: "P-192", X: validX, Y: validY}},
		{"coordinates-for-another-curve", ECSigningJWK{Kty: "EC", Crv: "P-384", X: validX, Y: validY}},
		{"missing-x", ECSigningJWK{Kty: "EC", Crv: "P-256", Y: validY}},
		{"missing-y", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX}},
		{"includes-d", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: validY, D: "secret"}},
		{"wrong-alg", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: validY, Alg: "ES384"}},
		{"unrelated-alg", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: validY, Alg: "EdDSA"}},
		{"wrong-use", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: validY, Use: "enc"}},
		{"x-not-base64url", ECSigningJWK{Kty: "EC", Crv: "P-256", X: "not base64!", Y: validY}},
		{"y-not-base64url", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: "not base64!"}},
		{"x-wrong-length", ECSigningJWK{Kty: "EC", Crv: "P-256", X: base64.RawURLEncoding.EncodeToString(make([]byte, 31)), Y: validY}},
		{"y-wrong-length", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: base64.RawURLEncoding.EncodeToString(make([]byte, 33))}},
		{"p521-unpadded-65-bytes", ECSigningJWK{Kty: "EC", Crv: "P-521", X: base64.RawURLEncoding.EncodeToString(make([]byte, 65)), Y: base64.RawURLEncoding.EncodeToString(make([]byte, 66))}},
		{"x-non-canonical-trailing-bits", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX[:42] + "V", Y: validY}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.jwk.ValidateSigningKey()
			require.Error(t, err)
		})
	}
}

// TestECSigningJWKThumbprintRejectsJSONInjection guards the hand-rolled canonical JSON in Thumbprint
// ValidateSigningKey must reject coordinates carrying JSON-significant or non-canonical characters, so Thumbprint is self-contained
func TestECSigningJWKThumbprintRejectsJSONInjection(t *testing.T) {
	const validX = "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU"
	const validY = "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"

	tests := []struct {
		name string
		jwk  ECSigningJWK
	}{
		{"quote-in-x", ECSigningJWK{Kty: "EC", Crv: "P-256", X: `","kty":"evil`, Y: validY}},
		{"quote-in-y", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: `","kty":"evil`}},
		{"backslash-in-x", ECSigningJWK{Kty: "EC", Crv: "P-256", X: `abc\def`, Y: validY}},
		{"newline-in-x", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX[:10] + "\n" + validX[10:], Y: validY}},
		{"carriage-return-in-y", ECSigningJWK{Kty: "EC", Crv: "P-256", X: validX, Y: validY[:10] + "\r" + validY[10:]}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.jwk.ValidateSigningKey()
			require.Error(t, err)

			_, err = tt.jwk.Thumbprint()
			require.Error(t, err, "Thumbprint must not build canonical JSON from unvalidated coordinates")
		})
	}
}

func TestECSigningJWKValidateAcceptsOptionalMetadata(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk, err := ECSigningJWKFromECDSA(&priv.PublicKey)
	require.NoError(t, err)

	// All three optional fields are allowed on published signing keys
	jwk.Alg = "ES256"
	jwk.Use = "sig"
	jwk.Kid = "some-kid"
	err = jwk.ValidateSigningKey()
	require.NoError(t, err)
}

func TestParseECSigningJWKRoundTrip(t *testing.T) {
	for _, alg := range []string{SigningAlgES256, SigningAlgES384, SigningAlgES512} {
		t.Run(alg, func(t *testing.T) {
			params, _ := ECDSAParameters(alg)
			priv, err := ecdsa.GenerateKey(params.Curve, rand.Reader)
			require.NoError(t, err)
			jwk, err := ECSigningJWKFromECDSA(&priv.PublicKey)
			require.NoError(t, err)
			buf, err := json.Marshal(jwk)
			require.NoError(t, err)

			parsed, err := ParseECSigningJWK(buf, alg)
			require.NoError(t, err)
			assert.Equal(t, jwk, parsed)

			// A key is only valid for the algorithm of its curve
			for _, other := range []string{SigningAlgES256, SigningAlgES384, SigningAlgES512} {
				if other == alg {
					continue
				}
				_, err = ParseECSigningJWK(buf, other)
				require.ErrorContains(t, err, "requires", "a %s key must not parse as %s", alg, other)
			}
		})
	}
}

func TestParseECSigningJWKRejectsInvalid(t *testing.T) {
	_, err := ParseECSigningJWK([]byte("not json"), SigningAlgES256)
	require.Error(t, err)

	_, err = ParseECSigningJWK([]byte(`{"kty":"EC","crv":"P-384","x":"aa","y":"bb"}`), SigningAlgES384)
	require.Error(t, err)

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	jwk, err := ECSigningJWKFromECDSA(&priv.PublicKey)
	require.NoError(t, err)
	buf, err := json.Marshal(jwk)
	require.NoError(t, err)
	_, err = ParseECSigningJWK(buf, SigningAlgEd25519)
	require.ErrorContains(t, err, "unsupported signing algorithm")
}

func TestParseECSigningPEMRoundTrip(t *testing.T) {
	for _, alg := range []string{SigningAlgES256, SigningAlgES384, SigningAlgES512} {
		t.Run(alg, func(t *testing.T) {
			params, _ := ECDSAParameters(alg)
			priv, err := ecdsa.GenerateKey(params.Curve, rand.Reader)
			require.NoError(t, err)
			pubBytes, err := priv.PublicKey.Bytes()
			require.NoError(t, err)

			spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
			require.NoError(t, err)
			pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})

			raw, err := ParseECSigningPEM(pemBytes, alg)
			require.NoError(t, err)
			assert.Equal(t, pubBytes, raw)

			for _, other := range []string{SigningAlgES256, SigningAlgES384, SigningAlgES512} {
				if other == alg {
					continue
				}
				_, err = ParseECSigningPEM(pemBytes, other)
				require.ErrorContains(t, err, "public key must be on", "a %s key must not parse as %s", alg, other)
			}
		})
	}
}

func TestParseECSigningPEMRejectsInvalid(t *testing.T) {
	_, err := ParseECSigningPEM([]byte("not a pem"), SigningAlgES256)
	require.Error(t, err)

	// Wrong block type
	_, err = ParseECSigningPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{0}}), SigningAlgES256)
	require.Error(t, err)

	// Non-EC key (RSA) would round-trip through PKIX but must be rejected
	// We simulate a malformed PKIX body which is a cheaper check than generating an RSA key
	_, err = ParseECSigningPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0x01, 0x02}}), SigningAlgES256)
	require.Error(t, err)

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	require.NoError(t, err)
	_, err = ParseECSigningPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI}), SigningAlgES256)
	require.ErrorContains(t, err, "not an ECDSA key")
}

func TestParseSigningPEMAllowsOnlyTheKeyBlock(t *testing.T) {
	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ecSPKI, err := x509.MarshalPKIXPublicKey(&ecPriv.PublicKey)
	require.NoError(t, err)
	ecPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: ecSPKI}))

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	edSPKI, err := x509.MarshalPKIXPublicKey(edPub)
	require.NoError(t, err)
	edPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: edSPKI}))

	parsers := map[string]struct {
		parse func([]byte) ([]byte, error)
		pem   string
	}{
		"ES256": {
			parse: func(b []byte) ([]byte, error) {
				return ParseECSigningPEM(b, SigningAlgES256)
			},
			pem: ecPEM,
		},
		"Ed25519": {parse: ParseEd25519SigningPEM, pem: edPEM},
	}
	for name, p := range parsers {
		t.Run(name, func(t *testing.T) {
			// Whitespace and line endings may differ
			_, err := p.parse([]byte("\r\n\n" + strings.ReplaceAll(p.pem, "\n", "\r\n") + "\n\n"))
			require.NoError(t, err)

			// pem.Decode skips all of these, so they must be rejected explicitly
			rejected := map[string]string{
				"data before the block":       "<html>\n" + p.pem,
				"data after the block":        p.pem + "<html>",
				"a second block":              p.pem + p.pem,
				"a malformed block before it": "-----BEGIN PUBLIC KEY-----\n<html>\n" + p.pem,
				"headers":                     strings.Replace(p.pem, "-----\n", "-----\nComment: hello\n\n", 1),
			}
			for what, input := range rejected {
				_, err = p.parse([]byte(input))
				require.ErrorContains(t, err, "must contain only the public key block", "PEM with %s", what)
			}
		})
	}
}

func TestEqualIgnoringWhitespace(t *testing.T) {
	tests := []struct {
		a, b string
		want bool
	}{
		{a: "", b: "", want: true},
		{a: " \r\n\t", b: "", want: true},
		{a: "abc", b: "abc", want: true},
		{a: "a b\r\nc\n", b: "\nabc", want: true},
		{a: "abc", b: "ab", want: false},
		{a: "ab", b: "abc ", want: false},
		{a: "abc", b: "abd", want: false},
		{a: "a b", b: "ab", want: false},
	}
	for _, tc := range tests {
		require.Equal(t, tc.want, equalIgnoringWhitespace([]byte(tc.a), []byte(tc.b)), "%q and %q", tc.a, tc.b)
		require.Equal(t, tc.want, equalIgnoringWhitespace([]byte(tc.b), []byte(tc.a)), "%q and %q", tc.b, tc.a)
	}
}

func TestEncodeSigningPublicKeyPEM(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	wantRaw, err := priv.PublicKey.Bytes()
	require.NoError(t, err)

	encoded, err := EncodeSigningPublicKeyPEM(&priv.PublicKey)
	require.NoError(t, err)

	raw, err := ParseECSigningPEM([]byte(encoded), SigningAlgES256)
	require.NoError(t, err)
	require.Equal(t, wantRaw, raw)
}

func TestEd25519SigningJWKFromPublicKeyRoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk, err := Ed25519SigningJWKFromPublicKey(pub)
	require.NoError(t, err)
	require.Equal(t, "OKP", jwk.Kty)
	require.Equal(t, "Ed25519", jwk.Crv)
	require.Empty(t, jwk.D)

	out, err := jwk.ToPublicKey()
	require.NoError(t, err)
	require.Equal(t, []byte(pub), []byte(out))
}

func TestEd25519SigningJWKThumbprintKnownAnswer(t *testing.T) {
	jwk := Ed25519SigningJWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   "11qYAYKxCrfVS_7TyWQHOg7t2uR6TQG8R9B0O9vLh0w",
	}
	canonical := `{"crv":"Ed25519","kty":"OKP","x":"11qYAYKxCrfVS_7TyWQHOg7t2uR6TQG8R9B0O9vLh0w"}`
	h := sha256.Sum256([]byte(canonical))
	expected := base64.RawURLEncoding.EncodeToString(h[:])

	got, err := jwk.Thumbprint()
	require.NoError(t, err)
	assert.Equal(t, expected, got)
	assert.Len(t, got, 43)
}

func TestEd25519SigningJWKValidateRejectsInvalid(t *testing.T) {
	validX := "11qYAYKxCrfVS_7TyWQHOg7t2uR6TQG8R9B0O9vLh0w"

	tests := []struct {
		name string
		jwk  Ed25519SigningJWK
	}{
		{"wrong-kty", Ed25519SigningJWK{Kty: "EC", Crv: "Ed25519", X: validX}},
		{"wrong-crv", Ed25519SigningJWK{Kty: "OKP", Crv: "X25519", X: validX}},
		{"missing-x", Ed25519SigningJWK{Kty: "OKP", Crv: "Ed25519"}},
		{"includes-d", Ed25519SigningJWK{Kty: "OKP", Crv: "Ed25519", X: validX, D: "secret"}},
		{"wrong-alg", Ed25519SigningJWK{Kty: "OKP", Crv: "Ed25519", X: validX, Alg: "Ed25519"}},
		{"wrong-use", Ed25519SigningJWK{Kty: "OKP", Crv: "Ed25519", X: validX, Use: "enc"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.jwk.ValidateSigningKey()
			require.Error(t, err)
		})
	}
}

func TestEd25519SigningJWKValidateAcceptsOptionalMetadata(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk, err := Ed25519SigningJWKFromPublicKey(pub)
	require.NoError(t, err)
	jwk.Alg = "EdDSA"
	jwk.Use = "sig"
	jwk.Kid = "some-kid"
	err = jwk.ValidateSigningKey()
	require.NoError(t, err)
}

func TestParseEd25519SigningJWKRoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	jwk, err := Ed25519SigningJWKFromPublicKey(pub)
	require.NoError(t, err)
	buf, err := json.Marshal(jwk)
	require.NoError(t, err)

	parsed, err := ParseEd25519SigningJWK(buf)
	require.NoError(t, err)
	require.Equal(t, jwk, parsed)
}

func TestParseEd25519SigningJWKRejectsInvalid(t *testing.T) {
	_, err := ParseEd25519SigningJWK([]byte("not json"))
	require.Error(t, err)

	_, err = ParseEd25519SigningJWK([]byte(`{"kty":"OKP","crv":"X25519","x":"aa"}`))
	require.Error(t, err)
}

func TestParseEd25519SigningPEMRoundTrip(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	spki, err := x509.MarshalPKIXPublicKey(pub)
	require.NoError(t, err)
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})

	raw, err := ParseEd25519SigningPEM(pemBytes)
	require.NoError(t, err)
	require.Equal(t, []byte(pub), raw)
}

func TestParseEd25519SigningPEMRejectsInvalid(t *testing.T) {
	_, err := ParseEd25519SigningPEM([]byte("not a pem"))
	require.Error(t, err)

	_, err = ParseEd25519SigningPEM(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: []byte{0}}))
	require.Error(t, err)

	_, err = ParseEd25519SigningPEM(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte{0x01, 0x02}}))
	require.Error(t, err)
}
