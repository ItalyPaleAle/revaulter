package cryptocore

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// decodeHybrid decodes a hybrid signature, checking the sizes the verifiers expect
func decodeHybrid(t *testing.T, sig HybridSignature) (sigEs384 []byte, sigMldsa87 []byte) {
	t.Helper()

	sigEs384, err := protocolv2.DecodeBase64Signature(sig.ES384, protocolv2.ES384SignatureSize)
	require.NoError(t, err)
	sigMldsa87, err = protocolv2.DecodeBase64Signature(sig.MLDSA87, protocolv2.MLDSA87SignatureSize)
	require.NoError(t, err)
	return sigEs384, sigMldsa87
}

func TestAnchorSigning(t *testing.T) {
	anchor, err := GenerateAnchor()
	require.NoError(t, err)

	// Verifiers use the public keys as the server stores them
	jwk, err := anchor.ES384PublicJWK()
	require.NoError(t, err)
	es384Pub, err := jwk.ToECDSAPublicKey()
	require.NoError(t, err)
	mldsa87Pub := anchor.MLDSA87PublicKey()

	t.Run("fingerprint", func(t *testing.T) {
		fingerprint, err := anchor.Fingerprint()
		require.NoError(t, err)
		expected, err := protocolv2.AnchorFingerprint(es384Pub, mldsa87Pub)
		require.NoError(t, err)
		assert.Equal(t, expected, fingerprint)
	})

	t.Run("attestation v2", func(t *testing.T) {
		payload := protocolv2.AttestationPayloadV2{
			UserID:                  testUserID,
			CredentialID:            "cred-1",
			CredentialType:          protocolv2.CredentialTypeDevice,
			CredentialPublicKeyHash: "hash",
			WrappedKeyEpoch:         3,
			CreatedAt:               time.Now().Unix(),
			V:                       protocolv2.AttestationVersion2,
		}
		sig, err := anchor.SignAttestationV2(&payload)
		require.NoError(t, err)
		sigEs, sigMl := decodeHybrid(t, sig)

		err = protocolv2.VerifyHybridAttestationV2(es384Pub, mldsa87Pub, &payload, sigEs, sigMl)
		require.NoError(t, err)

		payload.CredentialType = protocolv2.CredentialTypePasskey
		err = protocolv2.VerifyHybridAttestationV2(es384Pub, mldsa87Pub, &payload, sigEs, sigMl)
		require.Error(t, err)
	})

	t.Run("pubkey bundle", func(t *testing.T) {
		requestKey, err := RequestEncPublicKey(randomBytes(t, PrimaryKeySize), testUserID)
		require.NoError(t, err)
		payload, err := anchor.PubkeyBundle(testUserID, requestKey)
		require.NoError(t, err)

		sig, err := anchor.SignPubkeyBundle(payload)
		require.NoError(t, err)
		sigEs, sigMl := decodeHybrid(t, sig)

		err = protocolv2.VerifyHybridBundle(es384Pub, mldsa87Pub, payload, sigEs, sigMl)
		require.NoError(t, err)

		// The bundle carries the anchor's own keys, which hash to its fingerprint
		bundleMldsa, err := base64.RawURLEncoding.DecodeString(payload.AnchorMldsa87PublicKey)
		require.NoError(t, err)
		bundleJWK := protocolv2.ECP384PublicJWK{Kty: payload.AnchorEs384Kty, Crv: payload.AnchorEs384Crv, X: payload.AnchorEs384X, Y: payload.AnchorEs384Y}
		bundleEs, err := bundleJWK.ToECDSAPublicKey()
		require.NoError(t, err)
		fromBundle, err := protocolv2.AnchorFingerprint(bundleEs, bundleMldsa)
		require.NoError(t, err)
		fingerprint, err := anchor.Fingerprint()
		require.NoError(t, err)
		assert.Equal(t, fingerprint, fromBundle)
	})

	t.Run("signing key publication", func(t *testing.T) {
		payload := protocolv2.SigningKeyPublicationPayload{
			UserID:          testUserID,
			Algorithm:       protocolv2.SigningAlgES256,
			KeyLabel:        "default",
			KeyID:           "key-id",
			WrappedKeyEpoch: 1,
			CreatedAt:       time.Now().Unix(),
			V:               protocolv2.SigningKeyPublicationVersion,
		}
		sig, err := anchor.SignSigningKeyPublication(&payload)
		require.NoError(t, err)
		sigEs, sigMl := decodeHybrid(t, sig)

		err = protocolv2.VerifyHybridSigningKeyPublication(es384Pub, mldsa87Pub, &payload, sigEs, sigMl)
		require.NoError(t, err)
	})

	t.Run("wrapped key update", func(t *testing.T) {
		sig, err := anchor.SignWrappedKeyUpdate(testUserID, "cred-1", "wrapped-primary", "wrapped-anchor", "challenge")
		require.NoError(t, err)
		sigEs, sigMl := decodeHybrid(t, sig)

		// The server rebuilds the payload from what it receives
		payload := protocolv2.WrappedKeyUpdatePayload{
			UserID:                testUserID,
			CredentialID:          "cred-1",
			WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash("wrapped-primary"),
			WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash("wrapped-anchor"),
			Challenge:             "challenge",
			V:                     protocolv2.WrappedKeyUpdateVersion,
		}
		err = protocolv2.VerifyHybridWrappedKeyUpdate(es384Pub, mldsa87Pub, &payload, sigEs, sigMl)
		require.NoError(t, err)

		payload.Challenge = "another challenge"
		err = protocolv2.VerifyHybridWrappedKeyUpdate(es384Pub, mldsa87Pub, &payload, sigEs, sigMl)
		require.Error(t, err)
	})

	t.Run("destroyed anchor can't sign", func(t *testing.T) {
		other, err := GenerateAnchor()
		require.NoError(t, err)
		other.Destroy()

		_, err = other.SignPubkeyBundle(&protocolv2.PubkeyBundlePayload{})
		require.Error(t, err)
	})
}

func TestWrapAnchor(t *testing.T) {
	anchor, err := GenerateAnchor()
	require.NoError(t, err)
	wrappingKey := randomBytes(t, wrappingKeySize)

	wrapped, err := WrapAnchor(anchor, wrappingKey, testUserID)
	require.NoError(t, err)

	t.Run("round trip", func(t *testing.T) {
		got, err := UnwrapAnchor(wrapped, wrappingKey, testUserID)
		require.NoError(t, err)
		assert.Equal(t, anchor.Secret(), got.Secret())

		expected, err := anchor.Fingerprint()
		require.NoError(t, err)
		fingerprint, err := got.Fingerprint()
		require.NoError(t, err)
		assert.Equal(t, expected, fingerprint)
	})

	t.Run("wrong key", func(t *testing.T) {
		_, err := UnwrapAnchor(wrapped, randomBytes(t, wrappingKeySize), testUserID)
		require.ErrorIs(t, err, ErrUnwrapFailed)
	})

	t.Run("wrong user", func(t *testing.T) {
		_, err := UnwrapAnchor(wrapped, wrappingKey, "user-2")
		require.ErrorIs(t, err, ErrUnwrapFailed)
	})

	t.Run("invalid envelopes", func(t *testing.T) {
		enc := func(body string) string {
			return base64.RawURLEncoding.EncodeToString([]byte(body))
		}
		nonce := b64(make([]byte, 12))
		tests := map[string]string{
			"not base64url":    "not base64!",
			"missing line":     enc("ciphertext=AAAA\nnonce=" + nonce),
			"extra line":       enc("ciphertext=AAAA\nnonce=" + nonce + "\nv=1\n"),
			"wrong order":      enc("nonce=" + nonce + "\nciphertext=AAAA\nv=1"),
			"unknown version":  enc("ciphertext=AAAA\nnonce=" + nonce + "\nv=2"),
			"short nonce":      enc("ciphertext=AAAA\nnonce=" + b64(make([]byte, 8)) + "\nv=1"),
			"empty ciphertext": enc("ciphertext=\nnonce=" + nonce + "\nv=1"),
			"missing equals":   enc("ciphertext\nnonce=" + nonce + "\nv=1"),
			"oversized":        strings.Repeat("A", MaxWrappedAnchorKeyLength+1),
		}
		for name, wrapped := range tests {
			t.Run(name, func(t *testing.T) {
				_, err := UnwrapAnchor(wrapped, wrappingKey, testUserID)
				require.Error(t, err)
				require.NotErrorIs(t, err, ErrUnwrapFailed)
			})
		}
	})
}

func TestParseAnchorSecret(t *testing.T) {
	es384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	pkcs8, err := x509.MarshalPKCS8PrivateKey(es384)
	require.NoError(t, err)
	seed := randomBytes(t, mldsa87SeedSize)

	t.Run("valid", func(t *testing.T) {
		anchor, err := ParseAnchorSecret(serializeAnchorSecret(pkcs8, seed))
		require.NoError(t, err)
		assert.True(t, es384.PublicKey.Equal(anchor.ES384PublicKey()))
	})

	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p256PKCS8, err := x509.MarshalPKCS8PrivateKey(p256)
	require.NoError(t, err)

	valid := serializeAnchorSecret(pkcs8, seed)
	tests := map[string][]byte{
		"wrong prefix":        append([]byte("revaulter/v2/anchor-secret\nv=2\n"), valid[len(anchorSecretPrefix):]...),
		"truncated key":       valid[:len(anchorSecretPrefix)+10],
		"truncated seed":      valid[:len(valid)-1],
		"missing seed":        valid[:len(anchorSecretPrefix)+4+len(pkcs8)],
		"trailing data":       append(append([]byte(nil), valid...), 0),
		"short seed":          serializeAnchorSecret(pkcs8, seed[:16]),
		"P-256 key":           serializeAnchorSecret(p256PKCS8, seed),
		"invalid PKCS #8":     serializeAnchorSecret([]byte("not a key"), seed),
		"length past the end": append([]byte(anchorSecretPrefix), 0xff, 0xff, 0xff, 0xff),
	}
	for name, secret := range tests {
		t.Run(name, func(t *testing.T) {
			_, err := ParseAnchorSecret(secret)
			require.Error(t, err)
		})
	}
}

func FuzzParseAnchorSecret(f *testing.F) {
	anchor, err := GenerateAnchor()
	require.NoError(f, err)
	f.Add(anchor.Secret())
	f.Add([]byte(anchorSecretPrefix))
	f.Add([]byte(nil))

	f.Fuzz(func(t *testing.T, secret []byte) {
		parsed, err := ParseAnchorSecret(secret)
		if err != nil {
			return
		}
		defer parsed.Destroy()

		fp, err := parsed.Fingerprint()
		require.NoError(t, err)
		require.Len(t, fp, 64)
	})
}

func FuzzUnwrapAnchor(f *testing.F) {
	anchor, err := GenerateAnchor()
	require.NoError(f, err)
	defer anchor.Destroy()

	wrappingKey := make([]byte, wrappingKeySize)
	wrapped, err := WrapAnchor(anchor, wrappingKey, testUserID)
	require.NoError(f, err)
	f.Add(wrapped)
	f.Add("")

	f.Fuzz(func(t *testing.T, input string) {
		parsed, err := UnwrapAnchor(input, wrappingKey, testUserID)
		if err != nil {
			return
		}
		parsed.Destroy()
	})
}
