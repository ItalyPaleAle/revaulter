package protocolv2

import (
	"crypto"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testMLDSAAlgorithms = []string{SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgMLDSA87}

func newTestMLDSAKey(t *testing.T, algorithm string) *mldsa.PrivateKey {
	t.Helper()

	params, ok := MLDSAParameters(algorithm)
	require.True(t, ok)
	key, err := mldsa.GenerateKey(params)
	require.NoError(t, err)

	return key
}

func TestNormalizeSigningAlgorithmMLDSA(t *testing.T) {
	for _, alg := range testMLDSAAlgorithms {
		// Accept names without hypens, e.g. MLDSA44
		unhyphenated := strings.ReplaceAll(alg, "-", "")
		inputs := []string{
			alg,
			strings.ToLower(alg),
			strings.ReplaceAll(alg, "ML-DSA", "Ml-Dsa"),
			unhyphenated,
			strings.ToLower(unhyphenated),
			strings.ReplaceAll(unhyphenated, "MLDSA", "MlDsa"),
		}
		for _, input := range inputs {
			canonical, ok := NormalizeSigningAlgorithm(input)
			require.True(t, ok, input)
			assert.Equal(t, alg, canonical)
		}
		assert.True(t, IsMLDSASigningAlgorithm(alg))
	}

	// Other spellings and unknown parameter sets are rejected
	for _, input := range []string{"ML-DSA", "MLDSA", "ML-DSA-128", "MLDSA128", "ML-DSA65", "MLDSA-65", "ML_DSA_65", "ML-DSA-65-ph", " ML-DSA-65"} {
		_, ok := NormalizeSigningAlgorithm(input)
		assert.False(t, ok, input)
	}

	for _, alg := range []string{SigningAlgES256, SigningAlgEd25519, SigningAlgEd25519ph} {
		assert.False(t, IsMLDSASigningAlgorithm(alg))
	}
}

func TestSigningSignatureSize(t *testing.T) {
	tests := map[string]int{
		SigningAlgES256:     64,
		SigningAlgEd25519:   64,
		SigningAlgEd25519ph: 64,
		SigningAlgMLDSA44:   mldsa.MLDSA44SignatureSize,
		SigningAlgMLDSA65:   mldsa.MLDSA65SignatureSize,
		SigningAlgMLDSA87:   mldsa.MLDSA87SignatureSize,
	}
	for alg, want := range tests {
		got, err := SigningSignatureSize(alg)
		require.NoError(t, err)
		assert.Equal(t, want, got, alg)
	}

	_, err := SigningSignatureSize("RS256")
	require.Error(t, err)
}

func TestAKPSigningJWKRoundTrip(t *testing.T) {
	for _, alg := range testMLDSAAlgorithms {
		t.Run(alg, func(t *testing.T) {
			key := newTestMLDSAKey(t, alg)

			j, err := AKPSigningJWKFromPublicKey(key.PublicKey())
			require.NoError(t, err)
			assert.Equal(t, "AKP", j.Kty)
			assert.Equal(t, alg, j.Alg)

			raw, err := json.Marshal(j)
			require.NoError(t, err)
			parsed, err := ParseAKPSigningJWK(raw, alg)
			require.NoError(t, err)

			pub, err := parsed.ToPublicKey()
			require.NoError(t, err)
			assert.True(t, pub.Equal(key.PublicKey()))
		})
	}
}

// The thumbprint must match other implementations, since it's the key ID verifiers look keys up by
func TestAKPSigningJWKThumbprintMatchesJWX(t *testing.T) {
	for _, alg := range testMLDSAAlgorithms {
		t.Run(alg, func(t *testing.T) {
			key := newTestMLDSAKey(t, alg)

			j, err := AKPSigningJWKFromPublicKey(key.PublicKey())
			require.NoError(t, err)
			got, err := j.Thumbprint()
			require.NoError(t, err)

			jwxKey, err := jwk.Import[jwk.Key](key.PublicKey())
			require.NoError(t, err)
			err = jwxKey.Set(jwk.AlgorithmKey, alg)
			require.NoError(t, err)
			want, err := jwxKey.Thumbprint(crypto.SHA256)
			require.NoError(t, err)

			assert.Equal(t, base64.RawURLEncoding.EncodeToString(want), got)
		})
	}
}

func TestAKPSigningJWKValidateRejectsInvalid(t *testing.T) {
	key := newTestMLDSAKey(t, SigningAlgMLDSA65)
	valid, err := AKPSigningJWKFromPublicKey(key.PublicKey())
	require.NoError(t, err)

	tests := map[string]func(j *AKPSigningJWK){
		"wrong kty":          func(j *AKPSigningJWK) { j.Kty = "OKP" },
		"missing alg":        func(j *AKPSigningJWK) { j.Alg = "" },
		"unknown alg":        func(j *AKPSigningJWK) { j.Alg = "ML-KEM-768" },
		"alg for other size": func(j *AKPSigningJWK) { j.Alg = SigningAlgMLDSA44 },
		"missing pub":        func(j *AKPSigningJWK) { j.Pub = "" },
		"truncated pub":      func(j *AKPSigningJWK) { j.Pub = j.Pub[:len(j.Pub)-4] },
		"padded pub":         func(j *AKPSigningJWK) { j.Pub += "==" },
		"JSON in pub":        func(j *AKPSigningJWK) { j.Pub = `x","kty":"AKP` },
		"private key":        func(j *AKPSigningJWK) { j.Priv = "c2VjcmV0" },
		"wrong use":          func(j *AKPSigningJWK) { j.Use = "enc" },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			j := valid
			mutate(&j)
			err := j.ValidateSigningKey()
			require.Error(t, err)
		})
	}

	t.Run("optional metadata", func(t *testing.T) {
		j := valid
		j.Use = "sig"
		j.Kid = "key-1"
		err := j.ValidateSigningKey()
		require.NoError(t, err)
	})

	t.Run("parse requires the expected algorithm", func(t *testing.T) {
		raw, err := json.Marshal(valid)
		require.NoError(t, err)
		_, err = ParseAKPSigningJWK(raw, SigningAlgMLDSA87)
		require.ErrorContains(t, err, "not \"ML-DSA-87\"")
	})
}

func TestParseMLDSASigningPEM(t *testing.T) {
	key := newTestMLDSAKey(t, SigningAlgMLDSA65)
	pemStr, err := EncodeSigningPublicKeyPEM(key.PublicKey())
	require.NoError(t, err)

	t.Run("round trip", func(t *testing.T) {
		raw, err := ParseMLDSASigningPEM([]byte(pemStr), SigningAlgMLDSA65)
		require.NoError(t, err)
		assert.Equal(t, key.PublicKey().Bytes(), raw)
	})

	t.Run("other parameter set", func(t *testing.T) {
		_, err := ParseMLDSASigningPEM([]byte(pemStr), SigningAlgMLDSA87)
		require.ErrorContains(t, err, "not ML-DSA-87")
	})

	t.Run("not an ML-DSA key", func(t *testing.T) {
		edPub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		edPEM, err := EncodeSigningPublicKeyPEM(edPub)
		require.NoError(t, err)
		_, err = ParseMLDSASigningPEM([]byte(edPEM), SigningAlgMLDSA65)
		require.ErrorContains(t, err, "not an ML-DSA key")
	})
}

// Signing μ must give a standard pure ML-DSA signature of the message, which any verifier accepts
func TestMLDSAMuSignaturesVerifyAsPureMLDSA(t *testing.T) {
	message := []byte(strings.Repeat("revaulter ", 1000))

	for _, alg := range testMLDSAAlgorithms {
		t.Run(alg, func(t *testing.T) {
			key := newTestMLDSAKey(t, alg)

			mu, err := MLDSAMu(key.PublicKey(), message)
			require.NoError(t, err)
			require.Len(t, mu, MLDSAMuSize)

			sig, err := key.Sign(nil, mu, crypto.MLDSAMu)
			require.NoError(t, err)

			err = mldsa.Verify(key.PublicKey(), message, sig, nil)
			require.NoError(t, err)

			// μ binds the message and the public key
			err = mldsa.Verify(key.PublicKey(), message[1:], sig, nil)
			require.Error(t, err)

			other := newTestMLDSAKey(t, alg)
			otherMu, err := MLDSAMu(other.PublicKey(), message)
			require.NoError(t, err)
			assert.NotEqual(t, mu, otherMu)
		})
	}
}

func TestMLDSAMuHasherStreaming(t *testing.T) {
	key := newTestMLDSAKey(t, SigningAlgMLDSA44)
	message := []byte(strings.Repeat("0123456789", 777))

	want, err := MLDSAMu(key.PublicKey(), message)
	require.NoError(t, err)

	h, err := NewMLDSAMuHasher(key.PublicKey())
	require.NoError(t, err)
	for chunk := range slices.Chunk(message, 333) {
		_, err = h.Write(chunk)
		require.NoError(t, err)
	}
	got, err := h.Sum()
	require.NoError(t, err)
	assert.Equal(t, want, got)

	// The hasher can't be reused once μ is computed
	_, err = h.Sum()
	require.Error(t, err)
	_, err = h.Write([]byte("more"))
	require.Error(t, err)

	_, err = NewMLDSAMuHasher(nil)
	require.Error(t, err)
}

func TestVerifySigningKeyPossessionMLDSA(t *testing.T) {
	payload := testSigningKeyPublicationPayload()
	msg := CanonicalSigningKeyPossessionMessage(payload)

	for _, alg := range testMLDSAAlgorithms {
		t.Run(alg, func(t *testing.T) {
			key := newTestMLDSAKey(t, alg)
			j, err := AKPSigningJWKFromPublicKey(key.PublicKey())
			require.NoError(t, err)
			jwkJSON, err := json.Marshal(j)
			require.NoError(t, err)

			sig, err := key.Sign(nil, msg, nil)
			require.NoError(t, err)

			err = VerifySigningKeyPossession(alg, jwkJSON, payload, sig)
			require.NoError(t, err)

			// A signature with a context isn't a signature of the possession message
			ctxSig, err := key.Sign(nil, msg, &mldsa.Options{Context: "revaulter"})
			require.NoError(t, err)
			err = VerifySigningKeyPossession(alg, jwkJSON, payload, ctxSig)
			require.ErrorContains(t, err, "invalid signature")

			err = VerifySigningKeyPossession(alg, jwkJSON, payload, sig[:64])
			require.ErrorContains(t, err, "signature must be")

			otherAlg := SigningAlgMLDSA44
			if alg == SigningAlgMLDSA44 {
				otherAlg = SigningAlgMLDSA87
			}
			otherSize, err := SigningSignatureSize(otherAlg)
			require.NoError(t, err)
			err = VerifySigningKeyPossession(otherAlg, jwkJSON, payload, make([]byte, otherSize))
			require.ErrorContains(t, err, "invalid jwk")
		})
	}
}
