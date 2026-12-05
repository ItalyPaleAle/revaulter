package clientcore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/testdata"
)

// TestCanonicalAadVectorsMatchGoImplementation asserts the shared AAD vectors against the client implementation
// The AAD builders live in this package rather than in protocolv2, so the AAD sections of the shared vectors are asserted here while the rest are asserted in internal/protocolv2/canonical_vectors_test.go
// These bytes are bound into the AES-GCM tag on both sides, so a browser/client mismatch shows up as an authentication failure at decrypt time rather than as anything that points at the real cause
func TestCanonicalAadVectorsMatchGoImplementation(t *testing.T) {
	v, err := testdata.LoadCanonicalVectors()
	require.NoError(t, err)

	t.Run("transportAad", func(t *testing.T) {
		require.NotEmpty(t, v.TransportAad)
		for _, tc := range v.TransportAad {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Aad, string(BuildTransportAAD(tc.State, tc.Operation, tc.Algorithm)))
			})
		}
	})

	t.Run("requestEncAad", func(t *testing.T) {
		require.NotEmpty(t, v.RequestEncAad)
		for _, tc := range v.RequestEncAad {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Aad, string(BuildRequestEncAAD(tc.Algorithm, tc.KeyLabel, tc.Operation)))
			})
		}
	})
}

// TestCanonicalEnvelopeVectors verifies request-key derivation and request/response envelope vectors shared with the web client
func TestCanonicalEnvelopeVectors(t *testing.T) {
	v, err := testdata.LoadCanonicalVectors()
	require.NoError(t, err)

	mustB64 := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := base64.RawURLEncoding.DecodeString(s)
		require.NoError(t, err)
		return b
	}

	// Mirrors deriveRequestEncKeyPair in client/web/src/lib/crypto.ts
	deriveRequestKey := func(t *testing.T, userID string, primaryKey []byte) ([]byte, *mlkem1024p384.PrivateKey) {
		t.Helper()
		seed, err := hkdf.Key(sha256.New, primaryKey, nil, "revaulter/v2/requestEncKey\nalg=MLKEM1024-P384\nuserId="+userID+"\nv=1", mlkem1024p384.SeedSize)
		require.NoError(t, err)
		priv, err := mlkem1024p384.NewPrivateKey(seed)
		require.NoError(t, err)
		return seed, priv
	}

	t.Run("requestEncKey", func(t *testing.T) {
		require.NotEmpty(t, v.RequestEncKey)
		for _, tc := range v.RequestEncKey {
			t.Run(tc.Name, func(t *testing.T) {
				seed, priv := deriveRequestKey(t, tc.UserID, mustB64(t, tc.PrimaryKey))
				require.Equal(t, tc.Seed, base64.RawURLEncoding.EncodeToString(seed))
				require.Equal(t, tc.PublicKey, base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()))
			})
		}
	})

	t.Run("requestEnvelope", func(t *testing.T) {
		require.NotEmpty(t, v.RequestEnvelope)
		for _, tc := range v.RequestEnvelope {
			t.Run(tc.Name, func(t *testing.T) {
				_, priv := deriveRequestKey(t, tc.UserID, mustB64(t, tc.PrimaryKey))
				ss, err := priv.Decapsulate(mustB64(t, tc.KemCiphertext))
				require.NoError(t, err)
				key, err := DeriveRequestEncKey(ss)
				require.NoError(t, err)

				block, err := aes.NewCipher(key)
				require.NoError(t, err)
				gcm, err := cipher.NewGCM(block)
				require.NoError(t, err)
				plain, err := gcm.Open(nil, mustB64(t, tc.Nonce), mustB64(t, tc.Ciphertext), BuildRequestEncAAD(tc.Algorithm, tc.KeyLabel, tc.Operation))
				require.NoError(t, err)
				require.JSONEq(t, tc.Plaintext, string(plain))
			})
		}
	})

	t.Run("responseEnvelope", func(t *testing.T) {
		require.NotEmpty(t, v.ResponseEnvelope)
		for _, tc := range v.ResponseEnvelope {
			t.Run(tc.Name, func(t *testing.T) {
				priv, err := mlkem1024p384.NewPrivateKey(mustB64(t, tc.TransportSeed))
				require.NoError(t, err)
				kp := &TransportKeyPair{
					Private: priv,
					Public:  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
				}

				env := tc.Envelope
				plain, err := DecryptResponseEnvelope(tc.State, kp, &env, BuildTransportAAD(tc.State, tc.Operation, tc.Algorithm))
				require.NoError(t, err)
				require.Equal(t, tc.Plaintext, string(plain))

				// The key is bound to the request's state
				env = tc.Envelope
				_, err = DecryptResponseEnvelope("other-state", kp, &env, BuildTransportAAD("other-state", tc.Operation, tc.Algorithm))
				require.Error(t, err)
			})
		}
	})
}
