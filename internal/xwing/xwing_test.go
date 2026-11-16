package xwing

import (
	"crypto/ecdh"
	"crypto/mlkem/mlkemtest"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// xwingVectors mirrors testdata/xwing-vectors.json, which the web client's tests read too
type xwingVectors struct {
	Vectors []struct {
		Name                    string `json:"name"`
		Seed                    string `json:"seed"`
		PublicKey               string `json:"publicKey"`
		EncapsulationRandomness string `json:"encapsulationRandomness"`
		Ciphertext              string `json:"ciphertext"`
		SharedSecret            string `json:"sharedSecret"`
	} `json:"vectors"`
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()

	b, err := hex.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestVectors(t *testing.T) {
	data, err := os.ReadFile("../../testdata/xwing-vectors.json")
	require.NoError(t, err)

	var vectors xwingVectors
	err = json.Unmarshal(data, &vectors)
	require.NoError(t, err)
	require.NotEmpty(t, vectors.Vectors)

	for _, tc := range vectors.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			seed := mustHex(t, tc.Seed)
			pkBytes := mustHex(t, tc.PublicKey)
			random := mustHex(t, tc.EncapsulationRandomness)
			ct := mustHex(t, tc.Ciphertext)
			ss := mustHex(t, tc.SharedSecret)

			// Key generation from the seed
			priv, err := NewPrivateKey(seed)
			require.NoError(t, err)
			assert.Equal(t, pkBytes, priv.PublicKey().Bytes())
			assert.Equal(t, seed, priv.Bytes())

			// Decapsulation
			got, err := priv.Decapsulate(ct)
			require.NoError(t, err)
			assert.Equal(t, ss, got)

			// Derandomized encapsulation
			pub, err := NewPublicKey(pkBytes)
			require.NoError(t, err)
			require.Len(t, random, 64)
			ek, err := ecdh.X25519().NewPrivateKey(random[32:])
			require.NoError(t, err)
			gotSS, gotCT, err := pub.encapsulate(ek, func() ([]byte, []byte) {
				mSS, mCT, mErr := mlkemtest.Encapsulate768(pub.mlkem, random[:32])
				require.NoError(t, mErr)
				return mSS, mCT
			})
			require.NoError(t, err)
			assert.Equal(t, ct, gotCT)
			assert.Equal(t, ss, gotSS)
		})
	}
}

func TestRoundTrip(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)

	pub, err := NewPublicKey(priv.PublicKey().Bytes())
	require.NoError(t, err)
	require.Len(t, pub.Bytes(), PublicKeySize)

	ss, ct, err := pub.Encapsulate()
	require.NoError(t, err)
	require.Len(t, ct, CiphertextSize)
	require.Len(t, ss, SharedSecretSize)

	got, err := priv.Decapsulate(ct)
	require.NoError(t, err)
	assert.Equal(t, ss, got)

	// Another key gets a different secret, since ML-KEM rejects implicitly
	other, err := GenerateKey()
	require.NoError(t, err)
	got, err = other.Decapsulate(ct)
	require.NoError(t, err)
	assert.NotEqual(t, ss, got)
}

func TestInvalidInputs(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)
	pub := priv.PublicKey()

	t.Run("seed size", func(t *testing.T) {
		_, err := NewPrivateKey(make([]byte, SeedSize-1))
		require.Error(t, err)
	})

	t.Run("public key size", func(t *testing.T) {
		_, err := NewPublicKey(pub.Bytes()[:PublicKeySize-1])
		require.Error(t, err)
	})

	t.Run("ML-KEM key not reduced", func(t *testing.T) {
		// An encapsulation key coefficient of 0xFFF is not reduced modulo q, which FIPS 203 requires to be rejected
		b := pub.Bytes()
		b[0] = 0xFF
		b[1] |= 0x0F
		_, err := NewPublicKey(b)
		require.Error(t, err)
	})

	t.Run("ciphertext size", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		_, err = priv.Decapsulate(ct[:CiphertextSize-1])
		require.Error(t, err)
	})

	t.Run("low-order X25519 point in ciphertext", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		// The all-zero point has order 1, so X25519 with it yields the all-zero secret
		clear(ct[CiphertextSize-x25519Size:])
		_, err = priv.Decapsulate(ct)
		require.Error(t, err)
	})

	t.Run("low-order X25519 point in public key", func(t *testing.T) {
		b := pub.Bytes()
		clear(b[PublicKeySize-x25519Size:])
		lowOrder, err := NewPublicKey(b)
		require.NoError(t, err)

		_, _, err = lowOrder.Encapsulate()
		require.Error(t, err)
	})
}
