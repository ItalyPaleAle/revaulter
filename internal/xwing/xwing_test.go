package xwing

import (
	"crypto/fips140"
	"crypto/mlkem"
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
			ek, err := x25519NewPrivateKey(random[32:])
			require.NoError(t, err)
			gotSS, gotCT, err := pub.encapsulate(ek, func() ([]byte, []byte) {
				// Derandomized encapsulation is refused in FIPS 140-only mode, but it's only used for known answers here
				var mSS, mCT []byte
				var mErr error
				fips140.WithoutEnforcement(func() {
					mSS, mCT, mErr = mlkemtest.Encapsulate768(pub.mlkem, random[:32])
				})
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

		for _, point := range lowOrderX25519Points(t) {
			t.Run(hex.EncodeToString(point), func(t *testing.T) {
				mutated := append([]byte(nil), ct...)
				copy(mutated[CiphertextSize-x25519Size:], point)
				_, err := priv.Decapsulate(mutated)
				require.Error(t, err)
			})
		}
	})

	t.Run("low-order X25519 point in public key", func(t *testing.T) {
		for _, point := range lowOrderX25519Points(t) {
			t.Run(hex.EncodeToString(point), func(t *testing.T) {
				b := pub.Bytes()
				copy(b[PublicKeySize-x25519Size:], point)
				_, err := NewPublicKey(b)
				require.ErrorContains(t, err, "low-order point")
			})
		}
	})

	t.Run("low-order X25519 point in a key not parsed by NewPublicKey", func(t *testing.T) {
		// Encapsulate checks the result of X25519 too, in case a key is built without NewPublicKey
		xPub, err := x25519NewPublicKey(make([]byte, x25519Size))
		require.NoError(t, err)
		lowOrder := &PublicKey{mlkem: pub.mlkem, x: xPub}

		_, _, err = lowOrder.Encapsulate()
		require.Error(t, err)
	})

	t.Run("public key that isn't low-order", func(t *testing.T) {
		// u = 9 is the base point, which has prime order
		b := pub.Bytes()
		clear(b[PublicKeySize-x25519Size:])
		b[PublicKeySize-x25519Size] = 9
		_, err := NewPublicKey(b)
		require.NoError(t, err)
	})
}

func TestZeroValueKeys(t *testing.T) {
	t.Run("private key", func(t *testing.T) {
		var nilKey *PrivateKey
		for _, k := range []*PrivateKey{nilKey, {}} {
			_, err := k.Decapsulate(make([]byte, CiphertextSize))
			require.Error(t, err)
			assert.Nil(t, k.Bytes())
			assert.Nil(t, k.PublicKey())
		}
	})

	t.Run("public key", func(t *testing.T) {
		var nilKey *PublicKey
		ek := newTestEncapsulationKey(t)
		for _, pk := range []*PublicKey{nilKey, {}, {mlkem: ek}} {
			_, _, err := pk.Encapsulate()
			require.Error(t, err)
			assert.Nil(t, pk.Bytes())
		}
	})
}

// lowOrderX25519Points returns the encodings of X25519 points of low order, from testdata/x25519-low-order-points.json, which the web client's tests read too
func lowOrderX25519Points(t *testing.T) [][]byte {
	t.Helper()

	data, err := os.ReadFile("../../testdata/x25519-low-order-points.json")
	require.NoError(t, err)

	var file struct {
		Points []string `json:"points"`
	}
	err = json.Unmarshal(data, &file)
	require.NoError(t, err)
	require.Len(t, file.Points, 14)

	out := make([][]byte, len(file.Points))
	for i, h := range file.Points {
		out[i] = mustHex(t, h)
		require.Len(t, out[i], x25519Size)
	}

	return out
}

func newTestEncapsulationKey(t *testing.T) *mlkem.EncapsulationKey768 {
	t.Helper()

	dk, err := mlkem.GenerateKey768()
	require.NoError(t, err)
	return dk.EncapsulationKey()
}
