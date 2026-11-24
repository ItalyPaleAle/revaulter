package mlkem768p256

import (
	"crypto"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/mlkem/mlkemtest"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type mlkem768P256Vectors struct {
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
	data, err := os.ReadFile("../../testdata/mlkem768-p256-vectors.json")
	require.NoError(t, err)

	var vectors mlkem768P256Vectors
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

			priv, err := NewPrivateKey(seed)
			require.NoError(t, err)
			assert.Equal(t, pkBytes, priv.PublicKey().Bytes())
			assert.Equal(t, seed, priv.Bytes())

			got, err := priv.Decapsulate(ct)
			require.NoError(t, err)
			assert.Equal(t, ss, got)

			// The randomness is the ML-KEM coins, then P-256 scalar candidates, of which the first is valid in these vectors
			pub, err := NewPublicKey(pkBytes)
			require.NoError(t, err)
			require.GreaterOrEqual(t, len(random), 64)
			ek, err := ecdh.P256().NewPrivateKey(random[32:64])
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

func TestMatchesCryptoHPKE(t *testing.T) {
	// crypto/hpke expands seeds the same way, so public keys must match
	for range 8 {
		seed := make([]byte, SeedSize)
		_, err := rand.Read(seed)
		require.NoError(t, err)

		ours, err := NewPrivateKey(seed)
		require.NoError(t, err)

		theirs, err := hpke.MLKEM768P256().NewPrivateKey(seed)
		require.NoError(t, err)

		assert.Equal(t, theirs.PublicKey().Bytes(), ours.PublicKey().Bytes())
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

// hardwareMLKEM stands in for an ML-KEM-768 key held outside of Go, such as in the Secure Enclave
type hardwareMLKEM struct {
	dk *mlkem.DecapsulationKey768
}

func (h hardwareMLKEM) Encapsulator() crypto.Encapsulator {
	return h.dk.EncapsulationKey()
}

func (h hardwareMLKEM) Decapsulate(ciphertext []byte) ([]byte, error) {
	return h.dk.Decapsulate(ciphertext)
}

// hardwareP256 stands in for a P-256 key held outside of Go, such as in the Secure Enclave
type hardwareP256 struct {
	k *ecdh.PrivateKey
}

func (h hardwareP256) PublicKey() *ecdh.PublicKey {
	return h.k.PublicKey()
}

func (h hardwareP256) Curve() ecdh.Curve {
	return h.k.Curve()
}

func (h hardwareP256) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return h.k.ECDH(remote)
}

func TestComponentKeys(t *testing.T) {
	seeded, err := GenerateKey()
	require.NoError(t, err)

	// The same component keys, behind interfaces that hide their type
	dk, ok := seeded.mlkem.(*mlkem.DecapsulationKey768)
	require.True(t, ok)
	pk, ok := seeded.p.(*ecdh.PrivateKey)
	require.True(t, ok)

	t.Run("decapsulates like the seeded key", func(t *testing.T) {
		priv, err := NewPrivateKeyFromKeys(hardwareMLKEM{dk: dk}, hardwareP256{k: pk})
		require.NoError(t, err)
		assert.Nil(t, priv.Bytes())
		assert.Equal(t, seeded.PublicKey().Bytes(), priv.PublicKey().Bytes())

		ss, ct, err := priv.PublicKey().Encapsulate()
		require.NoError(t, err)

		got, err := priv.Decapsulate(ct)
		require.NoError(t, err)
		assert.Equal(t, ss, got)

		got, err = seeded.Decapsulate(ct)
		require.NoError(t, err)
		assert.Equal(t, ss, got)
	})

	t.Run("missing keys", func(t *testing.T) {
		_, err := NewPrivateKeyFromKeys(nil, hardwareP256{k: pk})
		require.Error(t, err)

		_, err = NewPrivateKeyFromKeys(hardwareMLKEM{dk: dk}, nil)
		require.Error(t, err)
	})

	t.Run("wrong curve", func(t *testing.T) {
		p384, err := ecdh.P384().GenerateKey(rand.Reader)
		require.NoError(t, err)

		_, err = NewPrivateKeyFromKeys(hardwareMLKEM{dk: dk}, p384)
		require.ErrorContains(t, err, "P-256")
	})

	t.Run("wrong ML-KEM parameter set", func(t *testing.T) {
		dk1024, err := mlkem.GenerateKey1024()
		require.NoError(t, err)

		_, err = NewPrivateKeyFromKeys(dk1024, pk)
		require.ErrorContains(t, err, "ML-KEM-768")
	})
}

func TestInvalidInputs(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)
	pub := priv.PublicKey()

	// A P-256 encoding that isn't on the curve: the generator's x-coordinate with y set to 1
	notOnCurve := append([]byte(nil), pub.p.Bytes()...)
	clear(notOnCurve[33:])
	notOnCurve[P256PointSize-1] = 1

	t.Run("seed size", func(t *testing.T) {
		_, err := NewPrivateKey(make([]byte, SeedSize-1))
		require.Error(t, err)
	})

	t.Run("public key size", func(t *testing.T) {
		_, err := NewPublicKey(pub.Bytes()[:PublicKeySize-1])
		require.Error(t, err)
	})

	t.Run("ML-KEM key not reduced", func(t *testing.T) {
		// Coefficient 0xFFF is unreduced mod q and rejected per FIPS 203
		b := pub.Bytes()
		b[0] = 0xFF
		b[1] |= 0x0F
		_, err := NewPublicKey(b)
		require.Error(t, err)
	})

	t.Run("P-256 public key not on the curve", func(t *testing.T) {
		b := pub.Bytes()
		copy(b[PublicKeySize-P256PointSize:], notOnCurve)
		_, err := NewPublicKey(b)
		require.ErrorContains(t, err, "invalid P-256 public key")
	})

	t.Run("compressed P-256 public key", func(t *testing.T) {
		b := pub.Bytes()
		b[PublicKeySize-P256PointSize] = 0x02
		_, err := NewPublicKey(b)
		require.Error(t, err)
	})

	t.Run("ciphertext size", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		_, err = priv.Decapsulate(ct[:CiphertextSize-1])
		require.Error(t, err)
	})

	t.Run("P-256 ciphertext not on the curve", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		copy(ct[CiphertextSize-P256PointSize:], notOnCurve)
		_, err = priv.Decapsulate(ct)
		require.ErrorContains(t, err, "invalid P-256 ciphertext")
	})

	t.Run("P-256 ciphertext is the point at infinity", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		clear(ct[CiphertextSize-P256PointSize:])
		_, err = priv.Decapsulate(ct)
		require.Error(t, err)
	})
}
