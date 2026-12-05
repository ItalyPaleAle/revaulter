package mlkem1024p384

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

type mlkem1024P384Vectors struct {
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
	data, err := os.ReadFile("../../testdata/mlkem1024-p384-vectors.json")
	require.NoError(t, err)

	var vectors mlkem1024P384Vectors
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

			// The randomness is the 32-byte ML-KEM coins followed by 48-byte P-384 scalar candidates
			pub, err := NewPublicKey(pkBytes)
			require.NoError(t, err)
			require.GreaterOrEqual(t, len(random), 32+p384ScalarSize)
			ek, err := ecdh.P384().NewPrivateKey(random[32 : 32+p384ScalarSize])
			require.NoError(t, err)
			gotSS, gotCT, err := pub.encapsulate(ek, func() ([]byte, []byte) {
				mSS, mCT, mErr := mlkemtest.Encapsulate1024(pub.mlkem, random[:32])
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
	// crypto/hpke expands seeds the same way, so public keys and full HPKE messages must interoperate
	for range 8 {
		seed := make([]byte, SeedSize)
		_, err := rand.Read(seed)
		require.NoError(t, err)

		ours, err := NewPrivateKey(seed)
		require.NoError(t, err)

		theirs, err := hpke.MLKEM1024P384().NewPrivateKey(seed)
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

// externalMLKEM stands in for an ML-KEM-1024 key held outside of Go
type externalMLKEM struct {
	dk *mlkem.DecapsulationKey1024
}

func (h externalMLKEM) Encapsulator() crypto.Encapsulator {
	return h.dk.EncapsulationKey()
}

func (h externalMLKEM) Decapsulate(ciphertext []byte) ([]byte, error) {
	return h.dk.Decapsulate(ciphertext)
}

// externalP384 stands in for a P-384 key held outside of Go
type externalP384 struct {
	k *ecdh.PrivateKey
}

func (h externalP384) PublicKey() *ecdh.PublicKey {
	return h.k.PublicKey()
}

func (h externalP384) Curve() ecdh.Curve {
	return h.k.Curve()
}

func (h externalP384) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	return h.k.ECDH(remote)
}

func TestComponentKeys(t *testing.T) {
	seeded, err := GenerateKey()
	require.NoError(t, err)

	// The same component keys, behind interfaces that hide their type
	dk, ok := seeded.mlkem.(*mlkem.DecapsulationKey1024)
	require.True(t, ok)
	pk, ok := seeded.p.(*ecdh.PrivateKey)
	require.True(t, ok)

	t.Run("decapsulates like the seeded key", func(t *testing.T) {
		priv, err := NewPrivateKeyFromKeys(externalMLKEM{dk: dk}, externalP384{k: pk})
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
		_, err := NewPrivateKeyFromKeys(nil, externalP384{k: pk})
		require.Error(t, err)

		_, err = NewPrivateKeyFromKeys(externalMLKEM{dk: dk}, nil)
		require.Error(t, err)
	})

	t.Run("wrong curve", func(t *testing.T) {
		p256, err := ecdh.P256().GenerateKey(rand.Reader)
		require.NoError(t, err)

		_, err = NewPrivateKeyFromKeys(externalMLKEM{dk: dk}, p256)
		require.ErrorContains(t, err, "P-384")
	})

	t.Run("wrong ML-KEM parameter set", func(t *testing.T) {
		dk768, err := mlkem.GenerateKey768()
		require.NoError(t, err)

		_, err = NewPrivateKeyFromKeys(dk768, pk)
		require.ErrorContains(t, err, "ML-KEM-1024")
	})
}

func TestInvalidInputs(t *testing.T) {
	priv, err := GenerateKey()
	require.NoError(t, err)
	pub := priv.PublicKey()

	// A P-384 encoding that isn't on the curve: the generator's x-coordinate with y set to 0
	notOnCurve := append([]byte(nil), pub.p.Bytes()...)
	clear(notOnCurve[1+p384ScalarSize:])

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

	t.Run("P-384 public key not on the curve", func(t *testing.T) {
		b := pub.Bytes()
		copy(b[PublicKeySize-P384PointSize:], notOnCurve)
		_, err := NewPublicKey(b)
		require.ErrorContains(t, err, "invalid P-384 public key")
	})

	t.Run("compressed P-384 public key", func(t *testing.T) {
		b := pub.Bytes()
		b[PublicKeySize-P384PointSize] = 0x02
		_, err := NewPublicKey(b)
		require.Error(t, err)
	})

	t.Run("P-384 public key is the point at infinity", func(t *testing.T) {
		b := pub.Bytes()
		clear(b[PublicKeySize-P384PointSize:])
		_, err := NewPublicKey(b)
		require.Error(t, err)
	})

	t.Run("ciphertext size", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		_, err = priv.Decapsulate(ct[:CiphertextSize-1])
		require.Error(t, err)
	})

	t.Run("P-384 ciphertext not on the curve", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		copy(ct[CiphertextSize-P384PointSize:], notOnCurve)
		_, err = priv.Decapsulate(ct)
		require.ErrorContains(t, err, "invalid P-384 ciphertext")
	})

	t.Run("P-384 ciphertext is the point at infinity", func(t *testing.T) {
		_, ct, err := pub.Encapsulate()
		require.NoError(t, err)

		clear(ct[CiphertextSize-P384PointSize:])
		_, err = priv.Decapsulate(ct)
		require.Error(t, err)
	})
}
