//go:build unit

package devicekeys

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"math/big"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestSoftwareKeys(t *testing.T) {
	keys, handles, err := SoftwareFactory{}.Create()
	require.NoError(t, err)
	require.Len(t, handles, softwareHandlesSize)

	public, err := keys.PublicKeys()
	require.NoError(t, err)
	parsed, err := public.Parse()
	require.NoError(t, err)

	t.Run("handles load the same keys", func(t *testing.T) {
		loaded, err := SoftwareFactory{}.Load(handles)
		require.NoError(t, err)

		loadedPublic, err := loaded.PublicKeys()
		require.NoError(t, err)
		assert.Equal(t, public, loadedPublic)
	})

	t.Run("P-256 signature", func(t *testing.T) {
		msg := []byte("message")
		sig, err := keys.SignP256(msg)
		require.NoError(t, err)
		require.Len(t, sig, protocolv2.P256SignatureSize)

		digest := sha256.Sum256(msg)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		assert.True(t, ecdsa.Verify(parsed.SignP256, digest[:], r, s))
	})

	t.Run("ML-DSA-65 signature", func(t *testing.T) {
		msg := []byte("message")
		sig, err := keys.SignMLDSA65(msg)
		require.NoError(t, err)

		err = mldsa.Verify(parsed.SignMldsa65, msg, sig, nil)
		require.NoError(t, err)
	})

	t.Run("ECDH", func(t *testing.T) {
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		require.NoError(t, err)

		got, err := keys.ECDH(ephemeral.PublicKey().Bytes())
		require.NoError(t, err)
		expected, err := ephemeral.ECDH(parsed.KaP256)
		require.NoError(t, err)
		assert.Equal(t, expected, got)

		_, err = keys.ECDH(make([]byte, 65))
		require.Error(t, err)
	})

	t.Run("ML-KEM-768 decapsulation", func(t *testing.T) {
		ss, ct := parsed.KemMlkem768.Encapsulate()

		got, err := keys.Decapsulate(ct)
		require.NoError(t, err)
		assert.Equal(t, ss, got)

		_, err = keys.Decapsulate(ct[:10])
		require.Error(t, err)
	})

	t.Run("invalid handles", func(t *testing.T) {
		wrongPrefix := append([]byte(nil), handles...)
		wrongPrefix[0] ^= 1

		tests := map[string][]byte{
			"empty":        nil,
			"wrong prefix": wrongPrefix,
			"truncated":    handles[:len(handles)-1],
			"too long":     append(append([]byte(nil), handles...), 0),
		}
		for name, h := range tests {
			t.Run(name, func(t *testing.T) {
				_, err := LoadSoftwareKeys(h)
				require.Error(t, err)
			})
		}

		// A zero scalar is not a valid P-256 key
		zeroScalar := append([]byte(nil), handles...)
		clear(zeroScalar[len(softwareHandlesPrefix) : len(softwareHandlesPrefix)+p256ScalarSize])
		_, err := LoadSoftwareKeys(zeroScalar)
		require.Error(t, err)
	})
}

func TestSoftwareKeysPublicKeysEncoding(t *testing.T) {
	signP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	kaP256, err := ecdh.P256().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signMldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	kem, err := mlkem.GenerateKey768()
	require.NoError(t, err)

	keys, err := newSoftwareKeys(signP256, kaP256, signMldsa65, kem)
	require.NoError(t, err)

	// Uncompressed points and raw encodings, as CryptoKit's x963Representation and rawRepresentation
	public, err := keys.PublicKeys()
	require.NoError(t, err)
	kaBytes, err := base64.RawURLEncoding.DecodeString(public.KaP256)
	require.NoError(t, err)
	assert.Equal(t, kaP256.PublicKey().Bytes(), kaBytes)
	kemBytes, err := base64.RawURLEncoding.DecodeString(public.KemMlkem768)
	require.NoError(t, err)
	assert.Equal(t, kem.EncapsulationKey().Bytes(), kemBytes)
}
