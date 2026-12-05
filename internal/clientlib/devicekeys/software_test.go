//go:build unit

package devicekeys

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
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

	t.Run("ES384 signature", func(t *testing.T) {
		msg := []byte("message")
		sig, err := keys.SignES384(msg)
		require.NoError(t, err)
		require.Len(t, sig, protocolv2.ES384SignatureSize)

		digest := sha512.Sum384(msg)
		r := new(big.Int).SetBytes(sig[:p384ScalarSize])
		s := new(big.Int).SetBytes(sig[p384ScalarSize:])
		assert.True(t, ecdsa.Verify(parsed.SignEs384, digest[:], r, s))
	})

	t.Run("ML-DSA-87 signature", func(t *testing.T) {
		msg := []byte("message")
		sig, err := keys.SignMLDSA87(msg)
		require.NoError(t, err)

		err = mldsa.Verify(parsed.SignMldsa87, msg, sig, nil)
		require.NoError(t, err)
	})

	t.Run("P-384 ECDH", func(t *testing.T) {
		ephemeral, err := ecdh.P384().GenerateKey(rand.Reader)
		require.NoError(t, err)

		got, err := keys.ECDHP384(ephemeral.PublicKey().Bytes())
		require.NoError(t, err)
		expected, err := ephemeral.ECDH(parsed.KaP384)
		require.NoError(t, err)
		assert.Equal(t, expected, got)

		_, err = keys.ECDHP384(make([]byte, protocolv2.P384PublicKeySize))
		require.Error(t, err)
	})

	t.Run("ML-KEM-1024 decapsulation", func(t *testing.T) {
		ss, ct := parsed.KemMlkem1024.Encapsulate()

		got, err := keys.DecapsulateMLKEM1024(ct)
		require.NoError(t, err)
		assert.Equal(t, ss, got)

		_, err = keys.DecapsulateMLKEM1024(ct[:10])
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

		// A zero scalar is not a valid P-384 key
		zeroScalar := append([]byte(nil), handles...)
		clear(zeroScalar[len(softwareHandlesPrefix) : len(softwareHandlesPrefix)+p384ScalarSize])
		_, err := LoadSoftwareKeys(zeroScalar)
		require.Error(t, err)
	})
}

func TestSoftwareKeysPublicKeysEncoding(t *testing.T) {
	signEs384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	kaP384, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signMldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	kem, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	keys, err := newSoftwareKeys(signEs384, kaP384, signMldsa87, kem)
	require.NoError(t, err)

	// Uncompressed points and raw encodings, as CryptoKit's x963Representation and rawRepresentation
	public, err := keys.PublicKeys()
	require.NoError(t, err)
	kaBytes, err := base64.RawURLEncoding.DecodeString(public.KaP384)
	require.NoError(t, err)
	assert.Equal(t, kaP384.PublicKey().Bytes(), kaBytes)
	kemBytes, err := base64.RawURLEncoding.DecodeString(public.KemMlkem1024)
	require.NoError(t, err)
	assert.Equal(t, kem.EncapsulationKey().Bytes(), kemBytes)
}
