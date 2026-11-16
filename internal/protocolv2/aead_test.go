package protocolv2

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalizeEncryptionAlgorithm(t *testing.T) {
	tests := map[string]string{
		"A256GCM":            EncryptionAlgA256GCM,
		"a256gcm":            EncryptionAlgA256GCM,
		"AES-256-GCM":        EncryptionAlgA256GCM,
		"aes256gcm":          EncryptionAlgA256GCM,
		"C20P":               EncryptionAlgC20P,
		"chacha20-poly1305":  EncryptionAlgC20P,
		"ChaCha20Poly1305":   EncryptionAlgC20P,
		"XC20P":              EncryptionAlgXC20P,
		"xc20p":              EncryptionAlgXC20P,
		"XChaCha20-Poly1305": EncryptionAlgXC20P,
		"xchacha20poly1305":  EncryptionAlgXC20P,
	}
	for in, expected := range tests {
		got, ok := NormalizeEncryptionAlgorithm(in)
		assert.True(t, ok, in)
		assert.Equal(t, expected, got, in)
		assert.True(t, IsSupportedEncryptionAlgorithm(in), in)
	}

	for _, in := range []string{"", "ES256", "rsa-oaep", "xchacha20", "A128GCM"} {
		_, ok := NormalizeEncryptionAlgorithm(in)
		assert.False(t, ok, in)
		assert.False(t, IsSupportedEncryptionAlgorithm(in), in)
	}
}

func TestEncryptionNonceSize(t *testing.T) {
	for alg, expected := range map[string]int{"A256GCM": 12, "C20P": 12, "XC20P": 24, "xchacha20-poly1305": 24} {
		size, ok := EncryptionNonceSize(alg)
		require.True(t, ok, alg)
		assert.Equal(t, expected, size, alg)
	}

	_, ok := EncryptionNonceSize("ES256")
	assert.False(t, ok)
}

func TestValidateEncryptionNonceAndTag(t *testing.T) {
	tag := make([]byte, 16)

	err := ValidateEncryptionNonceAndTag("A256GCM", make([]byte, 12), tag)
	require.NoError(t, err)
	err = ValidateEncryptionNonceAndTag("C20P", make([]byte, 12), tag)
	require.NoError(t, err)
	err = ValidateEncryptionNonceAndTag("XC20P", make([]byte, 24), tag)
	require.NoError(t, err)

	// A 12-byte nonce is not valid for XChaCha20-Poly1305, nor a 24-byte one for the others
	err = ValidateEncryptionNonceAndTag("XC20P", make([]byte, 12), tag)
	require.ErrorContains(t, err, "nonce for XC20P must be 24 bytes, got 12")
	err = ValidateEncryptionNonceAndTag("A256GCM", make([]byte, 24), tag)
	require.ErrorContains(t, err, "nonce for A256GCM must be 12 bytes, got 24")
	err = ValidateEncryptionNonceAndTag("C20P", nil, tag)
	require.ErrorContains(t, err, "must be 12 bytes, got 0")

	// Truncated and oversized tags are rejected
	err = ValidateEncryptionNonceAndTag("A256GCM", make([]byte, 12), make([]byte, 12))
	require.ErrorContains(t, err, "authentication tag for A256GCM must be 16 bytes, got 12")
	err = ValidateEncryptionNonceAndTag("XC20P", make([]byte, 24), make([]byte, 17))
	require.ErrorContains(t, err, "must be 16 bytes, got 17")

	err = ValidateEncryptionNonceAndTag("ES256", make([]byte, 12), tag)
	require.ErrorContains(t, err, "unsupported encryption algorithm")
}
