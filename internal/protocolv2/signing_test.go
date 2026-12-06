package protocolv2

import (
	"crypto"
	"crypto/mldsa"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestSigningSignatureSize(t *testing.T) {
	tests := map[string]int{
		SigningAlgES256:     64,
		SigningAlgES384:     96,
		SigningAlgES512:     132,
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

func TestSigningDigestHash(t *testing.T) {
	tests := map[string]crypto.Hash{
		SigningAlgES256:     crypto.SHA256,
		SigningAlgES384:     crypto.SHA384,
		SigningAlgES512:     crypto.SHA512,
		SigningAlgEd25519ph: crypto.SHA512,
	}
	for alg, want := range tests {
		got, ok := SigningDigestHash(alg)
		require.True(t, ok, alg)
		assert.Equal(t, want, got, alg)
		assert.True(t, got.Available(), alg)
	}

	// Algorithms that sign raw messages/μ or are unsupported return false
	for _, alg := range []string{SigningAlgEd25519, SigningAlgMLDSA44, SigningAlgMLDSA65, SigningAlgMLDSA87, "RS256"} {
		_, ok := SigningDigestHash(alg)
		assert.False(t, ok, alg)
	}
}
