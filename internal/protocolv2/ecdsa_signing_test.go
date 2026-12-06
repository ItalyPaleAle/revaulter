package protocolv2

import (
	"crypto/ecdsa"
	"crypto/rand"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestECDSAParameters(t *testing.T) {
	tests := []struct {
		algorithm      string
		jwkCurve       string
		sshCurve       string
		coordinateSize int
		seedSize       int
	}{
		{algorithm: SigningAlgES256, jwkCurve: "P-256", sshCurve: "nistp256", coordinateSize: 32, seedSize: 48},
		{algorithm: SigningAlgES384, jwkCurve: "P-384", sshCurve: "nistp384", coordinateSize: 48, seedSize: 72},
		{algorithm: SigningAlgES512, jwkCurve: "P-521", sshCurve: "nistp521", coordinateSize: 66, seedSize: 99},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			params, ok := ECDSAParameters(tt.algorithm)
			require.True(t, ok)
			assert.True(t, IsECDSASigningAlgorithm(tt.algorithm))
			assert.Equal(t, tt.algorithm, params.Algorithm)
			assert.Equal(t, tt.jwkCurve, params.JWKCurve)
			assert.Equal(t, tt.sshCurve, params.SSHCurve)
			assert.Equal(t, tt.coordinateSize, params.CoordinateSize)
			assert.Equal(t, 2*tt.coordinateSize, params.SignatureSize())
			assert.Equal(t, tt.seedSize, params.SeedSize())

			assert.Equal(t, tt.coordinateSize, (params.Curve.Params().BitSize+7)/8)
			priv, err := ecdsa.GenerateKey(params.Curve, rand.Reader)
			require.NoError(t, err)
			pubBytes, err := priv.PublicKey.Bytes()
			require.NoError(t, err)
			assert.Len(t, pubBytes, 1+2*tt.coordinateSize)

			seed := make([]byte, params.SeedSize())
			for i := range seed {
				seed[i] = byte(0xff - i)
			}
			key, err := params.KeyFromSeed(seed)
			require.NoError(t, err)
			assert.Equal(t, params.Curve, key.Curve)
			again, err := params.KeyFromSeed(seed)
			require.NoError(t, err)
			assert.True(t, key.Equal(again))

			// All-zero seed reduces to scalar 1, exercising maximum leading-zero padding on P-521
			zeroSeedKey, err := params.KeyFromSeed(make([]byte, params.SeedSize()))
			require.NoError(t, err)
			assert.Equal(t, params.Curve, zeroSeedKey.Curve)

			_, err = params.KeyFromSeed(seed[1:])
			require.ErrorContains(t, err, "at least")

			byCurve, ok := ecdsaParametersForJWKCurve(tt.jwkCurve)
			require.True(t, ok)
			assert.Equal(t, tt.algorithm, byCurve.Algorithm)
		})
	}

	for _, alg := range []string{"es256", "ES521", SigningAlgEd25519, SigningAlgMLDSA44, "RS256"} {
		_, ok := ECDSAParameters(alg)
		assert.False(t, ok, alg)
		assert.False(t, IsECDSASigningAlgorithm(alg), alg)
	}

	_, ok := ecdsaParametersForJWKCurve("P-192")
	assert.False(t, ok)
}
