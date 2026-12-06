package protocolv2

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"fmt"
	"math/big"

	// Link the hash functions that ECDSAParams.Hash names, so that crypto.Hash.New works for them
	_ "crypto/sha256"
	_ "crypto/sha512"
)

// ECDSAParams describes the curve and hash of an ECDSA signing algorithm
type ECDSAParams struct {
	// Algorithm is the canonical JWA identifier, such as "ES256"
	Algorithm string
	// Curve is the elliptic.Curve representation used by crypto/ecdsa
	Curve elliptic.Curve
	// JWKCurve is the curve's name in the "crv" member of a JWK
	JWKCurve string
	// SSHCurve is the curve's name in OpenSSH key types, such as "nistp256" in "ecdsa-sha2-nistp256"
	SSHCurve string
	// Hash is the hash function of the digest that's signed
	Hash crypto.Hash
	// CoordinateSize is the size of a coordinate and of a private scalar, in bytes
	CoordinateSize int
}

// SignatureSize returns the size of a raw r||s (IEEE P1363) signature, in bytes
func (p ECDSAParams) SignatureSize() int {
	return 2 * p.CoordinateSize
}

// SeedSize returns the HKDF output length in bytes for deriving a private scalar (48 for P-256, 72 for P-384, 99 for P-521)
// Using 1.5x CoordinateSize keeps modular bias negligible when reducing mod (n - 1) per FIPS 186-5 A.2.1 and matches @noble/curves getMinHashLength
func (p ECDSAParams) SeedSize() int {
	return p.CoordinateSize + (p.CoordinateSize+1)/2
}

// KeyFromSeed maps a seed of at least SeedSize bytes to a private key with scalar (seed mod (n-1)) + 1 in [1, n-1]
// Matches @noble/curves mapHashToField so Go and the web client derive identical keys
func (p ECDSAParams) KeyFromSeed(seed []byte) (*ecdsa.PrivateKey, error) {
	if len(seed) < p.SeedSize() {
		return nil, fmt.Errorf("the seed for an %s key must be at least %d bytes", p.Algorithm, p.SeedSize())
	}

	n := p.Curve.Params().N
	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	scalar := new(big.Int).SetBytes(seed)
	defer clear(scalar.Bits())
	scalar.Mod(scalar, nMinusOne)
	scalar.Add(scalar, big.NewInt(1))

	scalarBytes := scalar.FillBytes(make([]byte, p.CoordinateSize))
	defer clear(scalarBytes)

	key, err := ecdsa.ParseRawPrivateKey(p.Curve, scalarBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create the %s key: %w", p.Algorithm, err)
	}

	return key, nil
}

// ECDSAParameters returns the curve and hash of a canonical ECDSA signing algorithm
func ECDSAParameters(algorithm string) (ECDSAParams, bool) {
	switch algorithm {
	case SigningAlgES256:
		return ECDSAParams{
			Algorithm:      SigningAlgES256,
			Curve:          elliptic.P256(),
			JWKCurve:       "P-256",
			SSHCurve:       "nistp256",
			Hash:           crypto.SHA256,
			CoordinateSize: 32,
		}, true
	case SigningAlgES384:
		return ECDSAParams{
			Algorithm:      SigningAlgES384,
			Curve:          elliptic.P384(),
			JWKCurve:       "P-384",
			SSHCurve:       "nistp384",
			Hash:           crypto.SHA384,
			CoordinateSize: 48,
		}, true
	case SigningAlgES512:
		// P-521 coordinates are 521 bits, which round up to 66 bytes
		return ECDSAParams{
			Algorithm:      SigningAlgES512,
			Curve:          elliptic.P521(),
			JWKCurve:       "P-521",
			SSHCurve:       "nistp521",
			Hash:           crypto.SHA512,
			CoordinateSize: 66,
		}, true
	default:
		return ECDSAParams{}, false
	}
}

// ecdsaParametersForJWKCurve returns the ECDSA parameters for a JWK "crv" value
// JWA pairs each supported curve with a single signing algorithm
func ecdsaParametersForJWKCurve(crv string) (ECDSAParams, bool) {
	switch crv {
	case "P-256":
		return ECDSAParameters(SigningAlgES256)
	case "P-384":
		return ECDSAParameters(SigningAlgES384)
	case "P-521":
		return ECDSAParameters(SigningAlgES512)
	default:
		return ECDSAParams{}, false
	}
}

// IsECDSASigningAlgorithm reports whether a canonical signing algorithm is one of the ECDSA algorithms
func IsECDSASigningAlgorithm(algorithm string) bool {
	_, ok := ECDSAParameters(algorithm)
	return ok
}
