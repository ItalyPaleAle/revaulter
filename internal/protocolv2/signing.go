package protocolv2

import (
	"crypto"
	"crypto/ed25519"
	"fmt"
)

// SigningSignatureSize returns the size of the signatures a canonical signing algorithm produces, in bytes
func SigningSignatureSize(algorithm string) (int, error) {
	switch algorithm {
	case SigningAlgEd25519, SigningAlgEd25519ph:
		return ed25519.SignatureSize, nil
	}

	ecParams, ok := ECDSAParameters(algorithm)
	if ok {
		return ecParams.SignatureSize(), nil
	}

	mlParams, ok := MLDSAParameters(algorithm)
	if ok {
		return mlParams.SignatureSize(), nil
	}

	return 0, fmt.Errorf("unsupported signing algorithm %q", algorithm)
}

// SigningDigestHash returns the hash function of the digest that a canonical signing algorithm signs
// It reports false for the algorithms that sign the message itself (Ed25519) or μ (ML-DSA), and for unsupported ones
func SigningDigestHash(algorithm string) (crypto.Hash, bool) {
	if algorithm == SigningAlgEd25519ph {
		return crypto.SHA512, true
	}

	params, ok := ECDSAParameters(algorithm)
	if !ok {
		return 0, false
	}

	return params.Hash, true
}
