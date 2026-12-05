package protocolv2

import (
	"crypto/mldsa"
	"crypto/sha3"
	"errors"
	"fmt"
)

// MLDSAMuSize is the size of μ (in bytes)
// μ is the message representative from FIPS 204, which is the value of every ML-DSA sign request
// The requester computes it from the public key and the message, so the message never leaves the requester's machine and can be of any size
// Signing μ gives the same signature as signing the message with pure ML-DSA and an empty context, so verifiers need nothing special
const MLDSAMuSize = 64

// mldsaTrSize is the size of tr, the hash of the public key that μ starts from, in bytes
const mldsaTrSize = 64

// MLDSAParameters returns the ML-DSA parameter set of a canonical ML-DSA signing algorithm
func MLDSAParameters(algorithm string) (mldsa.Parameters, bool) {
	switch algorithm {
	case SigningAlgMLDSA44:
		return mldsa.MLDSA44(), true
	case SigningAlgMLDSA65:
		return mldsa.MLDSA65(), true
	case SigningAlgMLDSA87:
		return mldsa.MLDSA87(), true
	default:
		return mldsa.Parameters{}, false
	}
}

// IsMLDSASigningAlgorithm reports whether a canonical signing algorithm is one of the ML-DSA parameter sets
func IsMLDSASigningAlgorithm(algorithm string) bool {
	_, ok := MLDSAParameters(algorithm)
	return ok
}

// SigningSignatureSize returns the size of the signatures a canonical signing algorithm produces, in bytes
func SigningSignatureSize(algorithm string) (int, error) {
	switch algorithm {
	case SigningAlgES256, SigningAlgEd25519, SigningAlgEd25519ph:
		return SigningKeySignatureSize, nil
	}

	params, ok := MLDSAParameters(algorithm)
	if !ok {
		return 0, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	return params.SignatureSize(), nil
}

// MLDSAMuHasher computes μ for pure ML-DSA with an empty context, reading the message as a stream
// μ = SHAKE256(tr || 0x00 || 0x00 || message, 64), where tr = SHAKE256(publicKey, 64), as in FIPS 204 Algorithms 2 and 7
type MLDSAMuHasher struct {
	shake *sha3.SHAKE
	done  bool
}

// NewMLDSAMuHasher returns a hasher that computes μ for messages signed by the key with this public key
func NewMLDSAMuHasher(publicKey *mldsa.PublicKey) (*MLDSAMuHasher, error) {
	if publicKey == nil {
		return nil, errors.New("the ML-DSA public key is missing")
	}

	shake := sha3.NewSHAKE256()
	_, _ = shake.Write(sha3.SumSHAKE256(publicKey.Bytes(), mldsaTrSize))

	// For pure ML-DSA, the message is prefixed with a zero byte and the length of the context, which is empty
	_, _ = shake.Write([]byte{0, 0})

	return &MLDSAMuHasher{shake: shake}, nil
}

// Write adds bytes of the message
// It returns an error only if called after Sum
func (h *MLDSAMuHasher) Write(p []byte) (int, error) {
	if h.done {
		return 0, errors.New("μ was already computed")
	}

	return h.shake.Write(p)
}

// Sum returns μ for the message written so far
// It can be called only once
func (h *MLDSAMuHasher) Sum() ([]byte, error) {
	if h.done {
		return nil, errors.New("μ was already computed")
	}
	h.done = true

	mu := make([]byte, MLDSAMuSize)
	_, err := h.shake.Read(mu)
	if err != nil {
		return nil, fmt.Errorf("failed to compute μ: %w", err)
	}

	return mu, nil
}

// MLDSAMu returns μ for a message held in memory
func MLDSAMu(publicKey *mldsa.PublicKey, message []byte) ([]byte, error) {
	h, err := NewMLDSAMuHasher(publicKey)
	if err != nil {
		return nil, err
	}

	_, err = h.Write(message)
	if err != nil {
		return nil, err
	}

	return h.Sum()
}
