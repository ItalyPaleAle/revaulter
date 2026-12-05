// Package mlkem1024p384 implements the MLKEM1024-P384 hybrid KEM, as specified in draft-ietf-hpke-pq and draft-irtf-cfrg-hybrid-kems
// The standard library implements MLKEM1024-P384 in crypto/hpke, but only exposes it as part of HPKE, so this package builds the KEM from crypto/mlkem, crypto/ecdh, and crypto/sha3
package mlkem1024p384

import (
	"crypto"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	// SeedSize is the byte length of an MLKEM1024-P384 private key seed
	SeedSize = 32
	// P384PointSize is the size of an uncompressed P-384 point, the encoding used in public keys and ciphertexts
	P384PointSize = 97
	// PublicKeySize is the encoded public key size (ML-KEM-1024 key || P-384 key)
	PublicKeySize = mlkem.EncapsulationKeySize1024 + P384PointSize // 1665
	// CiphertextSize is the ciphertext size (ML-KEM-1024 ciphertext || ephemeral P-384 key)
	CiphertextSize   = mlkem.CiphertextSize1024 + P384PointSize // 1665
	SharedSecretSize = 32

	p384ScalarSize = 48
)

// label is the MLKEM1024-P384 combiner domain separator
const label = "MLKEM1024-P384"

// PrivateKey is an MLKEM1024-P384 decapsulation key
type PrivateKey struct {
	// seed is nil for keys made from component keys
	seed  []byte
	mlkem crypto.Decapsulator
	p     ecdh.KeyExchanger
	pub   *PublicKey
}

// PublicKey is an MLKEM1024-P384 encapsulation key
type PublicKey struct {
	mlkem *mlkem.EncapsulationKey1024
	p     *ecdh.PublicKey
}

func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, SeedSize)
	defer clear(seed)
	_, err := rand.Read(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to generate seed: %w", err)
	}

	return NewPrivateKey(seed)
}

// NewPrivateKey expands a 32-byte seed into a private key
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("invalid MLKEM1024-P384 seed size %d, expected %d", len(seed), SeedSize)
	}

	// The seed is expanded with SHAKE256 into the 64-byte ML-KEM-1024 seed (d || z), then into 48-byte candidates for the P-384 scalar
	// Rejection sampling takes the first valid scalar, which is almost always the first candidate
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)

	mlkemSeed := make([]byte, mlkem.SeedSize)
	defer clear(mlkemSeed)
	_, _ = h.Read(mlkemSeed)
	dk, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-KEM-1024 key: %w", err)
	}

	candidate := make([]byte, p384ScalarSize)
	defer clear(candidate)
	var pPriv *ecdh.PrivateKey
	for {
		_, _ = h.Read(candidate)
		pPriv, err = ecdh.P384().NewPrivateKey(candidate)
		if err == nil {
			break
		}
	}

	return &PrivateKey{
		seed:  append([]byte(nil), seed...),
		mlkem: dk,
		p:     pPriv,
		pub: &PublicKey{
			mlkem: dk.EncapsulationKey(),
			p:     pPriv.PublicKey(),
		},
	}, nil
}

// NewPrivateKeyFromKeys returns a private key from its component keys, which can be platform-managed keys, as in crypto/hpke's NewHybridPrivateKey
// The key has no seed, so Bytes returns nil
func NewPrivateKeyFromKeys(mlkemKey crypto.Decapsulator, p384Key ecdh.KeyExchanger) (*PrivateKey, error) {
	if mlkemKey == nil || p384Key == nil {
		return nil, errors.New("both component keys are required")
	}

	if p384Key.Curve() != ecdh.P384() {
		return nil, errors.New("the classical key must be a P-384 key")
	}
	pPub := p384Key.PublicKey()
	if pPub == nil {
		return nil, errors.New("the P-384 key has no public key")
	}

	// Re-parse the encapsulation key to validate it whatever type implements the decapsulator
	encapsulator := mlkemKey.Encapsulator()
	if encapsulator == nil {
		return nil, errors.New("the ML-KEM-1024 key has no encapsulation key")
	}
	ek, err := mlkem.NewEncapsulationKey1024(encapsulator.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the post-quantum key must be an ML-KEM-1024 key: %w", err)
	}

	return &PrivateKey{
		mlkem: mlkemKey,
		p:     p384Key,
		pub: &PublicKey{
			mlkem: ek,
			p:     pPub,
		},
	}, nil
}

// Bytes returns the private key seed, or nil for a key made from component keys
func (k *PrivateKey) Bytes() []byte {
	return append([]byte(nil), k.seed...)
}

func (k *PrivateKey) PublicKey() *PublicKey {
	return k.pub
}

// Decapsulate returns the shared secret encapsulated in the ciphertext
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != CiphertextSize {
		return nil, fmt.Errorf("invalid MLKEM1024-P384 ciphertext size %d, expected %d", len(ciphertext), CiphertextSize)
	}

	ctM := ciphertext[:mlkem.CiphertextSize1024]
	ctP := ciphertext[mlkem.CiphertextSize1024:]

	ssM, err := k.mlkem.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-1024 decapsulation failed: %w", err)
	}
	defer clear(ssM)

	if len(ssM) != SharedSecretSize {
		return nil, fmt.Errorf("invalid ML-KEM-1024 shared secret size %d, expected %d", len(ssM), SharedSecretSize)
	}

	// crypto/ecdh rejects points off the curve, including the point at infinity
	peer, err := ecdh.P384().NewPublicKey(ctP)
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 ciphertext: %w", err)
	}

	// The P-384 shared secret is the 48-byte x-coordinate, which is also what CryptoKit returns
	ssP, err := k.p.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("P-384 ECDH failed: %w", err)
	}
	defer clear(ssP)

	if len(ssP) != p384ScalarSize {
		return nil, fmt.Errorf("invalid P-384 shared secret size %d, expected %d", len(ssP), p384ScalarSize)
	}

	return combine(ssM, ssP, ctP, k.pub.p.Bytes()), nil
}

// NewPublicKey parses an encoded public key, validating the ML-KEM-1024 key and the P-384 point
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("invalid MLKEM1024-P384 public key size %d, expected %d", len(b), PublicKeySize)
	}

	ek, err := mlkem.NewEncapsulationKey1024(b[:mlkem.EncapsulationKeySize1024])
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 public key: %w", err)
	}
	pPub, err := ecdh.P384().NewPublicKey(b[mlkem.EncapsulationKeySize1024:])
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 public key: %w", err)
	}

	return &PublicKey{
		mlkem: ek,
		p:     pPub,
	}, nil
}

// Bytes returns the encoded public key
func (pk *PublicKey) Bytes() []byte {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, pk.mlkem.Bytes()...)
	out = append(out, pk.p.Bytes()...)
	return out
}

// Encapsulate generates a shared secret and its ciphertext for pk
func (pk *PublicKey) Encapsulate() (sharedSecret []byte, ciphertext []byte, err error) {
	ek, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate P-384 key: %w", err)
	}

	return pk.encapsulate(ek, func() ([]byte, []byte) {
		return pk.mlkem.Encapsulate()
	})
}

// encapsulate accepts injected randomness so tests can run known-answer vectors
func (pk *PublicKey) encapsulate(ek *ecdh.PrivateKey, encapsulateMlkem func() (ss []byte, ct []byte)) (sharedSecret []byte, ciphertext []byte, err error) {
	ctP := ek.PublicKey().Bytes()

	ssP, err := ek.ECDH(pk.p)
	if err != nil {
		return nil, nil, fmt.Errorf("P-384 ECDH failed: %w", err)
	}
	defer clear(ssP)

	ssM, ctM := encapsulateMlkem()
	defer clear(ssM)

	ciphertext = make([]byte, 0, CiphertextSize)
	ciphertext = append(ciphertext, ctM...)
	ciphertext = append(ciphertext, ctP...)

	return combine(ssM, ssP, ctP, pk.p.Bytes()), ciphertext, nil
}

// combine is the MLKEM1024-P384 combiner: SHA3-256(ss_M || ss_P || ct_P || pk_P || label)
func combine(ssM, ssP, ctP, pkP []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssM)
	_, _ = h.Write(ssP)
	_, _ = h.Write(ctP)
	_, _ = h.Write(pkP)
	_, _ = h.Write([]byte(label))
	return h.Sum(nil)
}
