// Package mlkem768p256 implements the MLKEM768-P256 hybrid KEM, as specified in draft-ietf-hpke-pq and draft-irtf-cfrg-hybrid-kems
// It is X-Wing with P-256 in place of X25519, for devices that do not support X25519 keys in hardware security modules
// The standard library implements MLKEM768-P256 in crypto/hpke, but only exposes it as part of HPKE, so this package builds the KEM from crypto/mlkem, crypto/ecdh, and crypto/sha3
package mlkem768p256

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
	// SeedSize is the byte length of an MLKEM768-P256 private key seed
	SeedSize = 32
	// P256PointSize is the size of an uncompressed P-256 point, the encoding used in public keys and ciphertexts
	P256PointSize = 65
	// PublicKeySize is the encoded public key size (ML-KEM-768 key || P-256 key)
	PublicKeySize = mlkem.EncapsulationKeySize768 + P256PointSize // 1249
	// CiphertextSize is the ciphertext size (ML-KEM-768 ciphertext || ephemeral P-256 key)
	CiphertextSize   = mlkem.CiphertextSize768 + P256PointSize // 1153
	SharedSecretSize = 32

	p256ScalarSize = 32
)

// label is the MLKEM768-P256 combiner domain separator
const label = "MLKEM768-P256"

// PrivateKey is an MLKEM768-P256 decapsulation key
type PrivateKey struct {
	// seed is nil for keys made from component keys
	seed  []byte
	mlkem crypto.Decapsulator
	p     ecdh.KeyExchanger
	pub   *PublicKey
}

// PublicKey is an MLKEM768-P256 encapsulation key
type PublicKey struct {
	mlkem *mlkem.EncapsulationKey768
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
		return nil, fmt.Errorf("invalid MLKEM768-P256 seed size %d, expected %d", len(seed), SeedSize)
	}

	// The seed is expanded with SHAKE256 into the 64-byte ML-KEM-768 seed (d || z), then into 32-byte candidates for the P-256 scalar
	// Rejection sampling takes the first valid scalar, which is almost always the first candidate
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)

	mlkemSeed := make([]byte, mlkem.SeedSize)
	defer clear(mlkemSeed)
	_, _ = h.Read(mlkemSeed)
	dk, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-KEM-768 key: %w", err)
	}

	candidate := make([]byte, p256ScalarSize)
	defer clear(candidate)
	var pPriv *ecdh.PrivateKey
	for {
		_, _ = h.Read(candidate)
		pPriv, err = ecdh.P256().NewPrivateKey(candidate)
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

// NewPrivateKeyFromKeys returns a private key from its component keys, which can be hardware keys, as in crypto/hpke's NewHybridPrivateKey
// The key has no seed, so Bytes returns nil
func NewPrivateKeyFromKeys(mlkemKey crypto.Decapsulator, p256Key ecdh.KeyExchanger) (*PrivateKey, error) {
	if mlkemKey == nil || p256Key == nil {
		return nil, errors.New("both component keys are required")
	}

	if p256Key.Curve() != ecdh.P256() {
		return nil, errors.New("the classical key must be a P-256 key")
	}
	pPub := p256Key.PublicKey()
	if pPub == nil {
		return nil, errors.New("the P-256 key has no public key")
	}

	// Re-parse the encapsulation key to validate it whatever type implements the decapsulator
	encapsulator := mlkemKey.Encapsulator()
	if encapsulator == nil {
		return nil, errors.New("the ML-KEM-768 key has no encapsulation key")
	}
	ek, err := mlkem.NewEncapsulationKey768(encapsulator.Bytes())
	if err != nil {
		return nil, fmt.Errorf("the post-quantum key must be an ML-KEM-768 key: %w", err)
	}

	return &PrivateKey{
		mlkem: mlkemKey,
		p:     p256Key,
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
		return nil, fmt.Errorf("invalid MLKEM768-P256 ciphertext size %d, expected %d", len(ciphertext), CiphertextSize)
	}

	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctP := ciphertext[mlkem.CiphertextSize768:]

	ssM, err := k.mlkem.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}
	defer clear(ssM)

	if len(ssM) != SharedSecretSize {
		return nil, fmt.Errorf("invalid ML-KEM-768 shared secret size %d, expected %d", len(ssM), SharedSecretSize)
	}

	// crypto/ecdh rejects points off the curve, including the point at infinity
	peer, err := ecdh.P256().NewPublicKey(ctP)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 ciphertext: %w", err)
	}

	// The P-256 shared secret is the x-coordinate, which is also what CryptoKit returns
	ssP, err := k.p.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("P-256 ECDH failed: %w", err)
	}
	defer clear(ssP)

	if len(ssP) != p256ScalarSize {
		return nil, fmt.Errorf("invalid P-256 shared secret size %d, expected %d", len(ssP), p256ScalarSize)
	}

	return combine(ssM, ssP, ctP, k.pub.p.Bytes()), nil
}

// NewPublicKey parses an encoded public key, validating the ML-KEM-768 key and the P-256 point
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("invalid MLKEM768-P256 public key size %d, expected %d", len(b), PublicKeySize)
	}

	ek, err := mlkem.NewEncapsulationKey768(b[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	pPub, err := ecdh.P256().NewPublicKey(b[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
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
	ek, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate P-256 key: %w", err)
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
		return nil, nil, fmt.Errorf("P-256 ECDH failed: %w", err)
	}
	defer clear(ssP)

	ssM, ctM := encapsulateMlkem()
	defer clear(ssM)

	ciphertext = make([]byte, 0, CiphertextSize)
	ciphertext = append(ciphertext, ctM...)
	ciphertext = append(ciphertext, ctP...)

	return combine(ssM, ssP, ctP, pk.p.Bytes()), ciphertext, nil
}

// combine is the MLKEM768-P256 combiner: SHA3-256(ss_M || ss_P || ct_P || pk_P || label)
func combine(ssM, ssP, ctP, pkP []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssM)
	_, _ = h.Write(ssP)
	_, _ = h.Write(ctP)
	_, _ = h.Write(pkP)
	_, _ = h.Write([]byte(label))
	return h.Sum(nil)
}
