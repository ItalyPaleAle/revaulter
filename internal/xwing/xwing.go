// Package xwing implements the X-Wing hybrid KEM (MLKEM768-X25519), as specified in draft-connolly-cfrg-xwing-kem and draft-ietf-hpke-pq
// The standard library implements X-Wing in crypto/hpke, but only exposes it as part of HPKE, so this package builds the KEM from crypto/mlkem, crypto/ecdh, and crypto/sha3
package xwing

import (
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	// SeedSize is the size of a private key, which is a seed that is expanded into the ML-KEM-768 and X25519 keys
	SeedSize = 32
	// PublicKeySize is the size of an encoded public key: the ML-KEM-768 encapsulation key followed by the X25519 public key
	PublicKeySize = mlkem.EncapsulationKeySize768 + x25519Size // 1216
	// CiphertextSize is the size of a ciphertext: the ML-KEM-768 ciphertext followed by the ephemeral X25519 public key
	CiphertextSize = mlkem.CiphertextSize768 + x25519Size // 1120
	// SharedSecretSize is the size of the shared secret
	SharedSecretSize = 32

	x25519Size = 32
)

// label is the domain separator the combiner appends, `\.//^\`
const label = `\./` + `/^\`

// PrivateKey is an X-Wing decapsulation key
type PrivateKey struct {
	seed  []byte
	mlkem *mlkem.DecapsulationKey768
	x     *ecdh.PrivateKey
	pub   *PublicKey
}

// PublicKey is an X-Wing encapsulation key
type PublicKey struct {
	mlkem *mlkem.EncapsulationKey768
	x     *ecdh.PublicKey
}

// GenerateKey generates a new random private key
func GenerateKey() (*PrivateKey, error) {
	seed := make([]byte, SeedSize)
	_, err := rand.Read(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to generate seed: %w", err)
	}

	return NewPrivateKey(seed)
}

// NewPrivateKey expands a 32-byte seed into a private key
func NewPrivateKey(seed []byte) (*PrivateKey, error) {
	if len(seed) != SeedSize {
		return nil, fmt.Errorf("invalid X-Wing seed size %d, expected %d", len(seed), SeedSize)
	}

	// The seed is expanded with SHAKE256 into the 64-byte ML-KEM-768 seed (d || z) and the 32-byte X25519 private key
	expanded := make([]byte, mlkem.SeedSize+x25519Size)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)
	_, _ = h.Read(expanded)

	dk, err := mlkem.NewDecapsulationKey768(expanded[:mlkem.SeedSize])
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-KEM-768 key: %w", err)
	}
	xPriv, err := ecdh.X25519().NewPrivateKey(expanded[mlkem.SeedSize:])
	if err != nil {
		return nil, fmt.Errorf("failed to create X25519 key: %w", err)
	}

	return &PrivateKey{
		seed:  append([]byte(nil), seed...),
		mlkem: dk,
		x:     xPriv,
		pub: &PublicKey{
			mlkem: dk.EncapsulationKey(),
			x:     xPriv.PublicKey(),
		},
	}, nil
}

// Bytes returns the seed of the private key
func (k *PrivateKey) Bytes() []byte {
	return append([]byte(nil), k.seed...)
}

// PublicKey returns the public key that corresponds to the private key
func (k *PrivateKey) PublicKey() *PublicKey {
	return k.pub
}

// Decapsulate returns the shared secret encapsulated in the ciphertext
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if len(ciphertext) != CiphertextSize {
		return nil, fmt.Errorf("invalid X-Wing ciphertext size %d, expected %d", len(ciphertext), CiphertextSize)
	}

	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctX := ciphertext[mlkem.CiphertextSize768:]

	ssM, err := k.mlkem.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}

	peer, err := ecdh.X25519().NewPublicKey(ctX)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 ciphertext: %w", err)
	}

	// crypto/ecdh returns an error when the result is all zeros, which rejects low-order points
	ssX, err := k.x.ECDH(peer)
	if err != nil {
		return nil, fmt.Errorf("X25519 failed: %w", err)
	}

	return combine(ssM, ssX, ctX, k.pub.x.Bytes()), nil
}

// NewPublicKey parses an encoded public key
// It checks the ML-KEM-768 encapsulation key as required by FIPS 203
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("invalid X-Wing public key size %d, expected %d", len(b), PublicKeySize)
	}

	ek, err := mlkem.NewEncapsulationKey768(b[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	xPub, err := ecdh.X25519().NewPublicKey(b[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}

	return &PublicKey{
		mlkem: ek,
		x:     xPub,
	}, nil
}

// Bytes returns the encoded public key
func (pk *PublicKey) Bytes() []byte {
	out := make([]byte, 0, PublicKeySize)
	out = append(out, pk.mlkem.Bytes()...)
	out = append(out, pk.x.Bytes()...)
	return out
}

// Encapsulate generates a shared secret and returns it with the ciphertext that encapsulates it to the public key
func (pk *PublicKey) Encapsulate() (sharedSecret []byte, ciphertext []byte, err error) {
	ek, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate X25519 key: %w", err)
	}

	return pk.encapsulate(ek, func() ([]byte, []byte) {
		return pk.mlkem.Encapsulate()
	})
}

// encapsulate completes an encapsulation with the given ephemeral X25519 key and ML-KEM-768 encapsulation
// Tests pass derandomized values to check known answers
func (pk *PublicKey) encapsulate(ek *ecdh.PrivateKey, encapsulateMlkem func() (ss []byte, ct []byte)) (sharedSecret []byte, ciphertext []byte, err error) {
	ctX := ek.PublicKey().Bytes()
	ssX, err := ek.ECDH(pk.x)
	if err != nil {
		return nil, nil, errors.New("X25519 failed: the public key may be a low-order point")
	}

	ssM, ctM := encapsulateMlkem()

	ciphertext = make([]byte, 0, CiphertextSize)
	ciphertext = append(ciphertext, ctM...)
	ciphertext = append(ciphertext, ctX...)

	return combine(ssM, ssX, ctX, pk.x.Bytes()), ciphertext, nil
}

// combine is the X-Wing combiner: SHA3-256(ss_M || ss_X || ct_X || pk_X || label)
func combine(ssM, ssX, ctX, pkX []byte) []byte {
	h := sha3.New256()
	_, _ = h.Write(ssM)
	_, _ = h.Write(ssX)
	_, _ = h.Write(ctX)
	_, _ = h.Write(pkX)
	_, _ = h.Write([]byte(label))
	return h.Sum(nil)
}
