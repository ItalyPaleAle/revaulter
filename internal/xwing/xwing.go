// Package xwing implements the X-Wing hybrid KEM (MLKEM768-X25519), as specified in draft-connolly-cfrg-xwing-kem and draft-ietf-hpke-pq
// The standard library implements X-Wing in crypto/hpke, but only exposes it as part of HPKE, so this package builds the KEM from crypto/mlkem, crypto/ecdh, and crypto/sha3
package xwing

import (
	"crypto/ecdh"
	"crypto/fips140"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"errors"
	"fmt"
)

const (
	// SeedSize is the byte length of an X-Wing private key seed
	SeedSize = 32
	// PublicKeySize is the encoded public key size (ML-KEM-768 key || X25519 key)
	PublicKeySize = mlkem.EncapsulationKeySize768 + x25519Size // 1216
	// CiphertextSize is the ciphertext size (ML-KEM-768 ciphertext || ephemeral X25519 key)
	CiphertextSize   = mlkem.CiphertextSize768 + x25519Size // 1120
	SharedSecretSize = 32

	x25519Size = 32
)

// label is the X-Wing combiner domain separator
const label = `\./` + `/^\`

// lowOrderCheckKey is an arbitrary X25519 scalar used to reject low-order public keys via ECDH
var lowOrderCheckKey = [x25519Size]byte{1}

var errUninitialized = errors.New("the X-Wing key is not initialized")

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

// FIPS 140-3 doesn't approve X25519, but SP 800-56Cr2 allows combining it with an approved algorithm such as ML-KEM
// Like crypto/hpke, every X25519 operation is wrapped in fips140.WithoutEnforcement, so the package works with GODEBUG=fips140=only

func x25519NewPrivateKey(b []byte) (k *ecdh.PrivateKey, err error) {
	fips140.WithoutEnforcement(func() {
		k, err = ecdh.X25519().NewPrivateKey(b)
	})
	return k, err
}

func x25519NewPublicKey(b []byte) (k *ecdh.PublicKey, err error) {
	fips140.WithoutEnforcement(func() {
		k, err = ecdh.X25519().NewPublicKey(b)
	})
	return k, err
}

func x25519GenerateKey() (k *ecdh.PrivateKey, err error) {
	fips140.WithoutEnforcement(func() {
		k, err = ecdh.X25519().GenerateKey(rand.Reader)
	})
	return k, err
}

func x25519ECDH(priv *ecdh.PrivateKey, pub *ecdh.PublicKey) (ss []byte, err error) {
	fips140.WithoutEnforcement(func() {
		ss, err = priv.ECDH(pub)
	})
	return ss, err
}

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
	defer clear(expanded)
	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)
	_, _ = h.Read(expanded)

	dk, err := mlkem.NewDecapsulationKey768(expanded[:mlkem.SeedSize])
	if err != nil {
		return nil, fmt.Errorf("failed to create ML-KEM-768 key: %w", err)
	}
	xPriv, err := x25519NewPrivateKey(expanded[mlkem.SeedSize:])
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
	if k == nil {
		return nil
	}

	return append([]byte(nil), k.seed...)
}

func (k *PrivateKey) PublicKey() *PublicKey {
	if k == nil {
		return nil
	}

	return k.pub
}

// Decapsulate returns the shared secret encapsulated in the ciphertext
func (k *PrivateKey) Decapsulate(ciphertext []byte) ([]byte, error) {
	if k == nil || k.mlkem == nil || k.x == nil || !k.pub.initialized() {
		return nil, errUninitialized
	}

	if len(ciphertext) != CiphertextSize {
		return nil, fmt.Errorf("invalid X-Wing ciphertext size %d, expected %d", len(ciphertext), CiphertextSize)
	}

	ctM := ciphertext[:mlkem.CiphertextSize768]
	ctX := ciphertext[mlkem.CiphertextSize768:]

	ssM, err := k.mlkem.Decapsulate(ctM)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM-768 decapsulation failed: %w", err)
	}

	peer, err := x25519NewPublicKey(ctX)
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 ciphertext: %w", err)
	}

	// Reject low-order ct_X (matching crypto/hpke and @noble/post-quantum), which depends only on public ct_X
	ssX, err := x25519ECDH(k.x, peer)
	if err != nil {
		return nil, fmt.Errorf("X25519 failed: %w", err)
	}

	return combine(ssM, ssX, ctX, k.pub.x.Bytes()), nil
}

// NewPublicKey parses an encoded public key, validating the ML-KEM-768 key and rejecting low-order X25519 points
func NewPublicKey(b []byte) (*PublicKey, error) {
	if len(b) != PublicKeySize {
		return nil, fmt.Errorf("invalid X-Wing public key size %d, expected %d", len(b), PublicKeySize)
	}

	ek, err := mlkem.NewEncapsulationKey768(b[:mlkem.EncapsulationKeySize768])
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 public key: %w", err)
	}
	xPub, err := x25519NewPublicKey(b[mlkem.EncapsulationKeySize768:])
	if err != nil {
		return nil, fmt.Errorf("invalid X25519 public key: %w", err)
	}

	// NewPublicKey on X25519 only checks length, so run a trial ECDH to reject low-order points
	checker, err := x25519NewPrivateKey(lowOrderCheckKey[:])
	if err != nil {
		return nil, fmt.Errorf("failed to create X25519 key: %w", err)
	}

	_, err = x25519ECDH(checker, xPub)
	if err != nil {
		return nil, errors.New("invalid X25519 public key: it's a low-order point")
	}

	return &PublicKey{
		mlkem: ek,
		x:     xPub,
	}, nil
}

func (pk *PublicKey) initialized() bool {
	return pk != nil && pk.mlkem != nil && pk.x != nil
}

// Bytes returns the encoded public key, or nil if uninitialized
func (pk *PublicKey) Bytes() []byte {
	if !pk.initialized() {
		return nil
	}

	out := make([]byte, 0, PublicKeySize)
	out = append(out, pk.mlkem.Bytes()...)
	out = append(out, pk.x.Bytes()...)
	return out
}

// Encapsulate generates a shared secret and its ciphertext for pk
func (pk *PublicKey) Encapsulate() (sharedSecret []byte, ciphertext []byte, err error) {
	if !pk.initialized() {
		return nil, nil, errUninitialized
	}

	ek, err := x25519GenerateKey()
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate X25519 key: %w", err)
	}

	return pk.encapsulate(ek, func() ([]byte, []byte) {
		return pk.mlkem.Encapsulate()
	})
}

// encapsulate accepts injected randomness so tests can run known-answer vectors
func (pk *PublicKey) encapsulate(ek *ecdh.PrivateKey, encapsulateMlkem func() (ss []byte, ct []byte)) (sharedSecret []byte, ciphertext []byte, err error) {
	ctX := ek.PublicKey().Bytes()

	// NewPublicKey rejects low-order points already, so this only fails for keys built some other way
	ssX, err := x25519ECDH(ek, pk.x)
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
