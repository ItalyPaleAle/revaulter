//go:build unit || e2e

package devicekeys

// This file is only for tests and is only built with the "unit" tag, or the "e2e" tag for the helper apps the E2E tests run

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	softwareHandlesPrefix = "revaulter/v2/software-device-keys\nv=1\n"

	p384ScalarSize      = 48
	mldsa87SeedSize     = 32
	softwareHandlesSize = len(softwareHandlesPrefix) + 2*p384ScalarSize + mldsa87SeedSize + mlkem.SeedSize
)

// SoftwareKeys is a device credential whose private keys are held in memory
// It's only for tests
type SoftwareKeys struct {
	signEs384   *ecdsa.PrivateKey
	kaP384      *ecdh.PrivateKey
	signMldsa87 *mldsa.PrivateKey
	kem         *mlkem.DecapsulationKey1024
	public      protocolv2.DevicePublicKeys
}

// GenerateSoftwareKeys creates the four keys of a new device credential in memory
func GenerateSoftwareKeys() (*SoftwareKeys, error) {
	signEs384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the P-384 signing key: %w", err)
	}
	kaP384, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the P-384 key-agreement key: %w", err)
	}
	signMldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ML-DSA-87 key: %w", err)
	}
	kem, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ML-KEM-1024 key: %w", err)
	}

	return newSoftwareKeys(signEs384, kaP384, signMldsa87, kem)
}

// LoadSoftwareKeys loads software keys from their handles
func LoadSoftwareKeys(handles []byte) (*SoftwareKeys, error) {
	rest, ok := bytes.CutPrefix(handles, []byte(softwareHandlesPrefix))
	if !ok || len(handles) != softwareHandlesSize {
		return nil, errors.New("invalid software device key handles")
	}

	signScalar, rest := rest[:p384ScalarSize], rest[p384ScalarSize:]
	kaScalar, rest := rest[:p384ScalarSize], rest[p384ScalarSize:]
	mldsaSeed, mlkemSeed := rest[:mldsa87SeedSize], rest[mldsa87SeedSize:]

	signEs384, err := ecdsa.ParseRawPrivateKey(elliptic.P384(), signScalar)
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 signing key: %w", err)
	}

	kaP384, err := ecdh.P384().NewPrivateKey(kaScalar)
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 key-agreement key: %w", err)
	}

	signMldsa87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), mldsaSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-87 key: %w", err)
	}

	kem, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-1024 key: %w", err)
	}

	return newSoftwareKeys(signEs384, kaP384, signMldsa87, kem)
}

func newSoftwareKeys(signEs384 *ecdsa.PrivateKey, kaP384 *ecdh.PrivateKey, signMldsa87 *mldsa.PrivateKey, kem *mlkem.DecapsulationKey1024) (*SoftwareKeys, error) {
	signEs384Pub, err := signEs384.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the P-384 signing key: %w", err)
	}

	return &SoftwareKeys{
		signEs384:   signEs384,
		kaP384:      kaP384,
		signMldsa87: signMldsa87,
		kem:         kem,
		public: protocolv2.DevicePublicKeys{
			SignEs384:    base64.RawURLEncoding.EncodeToString(signEs384Pub),
			KaP384:       base64.RawURLEncoding.EncodeToString(kaP384.PublicKey().Bytes()),
			SignMldsa87:  base64.RawURLEncoding.EncodeToString(signMldsa87.PublicKey().Bytes()),
			KemMlkem1024: base64.RawURLEncoding.EncodeToString(kem.EncapsulationKey().Bytes()),
		},
	}, nil
}

// Handles returns the private keys, encoded as the handles LoadSoftwareKeys takes
func (k *SoftwareKeys) Handles() ([]byte, error) {
	signScalar, err := k.signEs384.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the P-384 signing key: %w", err)
	}
	defer clear(signScalar)

	kaScalar := k.kaP384.Bytes()
	defer clear(kaScalar)

	mldsaSeed := k.signMldsa87.Bytes()
	defer clear(mldsaSeed)

	mlkemSeed := k.kem.Bytes()
	defer clear(mlkemSeed)

	out := make([]byte, 0, softwareHandlesSize)
	out = append(out, softwareHandlesPrefix...)
	out = append(out, signScalar...)
	out = append(out, kaScalar...)
	out = append(out, mldsaSeed...)
	out = append(out, mlkemSeed...)
	return out, nil
}

func (k *SoftwareKeys) PublicKeys() (*protocolv2.DevicePublicKeys, error) {
	public := k.public
	return &public, nil
}

func (k *SoftwareKeys) SignES384(message []byte) ([]byte, error) {
	digest := sha512.Sum384(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.signEs384, digest[:])
	if err != nil {
		return nil, fmt.Errorf("ES384 signing failed: %w", err)
	}

	sig := make([]byte, protocolv2.ES384SignatureSize)
	r.FillBytes(sig[:p384ScalarSize])
	s.FillBytes(sig[p384ScalarSize:])
	return sig, nil
}

func (k *SoftwareKeys) SignMLDSA87(message []byte) ([]byte, error) {
	sig, err := k.signMldsa87.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-87 signing failed: %w", err)
	}

	return sig, nil
}

func (k *SoftwareKeys) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	peer, err := ecdh.P384().NewPublicKey(ephemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid P-384 public key: %w", err)
	}

	return k.kaP384.ECDH(peer)
}

func (k *SoftwareKeys) DecapsulateMLKEM1024(ciphertext []byte) ([]byte, error) {
	return k.kem.Decapsulate(ciphertext)
}

// SoftwareFactory implements KeyFactory
type SoftwareFactory struct{}

func (SoftwareFactory) Create() (DeviceKeys, []byte, error) {
	keys, err := GenerateSoftwareKeys()
	if err != nil {
		return nil, nil, err
	}

	handles, err := keys.Handles()
	if err != nil {
		return nil, nil, err
	}

	return keys, handles, nil
}

func (SoftwareFactory) Load(handles []byte) (DeviceKeys, error) {
	return LoadSoftwareKeys(handles)
}

func (SoftwareFactory) Delete(handles []byte) error {
	clear(handles)
	return nil
}
