//go:build unit

package devicekeys

// This file is only for tests and is only built with the "unit" tag

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	softwareHandlesPrefix = "revaulter/v2/software-device-keys\nv=1\n"

	p256ScalarSize      = 32
	mldsa65SeedSize     = 32
	softwareHandlesSize = len(softwareHandlesPrefix) + 2*p256ScalarSize + mldsa65SeedSize + mlkem.SeedSize
)

// SoftwareKeys is a device credential whose private keys are held in memory
// It's only for tests
type SoftwareKeys struct {
	signP256    *ecdsa.PrivateKey
	kaP256      *ecdh.PrivateKey
	signMldsa65 *mldsa.PrivateKey
	kem         *mlkem.DecapsulationKey768
	public      protocolv2.DevicePublicKeys
}

// GenerateSoftwareKeys creates the four keys of a new device credential in memory
func GenerateSoftwareKeys() (*SoftwareKeys, error) {
	signP256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the P-256 signing key: %w", err)
	}
	kaP256, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the P-256 key-agreement key: %w", err)
	}
	signMldsa65, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ML-DSA-65 key: %w", err)
	}
	kem, err := mlkem.GenerateKey768()
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ML-KEM-768 key: %w", err)
	}

	return newSoftwareKeys(signP256, kaP256, signMldsa65, kem)
}

// LoadSoftwareKeys loads software keys from their handles
func LoadSoftwareKeys(handles []byte) (*SoftwareKeys, error) {
	rest, ok := bytes.CutPrefix(handles, []byte(softwareHandlesPrefix))
	if !ok || len(handles) != softwareHandlesSize {
		return nil, errors.New("invalid software device key handles")
	}

	signScalar, rest := rest[:p256ScalarSize], rest[p256ScalarSize:]
	kaScalar, rest := rest[:p256ScalarSize], rest[p256ScalarSize:]
	mldsaSeed, mlkemSeed := rest[:mldsa65SeedSize], rest[mldsa65SeedSize:]

	signP256, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), signScalar)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 signing key: %w", err)
	}

	kaP256, err := ecdh.P256().NewPrivateKey(kaScalar)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 key-agreement key: %w", err)
	}

	signMldsa65, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mldsaSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-DSA-65 key: %w", err)
	}

	kem, err := mlkem.NewDecapsulationKey768(mlkemSeed)
	if err != nil {
		return nil, fmt.Errorf("invalid ML-KEM-768 key: %w", err)
	}

	return newSoftwareKeys(signP256, kaP256, signMldsa65, kem)
}

func newSoftwareKeys(signP256 *ecdsa.PrivateKey, kaP256 *ecdh.PrivateKey, signMldsa65 *mldsa.PrivateKey, kem *mlkem.DecapsulationKey768) (*SoftwareKeys, error) {
	signP256Pub, err := signP256.PublicKey.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the P-256 signing key: %w", err)
	}

	return &SoftwareKeys{
		signP256:    signP256,
		kaP256:      kaP256,
		signMldsa65: signMldsa65,
		kem:         kem,
		public: protocolv2.DevicePublicKeys{
			SignP256:    base64.RawURLEncoding.EncodeToString(signP256Pub),
			KaP256:      base64.RawURLEncoding.EncodeToString(kaP256.PublicKey().Bytes()),
			SignMldsa65: base64.RawURLEncoding.EncodeToString(signMldsa65.PublicKey().Bytes()),
			KemMlkem768: base64.RawURLEncoding.EncodeToString(kem.EncapsulationKey().Bytes()),
		},
	}, nil
}

// Handles returns the private keys, encoded as the handles LoadSoftwareKeys takes
func (k *SoftwareKeys) Handles() ([]byte, error) {
	signScalar, err := k.signP256.Bytes()
	if err != nil {
		return nil, fmt.Errorf("failed to encode the P-256 signing key: %w", err)
	}
	defer clear(signScalar)

	kaScalar := k.kaP256.Bytes()
	defer clear(kaScalar)

	mldsaSeed := k.signMldsa65.Bytes()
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

func (k *SoftwareKeys) SignP256(message []byte) ([]byte, error) {
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, k.signP256, digest[:])
	if err != nil {
		return nil, fmt.Errorf("P-256 signing failed: %w", err)
	}

	sig := make([]byte, protocolv2.P256SignatureSize)
	r.FillBytes(sig[:p256ScalarSize])
	s.FillBytes(sig[p256ScalarSize:])
	return sig, nil
}

func (k *SoftwareKeys) SignMLDSA65(message []byte) ([]byte, error) {
	sig, err := k.signMldsa65.Sign(rand.Reader, message, nil)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65 signing failed: %w", err)
	}

	return sig, nil
}

func (k *SoftwareKeys) ECDH(ephemeralPublicKey []byte) ([]byte, error) {
	peer, err := ecdh.P256().NewPublicKey(ephemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid P-256 public key: %w", err)
	}

	return k.kaP256.ECDH(peer)
}

func (k *SoftwareKeys) Decapsulate(mlkemCiphertext []byte) ([]byte, error) {
	return k.kem.Decapsulate(mlkemCiphertext)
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
