// Package cryptocore implements the client-side cryptography of Revaulter as pure functions, with no I/O
// It mirrors the web client in client/web/src/lib, which is the reference implementation: every byte format here must match it
package cryptocore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hkdf"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/argon2"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	// PrimaryKeySize is the size of the user's primary key, the root of every derived key
	PrimaryKeySize = 32
	// SecretSize is the size of a credential's secret, a passkey's PRF output or a device's KEM-derived secret
	SecretSize = 32

	wrappingKeySize  = 32
	operationKeySize = 32
	argon2idKeySize  = 32
	argon2idSaltSize = 16

	// es256SeedSize is 384 bits, so reducing it modulo the P-256 order has negligible bias, as in FIPS 186-5 A.2.1
	es256SeedSize = 48
)

// Canonical names of the AEAD primitives, bound into the HKDF info of operation keys
// These are the names the web client's normalizeAeadAlgorithm returns, which differ from the JOSE names in protocolv2
const (
	aeadAES256GCM         = "aes-256-gcm"
	aeadChaCha20Poly1305  = "chacha20-poly1305"
	aeadXChaCha20Poly1305 = "xchacha20-poly1305"
)

// ErrPasswordRequired is returned when an envelope needs a password and none was given
var ErrPasswordRequired = errors.New("a password is required to unlock the keys")

// ErrPasswordNotUsed is returned when a password is given for an envelope that doesn't use one
var ErrPasswordNotUsed = errors.New("the keys are not protected by a password")

// Argon2idCost is the cost of stretching a password with Argon2id, with M in KiB
type Argon2idCost struct {
	M uint32
	T uint32
	P uint8
}

// DefaultArgon2idCost is the cost the web client uses for new envelopes (m=128 MiB, t=4, p=1)
var DefaultArgon2idCost = Argon2idCost{M: 128 << 10, T: 4, P: 1}

// GeneratePrimaryKey returns a new random primary key
func GeneratePrimaryKey() ([]byte, error) {
	key := make([]byte, PrimaryKeySize)
	_, err := rand.Read(key)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the primary key: %w", err)
	}

	return key, nil
}

// NewArgon2idParams returns the Argon2id parameters of a new envelope, with a fresh random salt
func NewArgon2idParams(cost Argon2idCost) (*protocolv2.Argon2idParams, error) {
	salt := make([]byte, argon2idSaltSize)
	_, err := rand.Read(salt)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the Argon2id salt: %w", err)
	}

	params := &protocolv2.Argon2idParams{
		M:    cost.M,
		T:    cost.T,
		P:    cost.P,
		Salt: base64.RawURLEncoding.EncodeToString(salt),
	}
	err = params.Validate()
	if err != nil {
		return nil, err
	}

	return params, nil
}

// DeriveWrappingKey derives the key that wraps the primary key and the anchor secret for one credential
// The credential's secret is the HKDF input; when the envelope uses a password, Argon2id(password) is the HKDF salt
// params are the envelope's Argon2id parameters, or nil when it doesn't use a password
// Mirrors deriveWrappingKey in client/web/src/lib/crypto.ts
func DeriveWrappingKey(secret []byte, userID string, password string, params *protocolv2.Argon2idParams) ([]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("the credential secret must be %d bytes, got %d", SecretSize, len(secret))
	}

	var salt []byte
	switch {
	case params == nil && password != "":
		return nil, ErrPasswordNotUsed
	case params != nil && password == "":
		return nil, ErrPasswordRequired
	case params != nil:
		// The bounds keep a malicious server from making the client do unbounded work
		err := params.Validate()
		if err != nil {
			return nil, err
		}

		argonSalt, err := base64.RawURLEncoding.DecodeString(params.Salt)
		if err != nil {
			return nil, fmt.Errorf("invalid Argon2id salt: %w", err)
		}

		// The web client passes the password as a string, which noble encodes as UTF-8 without normalizing it
		salt = argon2.IDKey([]byte(password), argonSalt, params.T, params.M, params.P, argon2idKeySize)
		defer clear(salt)
	}

	key, err := hkdf.Key(sha256.New, secret, salt, "revaulter/v2/primaryKeyWrap\nuserId="+userID+"\nv=1", wrappingKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the wrapping key: %w", err)
	}

	return key, nil
}

// DeriveRequestEncKey derives the user's MLKEM1024-P384 request key, which the CLI encrypts requests to
// Mirrors deriveRequestEncKeyPair in client/web/src/lib/crypto.ts
func DeriveRequestEncKey(primaryKey []byte, userID string) (*mlkem1024p384.PrivateKey, error) {
	err := checkPrimaryKey(primaryKey)
	if err != nil {
		return nil, err
	}

	seed, err := hkdf.Key(sha256.New, primaryKey, nil, "revaulter/v2/requestEncKey\nalg=MLKEM1024-P384\nuserId="+userID+"\nv=1", mlkem1024p384.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the request key seed: %w", err)
	}
	defer clear(seed)

	key, err := mlkem1024p384.NewPrivateKey(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to create the request key: %w", err)
	}

	return key, nil
}

// RequestEncPublicKey returns the base64url-encoded public half of the user's MLKEM1024-P384 request key, as the pubkey bundle carries it
func RequestEncPublicKey(primaryKey []byte, userID string) (string, error) {
	key, err := DeriveRequestEncKey(primaryKey, userID)
	if err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), nil
}

// DeriveOperationKey derives the symmetric key for encrypt and decrypt operations, bound to the user, key label, and algorithm
// Known AEAD algorithms are canonicalized first, so every accepted spelling of one gives the same key, while unknown ones are bound verbatim
// Mirrors deriveOperationKeyBytes in client/web/src/lib/crypto.ts
func DeriveOperationKey(primaryKey []byte, userID string, keyLabel string, algorithm string) ([]byte, error) {
	err := checkPrimaryKey(primaryKey)
	if err != nil {
		return nil, err
	}

	err = checkCanonicalKeyLabel(keyLabel)
	if err != nil {
		return nil, err
	}

	canonical, ok := normalizeAEADAlgorithm(algorithm)
	if !ok {
		canonical = algorithm
	}

	// Fields are sorted alphabetically, so the info doesn't depend on any serializer
	info := "algorithm=" + canonical + "\nkeyLabel=" + keyLabel + "\nuserId=" + userID + "\nv=1"
	key, err := hkdf.Key(sha256.New, primaryKey, nil, info, operationKeySize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the operation key: %w", err)
	}

	return key, nil
}

// SigningKey is a signing key derived from the primary key for one key label and algorithm
type SigningKey struct {
	Algorithm string
	KeyLabel  string

	// Exactly one of these is set, depending on the algorithm
	ecdsaKey   *ecdsa.PrivateKey
	ed25519Key ed25519.PrivateKey
	mldsaKey   *mldsa.PrivateKey
}

// DeriveSigningKey derives the signing key for a key label and algorithm (ES256, Ed25519, Ed25519ph, or an ML-DSA parameter set, in canonical form)
// Each algorithm gets its own key, domain-separated from the request key and operation keys
// Mirrors deriveSigningKeyPair in client/web/src/lib/crypto.ts
func DeriveSigningKey(primaryKey []byte, userID string, keyLabel string, algorithm string) (*SigningKey, error) {
	err := checkPrimaryKey(primaryKey)
	if err != nil {
		return nil, err
	}

	// The algorithm is bound into the HKDF info, so it must be the exact string the server and CLI use
	canonical, ok := protocolv2.NormalizeSigningAlgorithm(algorithm)
	if !ok || canonical != algorithm {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	err = checkCanonicalKeyLabel(keyLabel)
	if err != nil {
		return nil, err
	}

	info := "revaulter/v2/signingKey\nalgorithm=" + algorithm + "\nkeyLabel=" + keyLabel + "\nuserId=" + userID + "\nv=1"

	if algorithm == protocolv2.SigningAlgES256 {
		seed, err := hkdf.Key(sha256.New, primaryKey, nil, info, es256SeedSize)
		if err != nil {
			return nil, fmt.Errorf("failed to derive the signing key: %w", err)
		}
		defer clear(seed)

		key, err := es256KeyFromSeed(seed)
		if err != nil {
			return nil, err
		}

		return &SigningKey{Algorithm: algorithm, KeyLabel: keyLabel, ecdsaKey: key}, nil
	}

	// ML-DSA uses the derived bytes as the FIPS 204 key generation seed
	params, isMLDSA := protocolv2.MLDSAParameters(algorithm)
	if isMLDSA {
		seed, err := hkdf.Key(sha256.New, primaryKey, nil, info, mldsa.PrivateKeySize)
		if err != nil {
			return nil, fmt.Errorf("failed to derive the signing key: %w", err)
		}
		defer clear(seed)

		key, err := mldsa.NewPrivateKey(params, seed)
		if err != nil {
			return nil, fmt.Errorf("failed to create the %s key: %w", algorithm, err)
		}

		return &SigningKey{Algorithm: algorithm, KeyLabel: keyLabel, mldsaKey: key}, nil
	}

	// Ed25519 and Ed25519ph use the derived bytes as the RFC 8032 seed
	seed, err := hkdf.Key(sha256.New, primaryKey, nil, info, ed25519.SeedSize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the signing key: %w", err)
	}
	defer clear(seed)

	return &SigningKey{Algorithm: algorithm, KeyLabel: keyLabel, ed25519Key: ed25519.NewKeyFromSeed(seed)}, nil
}

// es256KeyFromSeed maps the seed to a P-256 scalar in [1, n-1] as (seed mod (n-1)) + 1, like noble's mapHashToField
func es256KeyFromSeed(seed []byte) (*ecdsa.PrivateKey, error) {
	n := elliptic.P256().Params().N
	nMinusOne := new(big.Int).Sub(n, big.NewInt(1))

	scalar := new(big.Int).SetBytes(seed)
	scalar.Mod(scalar, nMinusOne)
	scalar.Add(scalar, big.NewInt(1))

	scalarBytes := scalar.FillBytes(make([]byte, 32))
	defer clear(scalarBytes)

	key, err := ecdsa.ParseRawPrivateKey(elliptic.P256(), scalarBytes)
	if err != nil {
		return nil, fmt.Errorf("failed to create the ES256 key: %w", err)
	}

	return key, nil
}

// normalizeAEADAlgorithm maps every accepted spelling of an AEAD algorithm to the primitive name the web client uses
func normalizeAEADAlgorithm(algorithm string) (string, bool) {
	jose, ok := protocolv2.NormalizeEncryptionAlgorithm(algorithm)
	if !ok {
		return "", false
	}

	switch jose {
	case protocolv2.EncryptionAlgA256GCM:
		return aeadAES256GCM, true
	case protocolv2.EncryptionAlgC20P:
		return aeadChaCha20Poly1305, true
	case protocolv2.EncryptionAlgXC20P:
		return aeadXChaCha20Poly1305, true
	default:
		return "", false
	}
}

// checkCanonicalKeyLabel rejects a label that isn't in canonical form
// The server and the CLI always use the canonical label, so a key derived from another spelling would be one nothing else uses
func checkCanonicalKeyLabel(keyLabel string) error {
	canonical, ok := protocolv2.NormalizeAndValidateKeyLabel(keyLabel)
	if !ok || canonical != keyLabel {
		return fmt.Errorf("key label %q is not in canonical form", keyLabel)
	}

	return nil
}

func checkPrimaryKey(primaryKey []byte) error {
	if len(primaryKey) != PrimaryKeySize {
		return fmt.Errorf("the primary key must be %d bytes, got %d", PrimaryKeySize, len(primaryKey))
	}

	return nil
}
