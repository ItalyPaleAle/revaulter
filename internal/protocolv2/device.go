package protocolv2

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/subtle"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/utils"
)

// Domain-separation prefixes for device credentials
// DevicePublicKeysPrefix separates the hash of a device's public keys from every other hashed value
// DeviceLoginPrefix tags the challenge a device signs to log in
// DeviceReauthPrefix tags the challenge a device signs to confirm a sensitive action
// DeviceUnlockInfoPrefix starts the HKDF info for the secret that unwraps a device's copy of the primary key
const (
	DevicePublicKeysPrefix = "revaulter/v2/device-public-keys\n"
	DeviceLoginPrefix      = "revaulter/v2/device-login\n"
	DeviceReauthPrefix     = "revaulter/v2/device-reauth\n"
	DeviceUnlockInfoPrefix = "revaulter/v2/deviceUnlock\n"
)

// Format versions bound into the device canonical bodies
const (
	DevicePublicKeysVersion int64 = 1
	DeviceLoginVersion      int64 = 1
	DeviceReauthVersion     int64 = 1
	DeviceUnlockVersion     int64 = 1
)

// DevicePublicKeys holds the four public keys of a device credential, each base64url-encoded (raw, no padding)
// The JSON form is what the pairing hello carries and what the server stores for the credential
// P-384 keys are uncompressed points, while the ML-DSA-87 and ML-KEM-1024 keys are their raw encodings
type DevicePublicKeys struct {
	// P-384 ECDSA key for logins, confirmations, and the pairing hello
	SignEs384 string `json:"signEs384"`
	// P-384 ECDH key, the classical half of the device's MLKEM1024-P384 unlock key
	KaP384 string `json:"kaP384"`
	// ML-DSA-87 key for logins, confirmations, and the pairing hello
	SignMldsa87 string `json:"signMldsa87"`
	// ML-KEM-1024 encapsulation key, the post-quantum half of the device's MLKEM1024-P384 unlock key
	KemMlkem1024 string `json:"kemMlkem1024"`
}

// devicePublicKeysCanonical is the canonical body of DevicePublicKeys
// The order is critical: the credential public-key hash covers these exact bytes
type devicePublicKeysCanonical struct {
	SignEs384    string `key:"signEs384"`
	KaP384       string `key:"kaP384"`
	SignMldsa87  string `key:"signMldsa87"`
	KemMlkem1024 string `key:"kemMlkem1024"`
	V            int64  `key:"v"`
}

// CanonicalBody encodes the public keys as ordered key=value lines separated by '\n', with no trailing newline
func (k DevicePublicKeys) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(devicePublicKeysCanonical{
		SignEs384:    k.SignEs384,
		KaP384:       k.KaP384,
		SignMldsa87:  k.SignMldsa87,
		KemMlkem1024: k.KemMlkem1024,
		V:            DevicePublicKeysVersion,
	})
}

// Hash returns base64url(SHA-256(DevicePublicKeysPrefix || canonical body))
// For device credentials this is the credentialPublicKeyHash that the anchor attestation binds
func (k DevicePublicKeys) Hash() string {
	return utils.SHA256Base64URL([]byte(DevicePublicKeysPrefix), []byte(k.CanonicalBody()))
}

// ParsedDevicePublicKeys holds the decoded and validated public keys of a device credential
type ParsedDevicePublicKeys struct {
	SignEs384    *ecdsa.PublicKey
	KaP384       *ecdh.PublicKey
	SignMldsa87  *mldsa.PublicKey
	KemMlkem1024 *mlkem.EncapsulationKey1024
}

// Parse decodes and validates the four public keys
// It rejects off-curve points, wrong-size keys, and a signing key reused for key agreement
func (k DevicePublicKeys) Parse() (*ParsedDevicePublicKeys, error) {
	signEs384Bytes, err := decodeBase64Field("signEs384", k.SignEs384, P384PublicKeySize)
	if err != nil {
		return nil, err
	}
	signEs384, err := ecdsa.ParseUncompressedPublicKey(elliptic.P384(), signEs384Bytes)
	if err != nil {
		return nil, fmt.Errorf("signEs384 is not a valid P-384 public key: %w", err)
	}

	kaP384Bytes, err := decodeBase64Field("kaP384", k.KaP384, P384PublicKeySize)
	if err != nil {
		return nil, err
	}
	kaP384, err := ecdh.P384().NewPublicKey(kaP384Bytes)
	if err != nil {
		return nil, fmt.Errorf("kaP384 is not a valid P-384 public key: %w", err)
	}

	// Each key has a single purpose, so the same point must not appear twice
	if subtle.ConstantTimeCompare(signEs384Bytes, kaP384Bytes) == 1 {
		return nil, errors.New("signEs384 and kaP384 must be different keys")
	}

	mldsaBytes, err := decodeBase64Field("signMldsa87", k.SignMldsa87, MLDSA87PublicKeySize)
	if err != nil {
		return nil, err
	}
	signMldsa87, err := mldsa.NewPublicKey(mldsa.MLDSA87(), mldsaBytes)
	if err != nil {
		return nil, fmt.Errorf("signMldsa87 is not a valid ML-DSA-87 public key: %w", err)
	}

	mlkemBytes, err := decodeBase64Field("kemMlkem1024", k.KemMlkem1024, MLKEM1024EncapsulationKeySize)
	if err != nil {
		return nil, err
	}
	kemMlkem1024, err := mlkem.NewEncapsulationKey1024(mlkemBytes)
	if err != nil {
		return nil, fmt.Errorf("kemMlkem1024 is not a valid ML-KEM-1024 encapsulation key: %w", err)
	}

	return &ParsedDevicePublicKeys{
		SignEs384:    signEs384,
		KaP384:       kaP384,
		SignMldsa87:  signMldsa87,
		KemMlkem1024: kemMlkem1024,
	}, nil
}

// UnlockKey returns the MLKEM1024-P384 public key that the device's wrappers are encapsulated to
// The KEM encodes it as the ML-KEM-1024 key followed by the P-384 key
func (k *ParsedDevicePublicKeys) UnlockKey() (*mlkem1024p384.PublicKey, error) {
	if k == nil || k.KemMlkem1024 == nil || k.KaP384 == nil {
		return nil, errors.New("device public keys are incomplete")
	}

	b := make([]byte, 0, mlkem1024p384.PublicKeySize)
	b = append(b, k.KemMlkem1024.Bytes()...)
	b = append(b, k.KaP384.Bytes()...)
	return mlkem1024p384.NewPublicKey(b)
}

// DeviceLoginPayload is the canonical payload a device signs with both signing keys to log in
// The order is critical: client and server must produce identical bytes
type DeviceLoginPayload struct {
	Challenge    string `key:"challenge"`
	CredentialID string `key:"credentialId"`
	UserID       string `key:"userId"`
	V            int64  `key:"v"`
}

// CanonicalBody encodes the login payload as ordered key=value lines separated by '\n', with no trailing newline
func (p DeviceLoginPayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// CanonicalDeviceLoginMessage returns the domain-separated message that both device signing keys sign to log in
func CanonicalDeviceLoginMessage(payload *DeviceLoginPayload) []byte {
	return prefixedMessage(DeviceLoginPrefix, payload.CanonicalBody())
}

// VerifyDeviceLogin verifies both of a device's signatures over the login message, and the error names each one that failed
//
// SECURITY: Callers must build the payload from server-side state (the issued challenge and the stored credential and user IDs), and load the keys from the stored credential, never from the request
func VerifyDeviceLogin(keys *ParsedDevicePublicKeys, payload *DeviceLoginPayload, sigEs384 []byte, sigMldsa87 []byte) error {
	if payload.V != DeviceLoginVersion {
		return fmt.Errorf("unsupported device login version %d", payload.V)
	}
	err := checkTaggedFieldValues(payload)
	if err != nil {
		return err
	}

	return verifyDeviceSignatures(keys, CanonicalDeviceLoginMessage(payload), sigEs384, sigMldsa87)
}

// DeviceReauthPayload is the canonical payload a device signs with both signing keys to confirm a sensitive action
// It replaces the passkey assertion for device sessions, and binds the action so a confirmation can't be reused for another
// The order is critical: client and server must produce identical bytes
type DeviceReauthPayload struct {
	Action       string `key:"action"`
	Challenge    string `key:"challenge"`
	CredentialID string `key:"credentialId"`
	UserID       string `key:"userId"`
	V            int64  `key:"v"`
}

// CanonicalBody encodes the confirmation payload as ordered key=value lines separated by '\n', with no trailing newline
func (p DeviceReauthPayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// CanonicalDeviceReauthMessage returns the domain-separated message that both device signing keys sign to confirm an action
func CanonicalDeviceReauthMessage(payload *DeviceReauthPayload) []byte {
	return prefixedMessage(DeviceReauthPrefix, payload.CanonicalBody())
}

// VerifyDeviceReauth verifies both of a device's signatures over the confirmation message, and the error names each one that failed
//
// SECURITY: Callers must build the payload from server-side state (the issued action and challenge, and the session's credential and user IDs), and load the keys from the stored credential, never from the request
func VerifyDeviceReauth(keys *ParsedDevicePublicKeys, payload *DeviceReauthPayload, sigEs384 []byte, sigMldsa87 []byte) error {
	if payload.V != DeviceReauthVersion {
		return fmt.Errorf("unsupported device reauth version %d", payload.V)
	}
	err := checkTaggedFieldValues(payload)
	if err != nil {
		return err
	}

	return verifyDeviceSignatures(keys, CanonicalDeviceReauthMessage(payload), sigEs384, sigMldsa87)
}

// verifyDeviceSignatures checks the ES384 and ML-DSA-87 signatures of a device over the same message
func verifyDeviceSignatures(keys *ParsedDevicePublicKeys, msg []byte, sigEs384 []byte, sigMldsa87 []byte) error {
	if keys == nil {
		return errors.New("device public keys are nil")
	}

	es384Err := verifyES384(keys.SignEs384, msg, sigEs384)
	mldsaErr := verifyDeviceMLDSA87(keys.SignMldsa87, msg, sigMldsa87)
	if es384Err == nil && mldsaErr == nil {
		return nil
	}

	var errs []error
	if es384Err != nil {
		errs = append(errs, fmt.Errorf("ES384: %w", es384Err))
	}
	if mldsaErr != nil {
		errs = append(errs, fmt.Errorf("ML-DSA-87: %w", mldsaErr))
	}
	return errors.Join(errs...)
}

// verifyDeviceMLDSA87 verifies a pure ML-DSA-87 signature with an empty context string
func verifyDeviceMLDSA87(pub *mldsa.PublicKey, msg []byte, sig []byte) error {
	if pub == nil {
		return errors.New("public key is nil")
	}
	if pub.Parameters() != mldsa.MLDSA87() {
		return errors.New("public key is not ML-DSA-87")
	}
	if len(sig) != MLDSA87SignatureSize {
		return fmt.Errorf("signature has wrong length %d, expected %d", len(sig), MLDSA87SignatureSize)
	}

	err := mldsa.Verify(pub, msg, sig, nil)
	if err != nil {
		return errSignatureVerification
	}

	return nil
}

// DeviceUnlockPayload is the canonical body of the HKDF info that derives a device wrapper's secret from the MLKEM1024-P384 shared secret
// It binds the secret to the user and credential, so a wrapper can't be moved to another credential
// The KEM combiner already binds the ciphertext and the device's P-384 key
type DeviceUnlockPayload struct {
	CredentialID string `key:"credentialId"`
	UserID       string `key:"userId"`
	V            int64  `key:"v"`
}

// CanonicalBody encodes the unlock payload as ordered key=value lines separated by '\n', with no trailing newline
func (p DeviceUnlockPayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// DeviceUnlockInfo returns the HKDF info for the secret that unwraps a device's copy of the primary key
func DeviceUnlockInfo(userID string, credentialID string) string {
	p := DeviceUnlockPayload{
		CredentialID: credentialID,
		UserID:       userID,
		V:            DeviceUnlockVersion,
	}
	return DeviceUnlockInfoPrefix + p.CanonicalBody()
}
