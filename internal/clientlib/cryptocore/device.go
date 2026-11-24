package cryptocore

import (
	"crypto"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/mlkem768p256"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// WrappedKeys are one credential's copies of the primary key and the anchor secret
type WrappedKeys struct {
	WrappedPrimaryKey string
	WrappedAnchorKey  string
}

// DeviceSignatures are a device's P-256 and ML-DSA-65 signatures over the same message, each base64url-encoded
type DeviceSignatures struct {
	P256    string
	MLDSA65 string
}

// NewDeviceCredentialID returns a random ID for a new device credential
func NewDeviceCredentialID() (string, error) {
	id := make([]byte, protocolv2.DeviceCredentialIDSize)
	_, err := rand.Read(id)
	if err != nil {
		return "", fmt.Errorf("failed to generate the credential ID: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(id), nil
}

// WrapForDevice wraps the primary key and the anchor secret for a device, using only its public keys
// It encapsulates a fresh secret to the device's MLKEM768-P256 unlock key, which only that device can decapsulate
// The secret is bound to the user and credential IDs, so the wrapper can't be moved to another credential
// password is empty when the wrappers don't use one, and cost is then ignored
func WrapForDevice(primaryKey []byte, anchor *Anchor, userID string, credentialID string, publicKeys *protocolv2.DevicePublicKeys, password string, cost Argon2idCost) (*WrappedKeys, error) {
	err := checkPrimaryKey(primaryKey)
	if err != nil {
		return nil, err
	}
	if anchor == nil || len(anchor.secret) == 0 {
		return nil, errors.New("the anchor is missing")
	}
	if publicKeys == nil {
		return nil, errors.New("the device public keys are missing")
	}
	if userID == "" || strings.ContainsAny(userID, "\r\n") {
		return nil, errors.New("invalid userId")
	}
	if credentialID == "" || strings.ContainsAny(credentialID, "\r\n") {
		return nil, errors.New("invalid credentialId")
	}

	parsed, err := publicKeys.Parse()
	if err != nil {
		return nil, fmt.Errorf("invalid device public keys: %w", err)
	}
	unlockKey, err := parsed.UnlockKey()
	if err != nil {
		return nil, fmt.Errorf("invalid device unlock key: %w", err)
	}

	sharedSecret, kemCt, err := unlockKey.Encapsulate()
	if err != nil {
		return nil, fmt.Errorf("MLKEM768-P256 encapsulation failed: %w", err)
	}
	defer clear(sharedSecret)

	secret, err := deriveDeviceSecret(sharedSecret, userID, credentialID)
	if err != nil {
		return nil, err
	}
	defer clear(secret)

	var params *protocolv2.Argon2idParams
	if password != "" {
		params, err = NewArgon2idParams(cost)
		if err != nil {
			return nil, err
		}
	}

	wrappingKey, err := DeriveWrappingKey(secret, userID, password, params)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)

	env := &protocolv2.WrappedPrimaryKeyEnvelope{
		V:                protocolv2.WrappedPrimaryKeyVersion,
		Kind:             protocolv2.WrappedKeyKindDevice,
		PasswordRequired: params != nil,
		Argon2id:         params,
		KemCt:            base64.RawURLEncoding.EncodeToString(kemCt),
	}
	wrappedPrimaryKey, err := sealPrimaryKey(env, primaryKey, wrappingKey, userID)
	if err != nil {
		return nil, err
	}

	wrappedAnchorKey, err := WrapAnchor(anchor, wrappingKey, userID)
	if err != nil {
		return nil, err
	}

	return &WrappedKeys{
		WrappedPrimaryKey: wrappedPrimaryKey,
		WrappedAnchorKey:  wrappedAnchorKey,
	}, nil
}

// deriveDeviceSecret derives a device wrapper's secret from the MLKEM768-P256 shared secret
func deriveDeviceSecret(sharedSecret []byte, userID string, credentialID string) ([]byte, error) {
	if userID == "" || strings.ContainsAny(userID, "\r\n") {
		return nil, errors.New("invalid userId")
	}
	if credentialID == "" || strings.ContainsAny(credentialID, "\r\n") {
		return nil, errors.New("invalid credentialId")
	}

	secret, err := hkdf.Key(sha256.New, sharedSecret, nil, protocolv2.DeviceUnlockInfo(userID, credentialID), SecretSize)
	if err != nil {
		return nil, fmt.Errorf("failed to derive the device secret: %w", err)
	}

	return secret, nil
}

// DeviceUnlocker is the Unlocker of a device credential, which decapsulates its envelopes' kemCt with the device keys
type DeviceUnlocker struct {
	keys         devicekeys.DeviceKeys
	userID       string
	credentialID string
}

// NewDeviceUnlocker returns the Unlocker of a device credential
func NewDeviceUnlocker(keys devicekeys.DeviceKeys, userID string, credentialID string) *DeviceUnlocker {
	return &DeviceUnlocker{
		keys:         keys,
		userID:       userID,
		credentialID: credentialID,
	}
}

// UnlockSecret implements Unlocker
func (u *DeviceUnlocker) UnlockSecret(env *protocolv2.WrappedPrimaryKeyEnvelope) ([]byte, error) {
	if u == nil || u.keys == nil {
		return nil, errors.New("the device keys are missing")
	}
	if env == nil || !env.IsDevice() {
		return nil, errors.New("the wrapped primary key is not a device envelope")
	}

	// The envelope was validated when it was parsed
	kemCt, err := base64.RawURLEncoding.DecodeString(env.KemCt)
	if err != nil {
		return nil, fmt.Errorf("invalid kemCt: %w", err)
	}

	unlockKey, err := deviceUnlockKey(u.keys)
	if err != nil {
		return nil, err
	}

	sharedSecret, err := unlockKey.Decapsulate(kemCt)
	if err != nil {
		return nil, fmt.Errorf("MLKEM768-P256 decapsulation failed: %w", err)
	}
	defer clear(sharedSecret)

	return deriveDeviceSecret(sharedSecret, u.userID, u.credentialID)
}

// deviceUnlockKey returns the device's MLKEM768-P256 private key, whose two component keys run on the device keys
func deviceUnlockKey(keys devicekeys.DeviceKeys) (*mlkem768p256.PrivateKey, error) {
	publicKeys, err := keys.PublicKeys()
	if err != nil {
		return nil, fmt.Errorf("failed to read the device public keys: %w", err)
	}
	if publicKeys == nil {
		return nil, errors.New("the device public keys are missing")
	}
	parsed, err := publicKeys.Parse()
	if err != nil {
		return nil, fmt.Errorf("invalid device public keys: %w", err)
	}

	return mlkem768p256.NewPrivateKeyFromKeys(
		deviceMLKEM{keys: keys, ek: parsed.KemMlkem768},
		deviceP256{keys: keys, pub: parsed.KaP256},
	)
}

// deviceMLKEM runs ML-KEM-768 decapsulation on the device keys
type deviceMLKEM struct {
	keys devicekeys.DeviceKeys
	ek   *mlkem.EncapsulationKey768
}

func (k deviceMLKEM) Encapsulator() crypto.Encapsulator {
	return k.ek
}

func (k deviceMLKEM) Decapsulate(ciphertext []byte) ([]byte, error) {
	ss, err := k.keys.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	if len(ss) != mlkem.SharedKeySize {
		return nil, fmt.Errorf("the ML-KEM-768 shared secret must be %d bytes, got %d", mlkem.SharedKeySize, len(ss))
	}

	return ss, nil
}

// deviceP256 runs P-256 key agreement on the device keys
type deviceP256 struct {
	keys devicekeys.DeviceKeys
	pub  *ecdh.PublicKey
}

func (k deviceP256) PublicKey() *ecdh.PublicKey {
	return k.pub
}

func (k deviceP256) Curve() ecdh.Curve {
	return ecdh.P256()
}

func (k deviceP256) ECDH(remote *ecdh.PublicKey) ([]byte, error) {
	if remote == nil {
		return nil, errors.New("the remote public key is missing")
	}

	ss, err := k.keys.ECDH(remote.Bytes())
	if err != nil {
		return nil, err
	}
	if len(ss) != p256SharedSecretSize {
		return nil, fmt.Errorf("the P-256 shared secret must be %d bytes, got %d", p256SharedSecretSize, len(ss))
	}

	return ss, nil
}

// p256SharedSecretSize is the size of a P-256 ECDH shared secret, the x-coordinate of the shared point
const p256SharedSecretSize = 32

// SignDeviceLogin signs the challenge of a device login with both device signing keys
func SignDeviceLogin(keys devicekeys.DeviceKeys, userID string, credentialID string, challenge string) (*DeviceSignatures, error) {
	if challenge == "" || userID == "" || credentialID == "" {
		return nil, errors.New("device login fields must not be empty")
	}
	payload := protocolv2.DeviceLoginPayload{
		Challenge:    challenge,
		CredentialID: credentialID,
		UserID:       userID,
		V:            protocolv2.DeviceLoginVersion,
	}
	err := protocolv2.CheckTaggedFieldValues(&payload)
	if err != nil {
		return nil, err
	}

	return signWithDevice(keys, protocolv2.CanonicalDeviceLoginMessage(&payload))
}

// SignDeviceReauth signs the challenge of a confirmation with both device signing keys, bound to the action it confirms
func SignDeviceReauth(keys devicekeys.DeviceKeys, userID string, credentialID string, action string, challenge string) (*DeviceSignatures, error) {
	if action == "" || challenge == "" || userID == "" || credentialID == "" {
		return nil, errors.New("device confirmation fields must not be empty")
	}
	payload := protocolv2.DeviceReauthPayload{
		Action:       action,
		Challenge:    challenge,
		CredentialID: credentialID,
		UserID:       userID,
		V:            protocolv2.DeviceReauthVersion,
	}
	err := protocolv2.CheckTaggedFieldValues(&payload)
	if err != nil {
		return nil, err
	}

	return signWithDevice(keys, protocolv2.CanonicalDeviceReauthMessage(&payload))
}

// signWithDevice signs msg with both device signing keys and checks the signature sizes
func signWithDevice(keys devicekeys.DeviceKeys, msg []byte) (*DeviceSignatures, error) {
	if keys == nil {
		return nil, errors.New("the device keys are missing")
	}

	sigP256, err := keys.SignP256(msg)
	if err != nil {
		return nil, fmt.Errorf("P-256 signing failed: %w", err)
	}
	if len(sigP256) != protocolv2.P256SignatureSize {
		return nil, fmt.Errorf("the P-256 signature must be %d bytes, got %d", protocolv2.P256SignatureSize, len(sigP256))
	}

	sigMldsa65, err := keys.SignMLDSA65(msg)
	if err != nil {
		return nil, fmt.Errorf("ML-DSA-65 signing failed: %w", err)
	}
	if len(sigMldsa65) != protocolv2.MLDSA65SignatureSize {
		return nil, fmt.Errorf("the ML-DSA-65 signature must be %d bytes, got %d", protocolv2.MLDSA65SignatureSize, len(sigMldsa65))
	}

	return &DeviceSignatures{
		P256:    base64.RawURLEncoding.EncodeToString(sigP256),
		MLDSA65: base64.RawURLEncoding.EncodeToString(sigMldsa65),
	}, nil
}
