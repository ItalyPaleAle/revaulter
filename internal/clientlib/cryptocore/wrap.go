package cryptocore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// ErrUnwrapFailed is returned when a wrapper can't be decrypted, which usually means the password is wrong
var ErrUnwrapFailed = errors.New("failed to unwrap the keys: the password may be incorrect")

// WrapPrimaryKey encrypts the primary key for a passkey, returning the base64url(JSON) envelope the server stores
// params are the Argon2id parameters the wrapping key was derived with, or nil when it doesn't use a password
// Mirrors wrapPrimaryKey in client/web/src/lib/crypto.ts
func WrapPrimaryKey(primaryKey []byte, wrappingKey []byte, userID string, params *protocolv2.Argon2idParams) (string, error) {
	env := &protocolv2.WrappedPrimaryKeyEnvelope{
		V:                protocolv2.WrappedPrimaryKeyVersion,
		PasswordRequired: params != nil,
		Argon2id:         params,
	}

	return sealPrimaryKey(env, primaryKey, wrappingKey, userID)
}

// sealPrimaryKey encrypts the primary key into env, which already has every field but the nonce and ciphertext, and encodes it
func sealPrimaryKey(env *protocolv2.WrappedPrimaryKeyEnvelope, primaryKey []byte, wrappingKey []byte, userID string) (string, error) {
	err := checkPrimaryKey(primaryKey)
	if err != nil {
		return "", err
	}

	nonce, ciphertext, err := sealWrapper(wrappingKey, primaryKey, fmt.Appendf(nil, protocolv2.WrappedPrimaryKeyAADFmt, userID))
	if err != nil {
		return "", err
	}

	env.Nonce = base64.RawURLEncoding.EncodeToString(nonce)
	env.Ciphertext = base64.RawURLEncoding.EncodeToString(ciphertext)

	return env.Encode()
}

// UnwrapPrimaryKey decrypts the primary key from a parsed envelope with the wrapping key derived for it
// Mirrors unwrapPrimaryKey in client/web/src/lib/crypto.ts
func UnwrapPrimaryKey(env *protocolv2.WrappedPrimaryKeyEnvelope, wrappingKey []byte, userID string) ([]byte, error) {
	if env == nil {
		return nil, errors.New("the wrapped primary key is missing")
	}

	// The envelope was validated when it was parsed
	nonce, err := base64.RawURLEncoding.DecodeString(env.Nonce)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped primary key nonce: %w", err)
	}
	ciphertext, err := base64.RawURLEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped primary key ciphertext: %w", err)
	}

	primaryKey, err := openWrapper(wrappingKey, nonce, ciphertext, fmt.Appendf(nil, protocolv2.WrappedPrimaryKeyAADFmt, userID))
	if err != nil {
		return nil, err
	}

	err = checkPrimaryKey(primaryKey)
	if err != nil {
		clear(primaryKey)
		return nil, err
	}

	return primaryKey, nil
}

// sealWrapper encrypts plaintext with AES-256-GCM under the wrapping key and a fresh random nonce
func sealWrapper(wrappingKey []byte, plaintext []byte, aad []byte) (nonce []byte, ciphertext []byte, err error) {
	aead, err := newWrapperAEAD(wrappingKey)
	if err != nil {
		return nil, nil, err
	}

	nonce = make([]byte, 12)
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, nil, fmt.Errorf("failed to generate the nonce: %w", err)
	}

	return nonce, aead.Seal(nil, nonce, plaintext, aad), nil
}

// openWrapper decrypts a wrapper, and returns ErrUnwrapFailed when it doesn't authenticate
func openWrapper(wrappingKey []byte, nonce []byte, ciphertext []byte, aad []byte) ([]byte, error) {
	aead, err := newWrapperAEAD(wrappingKey)
	if err != nil {
		return nil, err
	}

	if len(nonce) != aead.NonceSize() {
		return nil, fmt.Errorf("the wrapper nonce must be %d bytes, got %d", aead.NonceSize(), len(nonce))
	}

	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrUnwrapFailed
	}

	return plaintext, nil
}

func newWrapperAEAD(wrappingKey []byte) (cipher.AEAD, error) {
	if len(wrappingKey) != wrappingKeySize {
		return nil, fmt.Errorf("the wrapping key must be %d bytes, got %d", wrappingKeySize, len(wrappingKey))
	}

	block, err := aes.NewCipher(wrappingKey)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}
