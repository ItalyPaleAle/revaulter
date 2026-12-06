package cryptocore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"fmt"

	"golang.org/x/crypto/chacha20poly1305"
)

// aeadTagSize is the authentication tag size of every supported AEAD
const aeadTagSize = 16

// ErrOperationDecryptFailed is returned when a decrypt request's ciphertext doesn't authenticate
var ErrOperationDecryptFailed = errors.New("decryption failed: check that the key label, user ID, nonce, tag, and additional data match the original encryption request")

// newOperationAEAD returns the AEAD for a canonical primitive name
func newOperationAEAD(primitive string, key []byte) (cipher.AEAD, error) {
	switch primitive {
	case aeadAES256GCM:
		block, err := aes.NewCipher(key)
		if err != nil {
			return nil, err
		}
		return cipher.NewGCM(block)
	case aeadChaCha20Poly1305:
		return chacha20poly1305.New(key)
	case aeadXChaCha20Poly1305:
		return chacha20poly1305.NewX(key)
	default:
		return nil, fmt.Errorf("unsupported AEAD algorithm %q", primitive)
	}
}

// encryptOperationValue encrypts value with the operation key and a fresh random nonce
// The nonce is never taken from the requester, since reusing one under the same key would break the AEAD
func encryptOperationValue(primaryKey []byte, userID string, keyLabel string, algorithm string, value []byte, aad []byte) (ciphertext []byte, nonce []byte, tag []byte, err error) {
	primitive, ok := normalizeAEADAlgorithm(algorithm)
	if !ok {
		return nil, nil, nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}

	key, err := DeriveOperationKey(primaryKey, userID, keyLabel, algorithm)
	if err != nil {
		return nil, nil, nil, err
	}
	defer clear(key)

	aead, err := newOperationAEAD(primitive, key)
	if err != nil {
		return nil, nil, nil, err
	}

	nonce = make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("failed to generate the nonce: %w", err)
	}

	// #nosec G407 -- nonce is freshly generated from crypto/rand above
	sealed := aead.Seal(nil, nonce, value, aad)
	split := len(sealed) - aeadTagSize
	return sealed[:split:split], nonce, sealed[split:], nil
}

// decryptOperationValue decrypts value with the operation key
// Mirrors decryptOperationValue in client/web/src/lib/crypto.ts
func decryptOperationValue(primaryKey []byte, userID string, keyLabel string, algorithm string, value []byte, nonce []byte, tag []byte, aad []byte) ([]byte, error) {
	primitive, ok := normalizeAEADAlgorithm(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported algorithm %q", algorithm)
	}

	key, err := DeriveOperationKey(primaryKey, userID, keyLabel, algorithm)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	aead, err := newOperationAEAD(primitive, key)
	if err != nil {
		return nil, err
	}

	switch {
	case len(nonce) == 0:
		return nil, errors.New("decrypt: the nonce is missing")
	case len(nonce) != aead.NonceSize():
		return nil, fmt.Errorf("decrypt: the nonce for %s must be %d bytes, got %d", algorithm, aead.NonceSize(), len(nonce))
	case len(tag) == 0:
		return nil, errors.New("decrypt: the authentication tag is missing")
	case len(tag) != aeadTagSize:
		return nil, fmt.Errorf("decrypt: the authentication tag must be %d bytes, got %d", aeadTagSize, len(tag))
	}

	sealed := make([]byte, 0, len(value)+len(tag))
	sealed = append(sealed, value...)
	sealed = append(sealed, tag...)

	plaintext, err := aead.Open(nil, nonce, sealed, aad)
	if err != nil {
		return nil, ErrOperationDecryptFailed
	}

	return plaintext, nil
}
