package protocolv2

import (
	"fmt"
	"strings"
)

// Canonical (JOSE) names of the algorithms supported by the "encrypt" and "decrypt" operations
const (
	// EncryptionAlgA256GCM is AES-256-GCM, with a random 96-bit nonce
	EncryptionAlgA256GCM = "A256GCM"
	// EncryptionAlgC20P is ChaCha20-Poly1305, with a random 96-bit nonce
	EncryptionAlgC20P = "C20P"
	// EncryptionAlgXC20P is XChaCha20-Poly1305, with a random 192-bit nonce
	EncryptionAlgXC20P = "XC20P"
)

const DefaultEncryptionAlgorithm = EncryptionAlgXC20P

// NormalizeEncryptionAlgorithm maps case-insensitive JOSE and full AEAD names to their canonical form
func NormalizeEncryptionAlgorithm(alg string) (canonical string, ok bool) {
	switch strings.ToLower(alg) {
	case "a256gcm", "aes-256-gcm", "aes256gcm":
		return EncryptionAlgA256GCM, true
	case "c20p", "chacha20-poly1305", "chacha20poly1305":
		return EncryptionAlgC20P, true
	case "xc20p", "xchacha20-poly1305", "xchacha20poly1305":
		return EncryptionAlgXC20P, true
	default:
		return "", false
	}
}

// EncryptionNonceSize returns the nonce byte length for a supported encryption algorithm
func EncryptionNonceSize(alg string) (int, bool) {
	canonical, ok := NormalizeEncryptionAlgorithm(alg)
	if !ok {
		return 0, false
	}

	if canonical == EncryptionAlgXC20P {
		return 24, true
	}

	return 12, true
}

// ValidateEncryptionNonceAndTag checks the nonce and 16-byte tag lengths for alg
func ValidateEncryptionNonceAndTag(alg string, nonce []byte, tag []byte) error {
	nonceSize, ok := EncryptionNonceSize(alg)
	if !ok {
		return fmt.Errorf("unsupported encryption algorithm %q", alg)
	}

	if len(nonce) != nonceSize {
		return fmt.Errorf("nonce for %s must be %d bytes, got %d", alg, nonceSize, len(nonce))
	}
	if len(tag) != 16 {
		return fmt.Errorf("authentication tag for %s must be %d bytes, got %d", alg, 16, len(tag))
	}

	return nil
}
