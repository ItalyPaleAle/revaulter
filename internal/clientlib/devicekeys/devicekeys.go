// Package devicekeys defines the keys of a device credential, which are managed by the native apps
// The Go code never sees a private key
package devicekeys

import (
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// DeviceKeys runs the four private-key operations of one device credential
// Platform implementations manage storage and never expose private keys to Go
type DeviceKeys interface {
	// PublicKeys returns the credential's four public keys
	PublicKeys() (*protocolv2.DevicePublicKeys, error)
	// SignES384 signs SHA-384(message) with the P-384 signing key, returning raw r||s (96 bytes)
	SignES384(message []byte) ([]byte, error)
	// SignMLDSA87 signs message with the ML-DSA-87 key, as pure ML-DSA with an empty context (4,627 bytes)
	SignMLDSA87(message []byte) ([]byte, error)
	// ECDHP384 runs P-384 key agreement with an uncompressed ephemeral point, returning the 48-byte x-coordinate
	ECDHP384(ephemeralPublicKey []byte) ([]byte, error)
	// DecapsulateMLKEM1024 returns the 32-byte shared secret of an ML-KEM-1024 ciphertext
	DecapsulateMLKEM1024(ciphertext []byte) ([]byte, error)
}

// KeyFactory creates the four keys at pairing and loads them from their opaque handles at unlock
// Handles identify the keys in the platform's key store
type KeyFactory interface {
	Create() (keys DeviceKeys, handles []byte, err error)
	Load(handles []byte) (DeviceKeys, error)
	// Delete purges the persistent keys identified by handles from the platform key store
	Delete(handles []byte) error
}
