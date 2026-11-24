// Package devicekeys defines the keys of a device credential, which are managed by the native apps
// The Go code never sees a private key
package devicekeys

import (
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// DeviceKeys runs the four private-key operations of one device credential
// The Swift implementation calls the Secure Enclave and never returns a private key
type DeviceKeys interface {
	// PublicKeys returns the credential's four public keys
	PublicKeys() (*protocolv2.DevicePublicKeys, error)
	// SignP256 signs SHA-256(message) with the P-256 signing key, returning raw r||s
	SignP256(message []byte) ([]byte, error)
	// SignMLDSA65 signs message with the ML-DSA-65 key, as pure ML-DSA with an empty context
	SignMLDSA65(message []byte) ([]byte, error)
	// ECDH runs P-256 key agreement with the key-agreement key and an uncompressed ephemeral public key, returning the X coordinate
	ECDH(ephemeralPublicKey []byte) ([]byte, error)
	// Decapsulate returns the shared secret of an ML-KEM-768 ciphertext
	Decapsulate(mlkemCiphertext []byte) ([]byte, error)
}

// KeyFactory creates the four keys at pairing and loads them from their opaque handles at unlock
// Handles identify the keys in the platform's key store
type KeyFactory interface {
	Create() (keys DeviceKeys, handles []byte, err error)
	Load(handles []byte) (DeviceKeys, error)
	// Delete purges the persistent keys identified by handles from the platform key store
	Delete(handles []byte) error
}
