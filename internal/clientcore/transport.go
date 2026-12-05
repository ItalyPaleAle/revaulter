package clientcore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// TransportKeyPair is the ephemeral MLKEM1024-P384 key pair the client generates for each operation
// The browser encrypts its response to this key, so the server never sees the plaintext result
type TransportKeyPair struct {
	Private *mlkem1024p384.PrivateKey
	Public  string // base64url-encoded MLKEM1024-P384 public key
}

// NewTransportKeyPair generates a new ephemeral MLKEM1024-P384 transport key pair
func NewTransportKeyPair() (*TransportKeyPair, error) {
	priv, err := mlkem1024p384.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("failed to generate MLKEM1024-P384 transport key: %w", err)
	}

	return &TransportKeyPair{
		Private: priv,
		Public:  base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// BuildTransportAAD constructs the AAD that the browser binds into the AES-GCM tag during encryption
func BuildTransportAAD(state, operation, algorithm string) []byte {
	// Keep the transport AAD serialization deterministic and independent from JSON key ordering so browser and CLI always bind the same AES-GCM tag bytes
	return fmt.Appendf(nil, "algorithm=%s\noperation=%s\nstate=%s\nv=1", algorithm, operation, state)
}

// BuildRequestEncAAD constructs the AAD used when encrypting/decrypting request payloads
// It binds the plaintext metadata to the E2EE ciphertext
func BuildRequestEncAAD(algorithm, keyLabel, operation string) []byte {
	return fmt.Appendf(nil, "algorithm=%s\nkeyLabel=%s\noperation=%s\nv=1", algorithm, keyLabel, operation)
}

// DecryptResponseEnvelope decrypts the response envelope produced by the browser, using the ephemeral transport key pair
func DecryptResponseEnvelope(state string, kp *TransportKeyPair, env *protocolv2.ResponseEnvelope, aad []byte) ([]byte, error) {
	if kp == nil || kp.Private == nil {
		return nil, errors.New("missing client transport key pair")
	}
	if env == nil {
		return nil, errors.New("missing responseEnvelope")
	}

	if env.TransportAlg != protocolv2.TransportAlg {
		return nil, fmt.Errorf("unsupported transportAlg %q: the server or the web client may be from a different Revaulter release, so upgrade them all to the same release", env.TransportAlg)
	}

	kemCiphertextB64, nonceB64, ciphertextB64, err := protocolv2.ValidateEnvelopeFields(env.KemCiphertext, env.Nonce, env.Ciphertext)
	if err != nil {
		return nil, fmt.Errorf("invalid response envelope: %w", err)
	}

	// The values were just validated
	kemCiphertext, _ := utils.DecodeBase64String(kemCiphertextB64)
	nonce, _ := utils.DecodeBase64String(nonceB64)
	ciphertext, _ := utils.DecodeBase64String(ciphertextB64)

	sharedSecret, err := kp.Private.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("MLKEM1024-P384 decapsulation failed: %w", err)
	}

	key, err := DeriveTransportKey(sharedSecret, state)
	if err != nil {
		return nil, err
	}

	aead, err := newAESGCM(key)
	if err != nil {
		return nil, err
	}

	plain, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt envelope: %w", err)
	}

	return plain, nil
}

// DeriveTransportKey derives the response AES-256-GCM key from the MLKEM1024-P384 shared secret
func DeriveTransportKey(sharedSecret []byte, state string) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, sharedSecret, nil, "revaulter/v2/transport/"+state, 32)
	if err != nil {
		return nil, fmt.Errorf("failed to derive transport key: %w", err)
	}
	return key, nil
}

// DeriveRequestEncKey derives the request AES-256-GCM key from the MLKEM1024-P384 shared secret
func DeriveRequestEncKey(sharedSecret []byte) ([]byte, error) {
	key, err := hkdf.Key(sha256.New, sharedSecret, nil, "revaulter/v2/request-enc", 32)
	if err != nil {
		return nil, fmt.Errorf("failed to derive request encryption key: %w", err)
	}
	return key, nil
}

// EncryptRequestPayload encrypts the inner request payload to the user's MLKEM1024-P384 request key
func EncryptRequestPayload(
	peer *mlkem1024p384.PublicKey,
	payload protocolv2.RequestPayloadInner,
	aad []byte,
) (kemCiphertextB64 string, nonceB64 string, ciphertextB64 string, err error) {
	if peer == nil {
		return "", "", "", errors.New("missing request encryption key")
	}

	sharedSecret, kemCiphertext, err := peer.Encapsulate()
	if err != nil {
		return "", "", "", fmt.Errorf("MLKEM1024-P384 encapsulation failed: %w", err)
	}

	aesKey, err := DeriveRequestEncKey(sharedSecret)
	if err != nil {
		return "", "", "", err
	}

	gcm, err := newAESGCM(aesKey)
	if err != nil {
		return "", "", "", err
	}

	// Get a random nonce
	nonce := make([]byte, gcm.NonceSize())
	_, err = io.ReadFull(rand.Reader, nonce)
	if err != nil {
		return "", "", "", err
	}

	// Serialize payload to JSON
	plaintext, err := json.Marshal(payload)
	if err != nil {
		return "", "", "", fmt.Errorf("failed to serialize payload: %w", err)
	}

	// Encrypt
	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	kemCiphertextB64 = base64.RawURLEncoding.EncodeToString(kemCiphertext)
	nonceB64 = base64.RawURLEncoding.EncodeToString(nonce)
	ciphertextB64 = base64.RawURLEncoding.EncodeToString(ciphertext)

	return kemCiphertextB64, nonceB64, ciphertextB64, nil
}

func newAESGCM(key []byte) (cipher.AEAD, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}
