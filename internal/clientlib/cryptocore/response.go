package cryptocore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"fmt"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// responseResultType is the result type of every response envelope
const responseResultType = "bytes"

// EncryptResponse encrypts a response to the requester's MLKEM1024-P384 transport key, bound to the request state
// Mirrors encryptTransportEnvelope in client/web/src/lib/crypto.ts
func EncryptResponse(state string, clientTransportKey string, plaintext []byte, aad []byte) (*protocolv2.ResponseEnvelope, error) {
	peer, err := parseTransportKey(clientTransportKey)
	if err != nil {
		return nil, err
	}

	sharedSecret, kemCiphertext, err := peer.Encapsulate()
	if err != nil {
		return nil, fmt.Errorf("MLKEM1024-P384 encapsulation failed: %w", err)
	}
	defer clear(sharedSecret)

	key, err := clientcore.DeriveTransportKey(sharedSecret, state)
	if err != nil {
		return nil, err
	}
	defer clear(key)

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, protocolv2.EnvelopeNonceSize)
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the nonce: %w", err)
	}

	return &protocolv2.ResponseEnvelope{
		TransportAlg:  protocolv2.TransportAlg,
		KemCiphertext: base64.RawURLEncoding.EncodeToString(kemCiphertext),
		Nonce:         base64.RawURLEncoding.EncodeToString(nonce),
		Ciphertext:    base64.RawURLEncoding.EncodeToString(aead.Seal(nil, nonce, plaintext, aad)),
		ResultType:    responseResultType,
	}, nil
}
