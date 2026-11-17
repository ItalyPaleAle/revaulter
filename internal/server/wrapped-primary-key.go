package server

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// Wrapped primary key envelope schema: compact JSON, base64url-encoded
// Keep in sync with wrapPrimaryKey and parseWrappedPrimaryKeyEnvelope in client/web/src/lib/crypto.ts
const (
	// Maximum length of the base64url-encoded envelope
	wrappedPrimaryKeyMaxLength = 512
	wrappedPrimaryKeyVersion   = 1
	wrappedPrimaryKeyNonceSize = 12
	// The 32-byte primary key, followed by the 16-byte AES-GCM tag
	wrappedPrimaryKeyCiphertextSize = 32 + 16
	wrappedPrimaryKeySaltSize       = 16

	// Bounds for the Argon2id cost, which must match the ones the browser accepts when unwrapping, in client/web/src/lib/crypto.ts
	wrappedPrimaryKeyMaxArgon2idMemoryKiB   = 256 << 10 // 256 MiB
	wrappedPrimaryKeyMaxArgon2idIterations  = 8
	wrappedPrimaryKeyMaxArgon2idParallelism = 4
)

type wrappedPrimaryKeyEnvelope struct {
	V                int                        `json:"v"`
	PasswordRequired *bool                      `json:"passwordRequired"`
	Argon2id         *wrappedPrimaryKeyArgon2id `json:"argon2id"`
	Nonce            string                     `json:"nonce"`
	Ciphertext       string                     `json:"ciphertext"`
}

type wrappedPrimaryKeyArgon2id struct {
	M    int64  `json:"m"`
	T    int64  `json:"t"`
	P    int64  `json:"p"`
	Salt string `json:"salt"`
}

// validateWrappedPrimaryKeyEnvelope performs structural validation on a wrapped primary key
// It never decrypts the ciphertext: it only checks that the envelope is one the browser can unwrap, so a request can't replace a passkey's wrapper with a value that locks the user out
func validateWrappedPrimaryKeyEnvelope(wrapped string) error {
	if wrapped == "" {
		return errors.New("wrappedPrimaryKey is empty")
	}
	if len(wrapped) > wrappedPrimaryKeyMaxLength {
		return fmt.Errorf("wrappedPrimaryKey is longer than %d characters", wrappedPrimaryKeyMaxLength)
	}

	raw, err := base64.RawURLEncoding.DecodeString(wrapped)
	if err != nil {
		return fmt.Errorf("wrappedPrimaryKey is not valid base64url: %w", err)
	}

	var env wrappedPrimaryKeyEnvelope
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err = dec.Decode(&env)
	if err != nil {
		return fmt.Errorf("wrappedPrimaryKey is not a valid envelope: %w", err)
	}
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return errors.New("wrappedPrimaryKey has data after the envelope")
	}

	if env.V != wrappedPrimaryKeyVersion {
		return fmt.Errorf("unsupported version %d", env.V)
	}
	if env.PasswordRequired == nil {
		return errors.New("passwordRequired is missing")
	}

	err = checkBase64URLSize(env.Nonce, wrappedPrimaryKeyNonceSize)
	if err != nil {
		return fmt.Errorf("invalid nonce: %w", err)
	}
	err = checkBase64URLSize(env.Ciphertext, wrappedPrimaryKeyCiphertextSize)
	if err != nil {
		return fmt.Errorf("invalid ciphertext: %w", err)
	}

	// The Argon2id parameters are present if and only if a password is required
	if !*env.PasswordRequired {
		if env.Argon2id != nil {
			return errors.New("argon2id is set but no password is required")
		}
		return nil
	}

	a := env.Argon2id
	if a == nil {
		return errors.New("argon2id is missing but a password is required")
	}
	if a.P < 1 || a.P > wrappedPrimaryKeyMaxArgon2idParallelism {
		return errors.New("argon2id parallelism is out of range")
	}
	if a.T < 1 || a.T > wrappedPrimaryKeyMaxArgon2idIterations {
		return errors.New("argon2id iterations are out of range")
	}
	// Argon2id requires at least 8 KiB of memory per lane
	if a.M < 8*a.P || a.M > wrappedPrimaryKeyMaxArgon2idMemoryKiB {
		return errors.New("argon2id memory is out of range")
	}
	err = checkBase64URLSize(a.Salt, wrappedPrimaryKeySaltSize)
	if err != nil {
		return fmt.Errorf("invalid argon2id salt: %w", err)
	}

	return nil
}

// checkBase64URLSize checks that a value is unpadded base64url that decodes to exactly size bytes
func checkBase64URLSize(value string, size int) error {
	if value == "" {
		return errors.New("value is empty")
	}

	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil {
		return fmt.Errorf("value is not valid base64url: %w", err)
	}
	if len(decoded) != size {
		return fmt.Errorf("value must be %d bytes, got %d", size, len(decoded))
	}

	return nil
}
