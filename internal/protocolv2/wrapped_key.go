package protocolv2

import (
	"bytes"
	"crypto/ecdh"
	"crypto/mlkem"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"

	"github.com/italypaleale/revaulter/internal/utils"
)

// WrappedPrimaryKeyAADFmt is the AES-GCM additional data of every wrapped primary key
const WrappedPrimaryKeyAADFmt = "revaulter/v2/wrapped-primary-key\nuserId=%s\nv=1"

// WrappedPrimaryKeyVersion is the only envelope version in use
const WrappedPrimaryKeyVersion = 1

// WrappedKeyKindDevice marks an envelope that a device unwraps with its Secure Enclave keys (passkey envelopes have no kind)
const WrappedKeyKindDevice = "device"

// Envelope parsing limits
// The Argon2id caps keep a malicious server from making clients do unbounded work, allowing up to 4x the cost of new envelopes (m=128 MiB, t=4, p=1)
// Keep them in sync with client/web/src/lib/crypto.ts and internal/server/wrapped-primary-key.go
const (
	MaxArgon2idMemoryKiB   = 256 << 10 // 256 MiB
	MaxArgon2idIterations  = 8
	MaxArgon2idParallelism = 4

	argon2idSaltSize = 16

	// MaxWrappedPrimaryKeyLength bounds the encoded envelope (about 2 KB with a device's MLKEM768-P256 ciphertext)
	MaxWrappedPrimaryKeyLength = 8 << 10

	wrappedPrimaryKeyNonceSize = 12
	// wrappedPrimaryKeyCiphertextSize is a 32-byte primary key and a 16-byte AES-GCM tag
	wrappedPrimaryKeyCiphertextSize = 32 + 16
)

// Argon2idParams are an envelope's password-stretching parameters, with M in KiB
type Argon2idParams struct {
	M    uint32 `json:"m"`
	T    uint32 `json:"t"`
	P    uint8  `json:"p"`
	Salt string `json:"salt"`
}

// WrappedPrimaryKeyEnvelope is the decoded base64url(JSON) form of a credential's wrapped primary key
// Device envelopes add the MLKEM768-P256 ciphertext that the device decapsulates to derive its unwrapping secret
type WrappedPrimaryKeyEnvelope struct {
	V                int             `json:"v"`
	Kind             string          `json:"kind,omitempty"`
	PasswordRequired bool            `json:"passwordRequired"`
	Argon2id         *Argon2idParams `json:"argon2id,omitempty"`
	KemCt            string          `json:"kemCt,omitempty"`
	Nonce            string          `json:"nonce"`
	Ciphertext       string          `json:"ciphertext"`
}

type wrappedPrimaryKeyEnvelopeWire struct {
	V                int             `json:"v"`
	Kind             string          `json:"kind,omitempty"`
	PasswordRequired *bool           `json:"passwordRequired"`
	Argon2id         *Argon2idParams `json:"argon2id,omitempty"`
	KemCt            string          `json:"kemCt,omitempty"`
	Nonce            string          `json:"nonce"`
	Ciphertext       string          `json:"ciphertext"`
}

// ParseWrappedPrimaryKeyEnvelope decodes and validates a wrapped primary key envelope
// It checks only the structure, since decrypting needs the credential's secret
func ParseWrappedPrimaryKeyEnvelope(wrapped string) (*WrappedPrimaryKeyEnvelope, error) {
	if wrapped == "" {
		return nil, errors.New("wrapped primary key is empty")
	}
	if len(wrapped) > MaxWrappedPrimaryKeyLength {
		return nil, fmt.Errorf("wrapped primary key must be at most %d characters", MaxWrappedPrimaryKeyLength)
	}

	raw, err := utils.DecodeBase64URLCanonical(wrapped)
	if err != nil {
		return nil, fmt.Errorf("wrapped primary key is not valid base64url: %w", err)
	}

	// Decode strictly, as the server does for passkey envelopes
	var wire wrappedPrimaryKeyEnvelopeWire
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	err = dec.Decode(&wire)
	if err != nil {
		return nil, fmt.Errorf("wrapped primary key is not a valid envelope: %w", err)
	}
	_, err = dec.Token()
	if !errors.Is(err, io.EOF) {
		return nil, errors.New("wrapped primary key has data after the envelope")
	}
	if wire.PasswordRequired == nil {
		return nil, errors.New("wrapped primary key is not a valid envelope: passwordRequired is required")
	}

	env := WrappedPrimaryKeyEnvelope{
		V:                wire.V,
		Kind:             wire.Kind,
		PasswordRequired: *wire.PasswordRequired,
		Argon2id:         wire.Argon2id,
		KemCt:            wire.KemCt,
		Nonce:            wire.Nonce,
		Ciphertext:       wire.Ciphertext,
	}

	err = env.Validate()
	if err != nil {
		return nil, err
	}

	return &env, nil
}

// Encode returns the base64url(JSON) form of the envelope after validating it
func (e *WrappedPrimaryKeyEnvelope) Encode() (string, error) {
	err := e.Validate()
	if err != nil {
		return "", err
	}

	raw, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("failed to encode envelope: %w", err)
	}

	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// IsDevice reports whether the envelope belongs to a device credential
func (e *WrappedPrimaryKeyEnvelope) IsDevice() bool {
	return e.Kind == WrappedKeyKindDevice
}

// Validate checks the envelope's version, kind, Argon2id parameters and field sizes
func (e *WrappedPrimaryKeyEnvelope) Validate() error {
	if e.V != WrappedPrimaryKeyVersion {
		return fmt.Errorf("unsupported wrapped primary key version %d", e.V)
	}

	switch e.Kind {
	case "":
		if e.KemCt != "" {
			return errors.New("kemCt is only allowed in device envelopes")
		}
	case WrappedKeyKindDevice:
		kemCt, err := decodeBase64Field("kemCt", e.KemCt, DeviceKEMCiphertextSize)
		if err != nil {
			return err
		}

		// The device can only decapsulate if the trailing ephemeral P-256 key is on the curve
		_, err = ecdh.P256().NewPublicKey(kemCt[mlkem.CiphertextSize768:])
		if err != nil {
			return fmt.Errorf("kemCt does not end with a valid P-256 public key: %w", err)
		}
	default:
		return fmt.Errorf("unsupported wrapped primary key kind %q", e.Kind)
	}

	if e.PasswordRequired != (e.Argon2id != nil) {
		return errors.New("argon2id parameters must be present exactly when a password is required")
	}
	if e.Argon2id != nil {
		err := e.Argon2id.Validate()
		if err != nil {
			return err
		}
	}

	_, err := decodeBase64Field("nonce", e.Nonce, wrappedPrimaryKeyNonceSize)
	if err != nil {
		return err
	}

	_, err = decodeBase64Field("ciphertext", e.Ciphertext, wrappedPrimaryKeyCiphertextSize)
	if err != nil {
		return err
	}

	return nil
}

// Validate checks the Argon2id parameters against the specification's minimums and this package's caps
func (p *Argon2idParams) Validate() error {
	if p.P < 1 || p.P > MaxArgon2idParallelism {
		return fmt.Errorf("argon2id parallelism must be between 1 and %d, got %d", MaxArgon2idParallelism, p.P)
	}
	if p.T < 1 || p.T > MaxArgon2idIterations {
		return fmt.Errorf("argon2id iterations must be between 1 and %d, got %d", MaxArgon2idIterations, p.T)
	}

	// The Argon2 specification requires at least 8 KiB per lane
	if p.M < 8*uint32(p.P) || p.M > MaxArgon2idMemoryKiB {
		return fmt.Errorf("argon2id memory must be between %d and %d KiB, got %d", 8*uint32(p.P), MaxArgon2idMemoryKiB, p.M)
	}

	_, err := decodeBase64Field("argon2id salt", p.Salt, argon2idSaltSize)
	if err != nil {
		return err
	}

	return nil
}
