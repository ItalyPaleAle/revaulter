//go:build unit

// Package testdata holds fixtures that are shared across test suites, including across languages
package testdata

import (
	_ "embed"
	"encoding/json"
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

//go:embed protocol-canonical-vectors.json
var canonicalVectorsJSON []byte

// SigningJwk is the subset of a signing JWK the thumbprint vectors carry
// Y is empty for OKP (Ed25519) keys
type SigningJwk struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type ES384JwkVector struct {
	Name          string                     `json:"name"`
	JWK           protocolv2.ECP384PublicJWK `json:"jwk"`
	CanonicalBody string                     `json:"canonicalBody"`
}

type AttestationVector struct {
	Name          string                        `json:"name"`
	Payload       protocolv2.AttestationPayload `json:"payload"`
	CanonicalBody string                        `json:"canonicalBody"`
	Message       string                        `json:"message"`
}

type PubkeyBundleVector struct {
	Name          string                         `json:"name"`
	Payload       protocolv2.PubkeyBundlePayload `json:"payload"`
	CanonicalBody string                         `json:"canonicalBody"`
	Message       string                         `json:"message"`
}

type SigningKeyPublicationVector struct {
	Name          string                                  `json:"name"`
	Payload       protocolv2.SigningKeyPublicationPayload `json:"payload"`
	CanonicalBody string                                  `json:"canonicalBody"`
	Message       string                                  `json:"message"`
}

// SigningKeyPossessionVector is a proof of possession made by a fixed signing key, so both implementations are checked to sign and verify the same bytes
// The signatures are deterministic: RFC 6979 for ES256, and RFC 8032 for Ed25519 and Ed25519ph
type SigningKeyPossessionVector struct {
	Name string `json:"name"`
	// Base64url-encoded P-256 scalar or Ed25519 seed
	SecretKey     string                                  `json:"secretKey"`
	JWK           json.RawMessage                         `json:"jwk"`
	Payload       protocolv2.SigningKeyPublicationPayload `json:"payload"`
	CanonicalBody string                                  `json:"canonicalBody"`
	Message       string                                  `json:"message"`
	// Base64url-encoded signature
	Signature string `json:"signature"`
}

// WrappedKeyUpdateVector also carries the wrappers, so both implementations are checked to hash them the same way
type WrappedKeyUpdateVector struct {
	Name              string                             `json:"name"`
	WrappedPrimaryKey string                             `json:"wrappedPrimaryKey"`
	WrappedAnchorKey  string                             `json:"wrappedAnchorKey"`
	Payload           protocolv2.WrappedKeyUpdatePayload `json:"payload"`
	CanonicalBody     string                             `json:"canonicalBody"`
	Message           string                             `json:"message"`
}

type TransportAadVector struct {
	Name      string `json:"name"`
	State     string `json:"state"`
	Operation string `json:"operation"`
	Algorithm string `json:"algorithm"`
	Aad       string `json:"aad"`
}

type RequestEncAadVector struct {
	Name      string `json:"name"`
	Algorithm string `json:"algorithm"`
	KeyLabel  string `json:"keyLabel"`
	Operation string `json:"operation"`
	Aad       string `json:"aad"`
}

// RequestEncKeyVector is a primary key and the X-Wing request key derived from it
// Binary values are base64url-encoded
type RequestEncKeyVector struct {
	Name       string `json:"name"`
	UserID     string `json:"userId"`
	PrimaryKey string `json:"primaryKey"`
	Seed       string `json:"seed"`
	PublicKey  string `json:"publicKey"`
}

// RequestEnvelopeVector is a request envelope encrypted to the request key derived from PrimaryKey, and the JSON payload it contains
type RequestEnvelopeVector struct {
	Name          string `json:"name"`
	UserID        string `json:"userId"`
	PrimaryKey    string `json:"primaryKey"`
	Algorithm     string `json:"algorithm"`
	KeyLabel      string `json:"keyLabel"`
	Operation     string `json:"operation"`
	KemCiphertext string `json:"kemCiphertext"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
	Plaintext     string `json:"plaintext"`
}

// ResponseEnvelopeVector is a response envelope encrypted to the transport key with the given X-Wing seed, and the payload it contains
type ResponseEnvelopeVector struct {
	Name          string                      `json:"name"`
	TransportSeed string                      `json:"transportSeed"`
	State         string                      `json:"state"`
	Algorithm     string                      `json:"algorithm"`
	Operation     string                      `json:"operation"`
	Envelope      protocolv2.ResponseEnvelope `json:"envelope"`
	Plaintext     string                      `json:"plaintext"`
}

type JwkThumbprintVector struct {
	Name         string     `json:"name"`
	JWK          SigningJwk `json:"jwk"`
	CanonicalJwk string     `json:"canonicalJwk"`
	Thumbprint   string     `json:"thumbprint"`
}

// KeyLabelVector is a key label and its canonical form
// Canonical is nil when the label must be rejected
type KeyLabelVector struct {
	Name      string  `json:"name"`
	Input     string  `json:"input"`
	Canonical *string `json:"canonical"`
}

// VerificationCodeVector is a verification code and how it's displayed
// Text and Emoji are nil when the code must be rejected
type VerificationCodeVector struct {
	Name  string  `json:"name"`
	Input string  `json:"input"`
	Text  *string `json:"text"`
	Emoji *string `json:"emoji"`
}

// CanonicalVectors holds every byte string that the Go and TypeScript implementations must construct identically
// The TypeScript suite in client/web/src/lib/canonical-vectors.test.ts reads the same JSON file, so a change on either side that is not mirrored in the other breaks both test suites rather than silently producing signatures the other cannot verify
type CanonicalVectors struct {
	ES384JwkCanonicalBody []ES384JwkVector              `json:"es384JwkCanonicalBody"`
	Attestation           []AttestationVector           `json:"attestation"`
	PubkeyBundle          []PubkeyBundleVector          `json:"pubkeyBundle"`
	SigningKeyPublication []SigningKeyPublicationVector `json:"signingKeyPublication"`
	SigningKeyPossession  []SigningKeyPossessionVector  `json:"signingKeyPossession"`
	WrappedKeyUpdate      []WrappedKeyUpdateVector      `json:"wrappedKeyUpdate"`
	TransportAad          []TransportAadVector          `json:"transportAad"`
	RequestEncAad         []RequestEncAadVector         `json:"requestEncAad"`
	RequestEncKey         []RequestEncKeyVector         `json:"requestEncKey"`
	RequestEnvelope       []RequestEnvelopeVector       `json:"requestEnvelope"`
	ResponseEnvelope      []ResponseEnvelopeVector      `json:"responseEnvelope"`
	JwkThumbprint         []JwkThumbprintVector         `json:"jwkThumbprint"`
	KeyLabel              []KeyLabelVector              `json:"keyLabel"`
	VerificationCode      []VerificationCodeVector      `json:"verificationCode"`
	// Every emoji a verification code can be displayed with, in order, separated by spaces
	VerificationCodeEmojis string `json:"verificationCodeEmojis"`
}

// LoadCanonicalVectors parses the embedded shared test vectors
func LoadCanonicalVectors() (CanonicalVectors, error) {
	var v CanonicalVectors
	err := json.Unmarshal(canonicalVectorsJSON, &v)
	if err != nil {
		return CanonicalVectors{}, fmt.Errorf("failed to parse the shared canonical vectors: %w", err)
	}

	return v, nil
}
