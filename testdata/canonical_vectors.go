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

// SigningKeyPossessionVector holds deterministic proof-of-possession vectors (RFC 6979 ES256 and RFC 8032 Ed25519/Ed25519ph)
type SigningKeyPossessionVector struct {
	Name string `json:"name"`
	// Base64url-encoded P-256 scalar or Ed25519 seed
	SecretKey     string                                  `json:"secretKey"`
	JWK           json.RawMessage                         `json:"jwk"`
	Payload       protocolv2.SigningKeyPublicationPayload `json:"payload"`
	CanonicalBody string                                  `json:"canonicalBody"`
	Message       string                                  `json:"message"`
	Signature     string                                  `json:"signature"`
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

// RequestEncKeyVector is a primary key and the MLKEM1024-P384 request key derived from it
// Binary values are base64url-encoded
type RequestEncKeyVector struct {
	Name       string `json:"name"`
	UserID     string `json:"userId"`
	PrimaryKey string `json:"primaryKey"`
	Seed       string `json:"seed"`
	PublicKey  string `json:"publicKey"`
}

// RequestEnvelopeVector holds an encrypted request envelope and its expected JSON plaintext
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

// ResponseEnvelopeVector holds an encrypted response envelope and its expected plaintext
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

// VerificationCodeVector holds a verification code input and expected display strings (nil when invalid)
type VerificationCodeVector struct {
	Name  string  `json:"name"`
	Input string  `json:"input"`
	Text  *string `json:"text"`
	Emoji *string `json:"emoji"`
}

type DevicePublicKeysVector struct {
	Name          string                      `json:"name"`
	Keys          protocolv2.DevicePublicKeys `json:"keys"`
	CanonicalBody string                      `json:"canonicalBody"`
	Hash          string                      `json:"hash"`
}

type AttestationV2Vector struct {
	Name          string                          `json:"name"`
	Payload       protocolv2.AttestationPayloadV2 `json:"payload"`
	CanonicalBody string                          `json:"canonicalBody"`
	Message       string                          `json:"message"`
}

type DeviceLoginVector struct {
	Name          string                        `json:"name"`
	Payload       protocolv2.DeviceLoginPayload `json:"payload"`
	CanonicalBody string                        `json:"canonicalBody"`
	Message       string                        `json:"message"`
}

type DeviceReauthVector struct {
	Name          string                         `json:"name"`
	Payload       protocolv2.DeviceReauthPayload `json:"payload"`
	CanonicalBody string                         `json:"canonicalBody"`
	Message       string                         `json:"message"`
}

type DeviceUnlockInfoVector struct {
	Name         string `json:"name"`
	UserID       string `json:"userId"`
	CredentialID string `json:"credentialId"`
	Info         string `json:"info"`
}

type PairingPayloadVector struct {
	Name          string                    `json:"name"`
	Payload       protocolv2.PairingPayload `json:"payload"`
	CanonicalBody string                    `json:"canonicalBody"`
	Text          string                    `json:"text"`
	Link          string                    `json:"link"`
}

type PairingMACKeyVector struct {
	Name      string `json:"name"`
	Secret    string `json:"secret"`
	SessionID string `json:"sessionId"`
	Info      string `json:"info"`
	MACKey    string `json:"macKey"`
}

type PairingTranscriptVector struct {
	Name       string                       `json:"name"`
	Transcript protocolv2.PairingTranscript `json:"transcript"`
	Message    string                       `json:"message"`
	MACKey     string                       `json:"macKey"`
	MAC        string                       `json:"mac"`
}

type PairingNonceVector struct {
	Name    string                         `json:"name"`
	Payload protocolv2.PairingNoncePayload `json:"payload"`
	Message string                         `json:"message"`
	MACKey  string                         `json:"macKey"`
	MAC     string                         `json:"mac"`
	Code    string                         `json:"code"`
}

type PairingNonceSignatureVector struct {
	Name    string                                  `json:"name"`
	Payload protocolv2.PairingNonceSignaturePayload `json:"payload"`
	Message string                                  `json:"message"`
}

// WrappingKeyVector is a credential secret and optional password, and the wrapping key the web client derives from them
// Argon2id is nil without a password, and binary values are base64url-encoded
type WrappingKeyVector struct {
	Name        string                     `json:"name"`
	UserID      string                     `json:"userId"`
	Secret      string                     `json:"secret"`
	Password    string                     `json:"password"`
	Argon2id    *protocolv2.Argon2idParams `json:"argon2id,omitempty"`
	WrappingKey string                     `json:"wrappingKey"`
}

// DerivationVector is a primary key and the public keys and operation keys the web client derives from it
type DerivationVector struct {
	Name                string                `json:"name"`
	UserID              string                `json:"userId"`
	PrimaryKey          string                `json:"primaryKey"`
	RequestEncPublicKey string                `json:"requestEncPublicKey"`
	OperationKeys       []OperationKeyVector  `json:"operationKeys"`
	SigningKeys         []SigningKeyJwkVector `json:"signingKeys"`
}

type OperationKeyVector struct {
	KeyLabel  string `json:"keyLabel"`
	Algorithm string `json:"algorithm"`
	Key       string `json:"key"`
}

type SigningKeyJwkVector struct {
	KeyLabel   string          `json:"keyLabel"`
	Algorithm  string          `json:"algorithm"`
	JWK        json.RawMessage `json:"jwk"`
	Thumbprint string          `json:"thumbprint"`
	PEM        string          `json:"pem"`
}

// WrappedKeysVector holds a passkey's wrapped primary key and wrapped anchor key, made by the web client with random nonces and a random anchor
// PRFSecret is the passkey's PRF output, and the password is empty when the wrappers don't use one
type WrappedKeysVector struct {
	Name              string `json:"name"`
	UserID            string `json:"userId"`
	PRFSecret         string `json:"prfSecret"`
	Password          string `json:"password"`
	PrimaryKey        string `json:"primaryKey"`
	AnchorFingerprint string `json:"anchorFingerprint"`
	WrappedPrimaryKey string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey  string `json:"wrappedAnchorKey"`
}

// DeviceWrappedKeysVector holds a device's wrapped primary key and wrapped anchor key, made by the web client for software device keys
// SoftwareKeyHandles are the device's private keys in the format devicekeys.LoadSoftwareKeys reads, and the attestation is the device's v2 attestation signed by the anchor
// The password is empty when the wrappers don't use one
type DeviceWrappedKeysVector struct {
	Name                        string                      `json:"name"`
	UserID                      string                      `json:"userId"`
	CredentialID                string                      `json:"credentialId"`
	Password                    string                      `json:"password"`
	PrimaryKey                  string                      `json:"primaryKey"`
	AnchorFingerprint           string                      `json:"anchorFingerprint"`
	SoftwareKeyHandles          string                      `json:"softwareKeyHandles"`
	PublicKeys                  protocolv2.DevicePublicKeys `json:"publicKeys"`
	WrappedPrimaryKey           string                      `json:"wrappedPrimaryKey"`
	WrappedAnchorKey            string                      `json:"wrappedAnchorKey"`
	AttestationPayload          string                      `json:"attestationPayload"`
	AttestationSignatureEs384   string                      `json:"attestationSignatureEs384"`
	AttestationSignatureMldsa87 string                      `json:"attestationSignatureMldsa87"`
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
	// Space-separated table of verification code emojis, in index order
	VerificationCodeEmojis string `json:"verificationCodeEmojis"`

	DevicePublicKeys  []DevicePublicKeysVector  `json:"devicePublicKeys"`
	AttestationV2     []AttestationV2Vector     `json:"attestationV2"`
	DeviceLogin       []DeviceLoginVector       `json:"deviceLogin"`
	DeviceReauth      []DeviceReauthVector      `json:"deviceReauth"`
	DeviceUnlockInfo  []DeviceUnlockInfoVector  `json:"deviceUnlockInfo"`
	PairingPayload    []PairingPayloadVector    `json:"pairingPayload"`
	PairingMACKey     []PairingMACKeyVector     `json:"pairingMacKey"`
	PairingTranscript []PairingTranscriptVector `json:"pairingTranscript"`
	PairingNonce      []PairingNonceVector      `json:"pairingNonce"`
	// Anchor signatures are randomized, so this covers only the message the anchor signs
	PairingNonceSignature []PairingNonceSignatureVector `json:"pairingNonceSignature"`

	// The key hierarchy sections are made by client/web/scripts/client-lib-vectors.gen.test.ts
	WrappingKey       []WrappingKeyVector       `json:"wrappingKey"`
	Derivation        []DerivationVector        `json:"derivation"`
	WrappedKeys       []WrappedKeysVector       `json:"wrappedKeys"`
	DeviceWrappedKeys []DeviceWrappedKeysVector `json:"deviceWrappedKeys"`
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
