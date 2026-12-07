package protocolv2

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/utils"
)

// TransportAlg is the requestEncAlg and transportAlg identifier for MLKEM1024-P384 + HKDF-SHA256 + AES-256-GCM envelopes
// Note: changing it requires bumping PubkeyBundleVersion too, so stored bundles signed for the old algorithm stop being served instead of failing signature verification
// The same change needs a migration that clears the stored request keys, or POST /v2/auth/pubkey-bundle must allow replacing a key with an older bundle version
const TransportAlg = "mlkem1024p384+a256gcm"

// AES-256-GCM nonce and tag byte lengths for request and response envelopes
const (
	EnvelopeNonceSize = 12
	EnvelopeTagSize   = 16
)

// Operation identifiers used in RequestCreateBody
const (
	OperationEncrypt = "encrypt"
	OperationDecrypt = "decrypt"
	OperationSign    = "sign"
)

// MaxNoteLength is the maximum length for the user-facing request note
const MaxNoteLength = 80

// MaxEnvelopeCiphertextSize is the maximum size, in bytes, of the decoded ciphertext in a request or response envelope
// Clients limit the value and the additional data of an operation to 100 KB each, and the encrypted payload carries both base64-encoded, together with the client's transport keys, so this allows for both at their maximum size
const MaxEnvelopeCiphertextSize = 300 << 10

var ErrEnvelopeCiphertextTooLarge = fmt.Errorf("ciphertext cannot be larger than %d KB", MaxEnvelopeCiphertextSize>>10)

const (
	// SigningAlgES256 is the JWA identifier for ECDSA using P-256 with SHA-256
	SigningAlgES256 = "ES256"

	// SigningAlgES384 is the JWA identifier for ECDSA using P-384 with SHA-384
	SigningAlgES384 = "ES384"

	// SigningAlgES512 is the JWA identifier for ECDSA using P-521 with SHA-512
	SigningAlgES512 = "ES512"

	// SigningAlgEd25519 is pure Ed25519 (PureEdDSA / RFC 8032)
	SigningAlgEd25519 = "Ed25519"

	// SigningAlgEd25519ph is Ed25519ph (HashEdDSA / RFC 8032, SHA-512 prehash)
	SigningAlgEd25519ph = "Ed25519ph"

	// SigningAlgMLDSA44 is ML-DSA-44 (FIPS 204), signing with an empty context, as in JOSE
	SigningAlgMLDSA44 = "ML-DSA-44"

	// SigningAlgMLDSA65 is ML-DSA-65 (FIPS 204), signing with an empty context, as in JOSE
	SigningAlgMLDSA65 = "ML-DSA-65"

	// SigningAlgMLDSA87 is ML-DSA-87 (FIPS 204), signing with an empty context, as in JOSE
	SigningAlgMLDSA87 = "ML-DSA-87"
)

// SigningAlgorithms returns the canonical forms of every signing algorithm NormalizeSigningAlgorithm accepts, in the order apps list them
func SigningAlgorithms() []string {
	return []string{
		SigningAlgES256,
		SigningAlgES384,
		SigningAlgES512,
		SigningAlgEd25519,
		SigningAlgEd25519ph,
		SigningAlgMLDSA44,
		SigningAlgMLDSA65,
		SigningAlgMLDSA87,
	}
}

// IsSupportedSigningAlgorithm reports whether alg is a signing algorithm supported by the server for the "sign" operation
// Comparison is case-insensitive; callers that need the canonical (uppercase) form should use NormalizeSigningAlgorithm
func IsSupportedSigningAlgorithm(alg string) bool {
	_, ok := NormalizeSigningAlgorithm(alg)
	return ok
}

// NormalizeSigningAlgorithm returns the canonical form of a supported signing algorithm and reports whether the input was supported
// All downstream consumers (HKDF info, AAD, JWS headers) should use the canonical form so the same string flows through every layer
func NormalizeSigningAlgorithm(alg string) (canonical string, ok bool) {
	switch strings.ToUpper(alg) {
	case SigningAlgES256:
		return SigningAlgES256, true
	case SigningAlgES384:
		return SigningAlgES384, true
	case SigningAlgES512:
		return SigningAlgES512, true

	// Match uppercase forms explicitly because the canonical constants have mixed case
	case "ED25519":
		return SigningAlgEd25519, true
	case "ED25519PH":
		return SigningAlgEd25519ph, true

	// For ML-DSA, we accept without hypens too
	case SigningAlgMLDSA44, "MLDSA44":
		return SigningAlgMLDSA44, true
	case SigningAlgMLDSA65, "MLDSA65":
		return SigningAlgMLDSA65, true
	case SigningAlgMLDSA87, "MLDSA87":
		return SigningAlgMLDSA87, true

	default:
		return "", false
	}
}

// IsSupportedEncryptionAlgorithm reports whether alg is an encryption algorithm accepted by the server for the "encrypt" / "decrypt" operations
func IsSupportedEncryptionAlgorithm(alg string) bool {
	_, ok := NormalizeEncryptionAlgorithm(alg)
	return ok
}

type RequestCreateBody struct {
	KeyLabel  string `json:"keyLabel,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`

	Timeout string `json:"timeout,omitempty"`
	Note    string `json:"note,omitempty"`

	// E2EE envelope (opaque to server)
	RequestEncAlg         string `json:"requestEncAlg"`
	KemCiphertext         string `json:"kemCiphertext"`
	EncryptedPayloadNonce string `json:"encryptedPayloadNonce"`
	EncryptedPayload      string `json:"encryptedPayload"`
}

// ValidateNote validates the Note property
func (r *RequestCreateBody) ValidateNote() bool {
	for i := range len(r.Note) {
		ch := r.Note[i]
		if (ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') {
			continue
		}
		switch ch {
		case ' ', '.', '/', '_', '-':
			continue
		default:
			return false
		}
	}

	return true
}

// MaxKeyLabelLength is the maximum length of a v2 key label
// 24 chars is enough for human-readable labels and short enough that the value can be used in tight UI rows or log lines without truncation
const MaxKeyLabelLength = 24

// NormalizeAndValidateKeyLabel checks that a key label is well-formed and returns its canonical form
// Allowed: `[A-Za-z0-9_-.+]{1,MaxKeyLabelLength}“
// The result is lowercased
func NormalizeAndValidateKeyLabel(label string) (string, bool) {
	if label == "" || len(label) > MaxKeyLabelLength {
		return "", false
	}

	out := make([]byte, len(label))
	for i := range len(label) {
		ch := label[i]
		switch {
		case ch >= 'a' && ch <= 'z':
			out[i] = ch
		case ch >= 'A' && ch <= 'Z':
			// Fold to lowercase so 'A' and 'a' canonicalize to the same byte
			out[i] = ch + ('a' - 'A')
		case ch >= '0' && ch <= '9':
			out[i] = ch
		case ch == '_' || ch == '-' || ch == '.' || ch == '+':
			out[i] = ch
		default:
			return "", false
		}
	}

	return string(out), true
}

// GetTimeout returns the request timeout as a time.Duration
func (r *RequestCreateBody) GetTimeout() time.Duration {
	if r.Timeout == "" {
		return 0
	}

	timeoutInt, err := strconv.Atoi(r.Timeout)
	if err == nil && timeoutInt > 0 {
		return time.Duration(timeoutInt) * time.Second
	}

	d, err := time.ParseDuration(r.Timeout)
	if err == nil && d >= time.Second {
		return d
	}

	return 0
}

// RequestPayloadInner is the plaintext payload encrypted inside the E2EE envelope
// It is serialized to JSON by the CLI before encryption and deserialized by the browser after decryption
type RequestPayloadInner struct {
	Value              string           `json:"value,omitempty"`
	Nonce              string           `json:"nonce,omitempty"`
	Tag                string           `json:"tag,omitempty"`
	AdditionalData     string           `json:"additionalData,omitempty"`
	ClientTransportKey string           `json:"clientTransportKey"`
	VerificationCode   VerificationCode `json:"verificationCode,omitempty"`
}

// RequestEncEnvelope is the E2EE envelope stored by the server and forwarded to the browser
// The server cannot decrypt it
type RequestEncEnvelope struct {
	KemCiphertext string `json:"kemCiphertext"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
}

type ResponseEnvelope struct {
	TransportAlg  string `json:"transportAlg"`
	KemCiphertext string `json:"kemCiphertext"`
	Nonce         string `json:"nonce"`
	Ciphertext    string `json:"ciphertext"`
	ResultType    string `json:"resultType,omitempty"`
}

// Validate checks the response envelope and normalizes its base64 fields to unpadded base64url
func (env *ResponseEnvelope) Validate() error {
	if env.TransportAlg != TransportAlg {
		return errors.New("unsupported transportAlg")
	}

	kemCiphertext, nonce, ciphertext, err := ValidateEnvelopeFields(env.KemCiphertext, env.Nonce, env.Ciphertext)
	if err != nil {
		return err
	}

	env.KemCiphertext = kemCiphertext
	env.Nonce = nonce
	env.Ciphertext = ciphertext

	return nil
}

// ValidateEnvelopeFields checks envelope field sizes and normalizes them to unpadded base64url
func ValidateEnvelopeFields(kemCiphertext, nonce, ciphertext string) (kemCiphertextB64 string, nonceB64 string, ciphertextB64 string, err error) {
	// Reject oversized inputs before base64 decoding, using StdEncoding.EncodedLen to allow optional padding
	if len(ciphertext) > base64.StdEncoding.EncodedLen(MaxEnvelopeCiphertextSize) {
		return "", "", "", ErrEnvelopeCiphertextTooLarge
	}

	kemCiphertextBytes, err := utils.DecodeBase64String(kemCiphertext)
	if err != nil {
		return "", "", "", errors.New("invalid kemCiphertext format")
	}
	if len(kemCiphertextBytes) != mlkem1024p384.CiphertextSize {
		return "", "", "", fmt.Errorf("kemCiphertext must be %d bytes", mlkem1024p384.CiphertextSize)
	}

	nonceBytes, err := utils.DecodeBase64String(nonce)
	if err != nil {
		return "", "", "", errors.New("invalid nonce format")
	}
	if len(nonceBytes) != EnvelopeNonceSize {
		return "", "", "", fmt.Errorf("nonce must be %d bytes", EnvelopeNonceSize)
	}

	ciphertextBytes, err := utils.DecodeBase64String(ciphertext)
	if err != nil {
		return "", "", "", errors.New("invalid ciphertext format")
	}
	if len(ciphertextBytes) < EnvelopeTagSize {
		return "", "", "", fmt.Errorf("ciphertext must be at least %d bytes", EnvelopeTagSize)
	}
	if len(ciphertextBytes) > MaxEnvelopeCiphertextSize {
		return "", "", "", ErrEnvelopeCiphertextTooLarge
	}

	kemCiphertextB64 = base64.RawURLEncoding.EncodeToString(kemCiphertextBytes)
	nonceB64 = base64.RawURLEncoding.EncodeToString(nonceBytes)
	ciphertextB64 = base64.RawURLEncoding.EncodeToString(ciphertextBytes)
	return kemCiphertextB64, nonceB64, ciphertextB64, nil
}

// RequestCreateResponse is the response to a request to create an operation
type RequestCreateResponse struct {
	State   string `json:"state"`
	Pending bool   `json:"pending"`
	// ResultToken authenticates calls to retrieve the result of this request only
	// Unlike the request credential, it stays valid until the request is completed or expires, so clients can keep polling after a short-lived JWT expires
	// Servers that predate result tokens omit it
	ResultToken string `json:"resultToken,omitempty"`
}

type RequestResultResponse struct {
	State            string            `json:"state"`
	Pending          bool              `json:"pending,omitempty"`
	Done             bool              `json:"done,omitempty"`
	Failed           bool              `json:"failed,omitempty"`
	ResponseEnvelope *ResponseEnvelope `json:"responseEnvelope,omitempty"`
	Error            string            `json:"error,omitempty"`
	// Reason says why a failed request ended: RequestResultReasonCanceled or RequestResultReasonExpired
	Reason string `json:"reason,omitempty"`
}

const (
	// RequestResultReasonCanceled is the reason of a request the user declined
	RequestResultReasonCanceled = "canceled"
	// RequestResultReasonExpired is the reason of a request that expired before the user approved it
	RequestResultReasonExpired = "expired"
)
