package protocolv2

import (
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/italypaleale/revaulter/internal/utils"
	"github.com/italypaleale/revaulter/internal/xwing"
)

// TransportAlg identifies how request and response envelopes are encrypted: an X-Wing (MLKEM768-X25519) shared secret, expanded with HKDF-SHA256 into an AES-256-GCM key
// It's both the requestEncAlg of request envelopes and the transportAlg of response envelopes
const TransportAlg = "xwing+a256gcm"

// Sizes of the fields of request and response envelopes
const (
	// EnvelopeNonceSize is the size of the AES-256-GCM nonce
	EnvelopeNonceSize = 12
	// EnvelopeTagSize is the size of the AES-256-GCM tag at the end of the ciphertext
	EnvelopeTagSize = 16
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

// ErrEnvelopeCiphertextTooLarge is returned by ValidateEnvelopeFields when the ciphertext is larger than MaxEnvelopeCiphertextSize
var ErrEnvelopeCiphertextTooLarge = fmt.Errorf("ciphertext cannot be larger than %d KB", MaxEnvelopeCiphertextSize>>10)

// SigningAlgES256 is the JWA identifier for ECDSA using P-256 with SHA-256
const SigningAlgES256 = "ES256"

// SigningAlgEd25519 is pure Ed25519 (PureEdDSA / RFC 8032)
const SigningAlgEd25519 = "Ed25519"

// SigningAlgEd25519ph is Ed25519ph (HashEdDSA / RFC 8032, SHA-512 prehash)
const SigningAlgEd25519ph = "Ed25519ph"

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
	case "ED25519":
		return SigningAlgEd25519, true
	case "ED25519PH":
		return SigningAlgEd25519ph, true
	default:
		return "", false
	}
}

// IsSupportedEncryptionAlgorithm reports whether alg is an encryption algorithm accepted by the server for the "encrypt" / "decrypt" operations
// The check is case-insensitive, and accepts the same spellings as NormalizeEncryptionAlgorithm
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
	// The KEM ciphertext encapsulates the key to the user's X-Wing request key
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

// Validate the response envelope, and normalize its base64 fields to base64url without padding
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

// ValidateEnvelopeFields checks the sizes of the KEM ciphertext, the nonce, and the ciphertext of a request or response envelope
// It returns the three values encoded as base64url without padding
// A ciphertext larger than MaxEnvelopeCiphertextSize returns ErrEnvelopeCiphertextTooLarge
func ValidateEnvelopeFields(kemCiphertext, nonce, ciphertext string) (kemCiphertextB64 string, nonceB64 string, ciphertextB64 string, err error) {
	// Refuse an oversized ciphertext before decoding it, so it's never allocated
	// The limit allows for padded base64, which is the longest accepted encoding
	if len(ciphertext) > base64.StdEncoding.EncodedLen(MaxEnvelopeCiphertextSize) {
		return "", "", "", ErrEnvelopeCiphertextTooLarge
	}

	kemCiphertextBytes, err := utils.DecodeBase64String(kemCiphertext)
	if err != nil {
		return "", "", "", errors.New("invalid kemCiphertext format")
	}
	if len(kemCiphertextBytes) != xwing.CiphertextSize {
		return "", "", "", fmt.Errorf("kemCiphertext must be %d bytes", xwing.CiphertextSize)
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
}
