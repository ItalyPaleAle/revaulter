package protocolv2

import (
	"crypto/mldsa"
	"crypto/mlkem"
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"

	"github.com/italypaleale/revaulter/internal/mlkem768p256"
	"github.com/italypaleale/revaulter/internal/utils"
)

// Credential types: a passkey is a WebAuthn credential, and a device is a native app's Secure Enclave keys, added by pairing
const (
	CredentialTypePasskey = "passkey"
	CredentialTypeDevice  = "device"
)

// Fixed sizes of device credential keys, signatures, and IDs
const (
	// P256PublicKeySize is the length of an uncompressed SEC 1 P-256 point, CryptoKit's x963Representation
	P256PublicKeySize = 65
	// P256SignatureSize is the length of a raw r||s P-256 signature, CryptoKit's rawRepresentation (ASN.1-DER is rejected)
	P256SignatureSize = 64

	MLDSA65PublicKeySize = mldsa.MLDSA65PublicKeySize // 1952
	MLDSA65SignatureSize = mldsa.MLDSA65SignatureSize // 3309

	MLKEM768EncapsulationKeySize = mlkem.EncapsulationKeySize768 // 1184

	// DeviceKEMCiphertextSize is the length of a device envelope's MLKEM768-P256 ciphertext
	DeviceKEMCiphertextSize = mlkem768p256.CiphertextSize // 1153

	// DeviceCredentialIDSize is the length of the random credential ID a device generates when pairing
	DeviceCredentialIDSize = 16
)

// IsValidCredentialType reports whether t is a known credential type
func IsValidCredentialType(t string) bool {
	switch t {
	case CredentialTypePasskey, CredentialTypeDevice:
		return true
	default:
		return false
	}
}

// decodeBase64Field decodes a canonical unpadded base64url value and checks its length, unless size is 0
// Decoding rejects line breaks and non-zero padding bits, since hashes, MACs, and signatures cover the encoded strings
func decodeBase64Field(field string, value string, size int) ([]byte, error) {
	if value == "" {
		return nil, fmt.Errorf("%s is empty", field)
	}

	b, err := utils.DecodeBase64URLCanonical(value)
	if err != nil {
		return nil, fmt.Errorf("%s is not valid base64url: %w", field, err)
	}

	if size > 0 && len(b) != size {
		return nil, fmt.Errorf("%s must be %d bytes, got %d", field, size, len(b))
	}

	return b, nil
}

// ValidateCanonicalText checks a free-form canonical body value
// Control characters are rejected so a newline can't forge another field's line
func ValidateCanonicalText(field string, value string, maxLen int) error {
	return validateCanonicalText(field, value, maxLen)
}

// validateCanonicalText checks a free-form canonical body value
// Control characters are rejected so a newline can't forge another field's line
func validateCanonicalText(field string, value string, maxLen int) error {
	if value == "" {
		return fmt.Errorf("%s is empty", field)
	}
	if len(value) > maxLen {
		return fmt.Errorf("%s must be at most %d bytes", field, maxLen)
	}
	if !utf8.ValidString(value) {
		return fmt.Errorf("%s is not valid UTF-8", field)
	}

	for _, r := range value {
		if unicode.IsControl(r) {
			return fmt.Errorf("%s contains a control character", field)
		}
	}

	return nil
}

// prefixedMessage returns prefix || body, the bytes that get signed or MAC'd
func prefixedMessage(prefix string, body string) []byte {
	out := make([]byte, len(prefix)+len(body))
	copy(out[0:len(prefix)], prefix)
	copy(out[len(prefix):], body)
	return out
}

var errSignatureVerification = errors.New("signature verification failed")
