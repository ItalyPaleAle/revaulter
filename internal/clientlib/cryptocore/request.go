package cryptocore

import (
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// Errors that make a request impossible to approve, with the messages the web client shows
var (
	// ErrRequestMismatch means the server returned details that differ from the ones shown in the list
	ErrRequestMismatch = errors.New("the server sent details for this request that don't match the ones shown, so it can't be approved")
	// ErrRequestUndecryptable means the request's payload can't be decrypted with the user's request key
	ErrRequestUndecryptable = errors.New("this request can't be decrypted, so it can't be approved")
	// ErrInvalidVerificationCode means the request's payload carries a malformed verification code
	ErrInvalidVerificationCode = errors.New("this request has an invalid verification code, so it can't be approved")
)

// RequestSummary is a pending request as the list endpoint returns it
type RequestSummary struct {
	State         string `json:"state"`
	Status        string `json:"status"`
	Operation     string `json:"operation"`
	UserID        string `json:"userId"`
	KeyLabel      string `json:"keyLabel"`
	Algorithm     string `json:"algorithm"`
	Requestor     string `json:"requestor,omitempty"`
	RequestorAuth string `json:"requestorAuth,omitempty"`
	OIDCIssuer    string `json:"oidcIssuer,omitempty"`
	OIDCSubject   string `json:"oidcSubject,omitempty"`
	Date          int64  `json:"date"`
	Expiry        int64  `json:"expiry"`
	Note          string `json:"note,omitempty"`
}

// Request is a pending request's details, as GET /v2/api/request/:state returns them
type Request struct {
	RequestSummary

	EncryptedRequest protocolv2.RequestEncEnvelope `json:"encryptedRequest"`
}

// OpenedRequest is a request whose payload was decrypted and checked, ready to show and approve
type OpenedRequest struct {
	Request Request
	// VerificationCode is the code the requester shows, or empty for requests from older clients that don't send one
	VerificationCode protocolv2.VerificationCode
	// SigningKeyID is the derived key thumbprint for sign requests, or empty for encrypt/decrypt requests
	SigningKeyID string

	payload requestPayload
}

// requestPayload is the decrypted payload, with plain strings so any JSON type other than a string is rejected
type requestPayload struct {
	Value              string `json:"value"`
	Nonce              string `json:"nonce"`
	Tag                string `json:"tag"`
	AdditionalData     string `json:"additionalData"`
	ClientTransportKey string `json:"clientTransportKey"`
	VerificationCode   string `json:"verificationCode"`
}

// CheckRequestMatches returns ErrRequestMismatch if the request's details differ from the ones shown in the list, or don't belong to the user
// It keeps a server from showing one request in the list and returning another one to execute
// Mirrors findRequestDetailMismatch in client/web/src/lib/request-details.ts
func CheckRequestMatches(shown *RequestSummary, req *Request, userID string) error {
	if shown == nil || req == nil || userID == "" || req.UserID != userID || shown.UserID != userID {
		return ErrRequestMismatch
	}

	// Every field the approval screen shows, but not the status
	a := shown
	b := &req.RequestSummary
	if a.State != b.State ||
		a.Operation != b.Operation ||
		a.KeyLabel != b.KeyLabel ||
		a.Algorithm != b.Algorithm ||
		a.Note != b.Note ||
		a.Requestor != b.Requestor ||
		a.RequestorAuth != b.RequestorAuth ||
		a.OIDCIssuer != b.OIDCIssuer ||
		a.OIDCSubject != b.OIDCSubject ||
		a.Date != b.Date ||
		a.Expiry != b.Expiry {
		return ErrRequestMismatch
	}

	return nil
}

// OpenRequest checks that the request matches the one shown, decrypts its payload, and parses its verification code
// Mirrors decryptAndValidateRequestPayload in client/web/src/lib/request-execution.ts
func OpenRequest(shown *RequestSummary, req *Request, userID string, primaryKey []byte) (*OpenedRequest, error) {
	err := CheckRequestMatches(shown, req, userID)
	if err != nil {
		return nil, err
	}

	payload, err := decryptRequestPayload(req, userID, primaryKey)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrRequestUndecryptable, err)
	}

	opened := &OpenedRequest{
		Request: *req,
		payload: *payload,
	}

	// Requests from older clients have no code
	if payload.VerificationCode != "" {
		opened.VerificationCode, err = protocolv2.ParseVerificationCode(payload.VerificationCode)
		if err != nil {
			return nil, ErrInvalidVerificationCode
		}
	}

	if req.Operation == protocolv2.OperationSign {
		canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(req.Algorithm)
		if ok && canonicalAlg == req.Algorithm {
			signingKey, sErr := DeriveSigningKey(primaryKey, userID, req.KeyLabel, req.Algorithm)
			if sErr == nil {
				thumbprint, tErr := signingKey.Thumbprint()
				signingKey.Destroy()
				if tErr == nil {
					opened.SigningKeyID = thumbprint
				}
			}
		}
	}

	return opened, nil
}

// decryptRequestPayload decrypts the request's payload with the user's MLKEM1024-P384 request key
// Mirrors decryptRequestPayload in client/web/src/lib/crypto.ts
func decryptRequestPayload(req *Request, userID string, primaryKey []byte) (*requestPayload, error) {
	kemCiphertext, nonce, ciphertext, err := decodeEnvelope(req.EncryptedRequest.KemCiphertext, req.EncryptedRequest.Nonce, req.EncryptedRequest.Ciphertext)
	if err != nil {
		return nil, err
	}

	requestKey, err := DeriveRequestEncKey(primaryKey, userID)
	if err != nil {
		return nil, err
	}

	sharedSecret, err := requestKey.Decapsulate(kemCiphertext)
	if err != nil {
		return nil, fmt.Errorf("MLKEM1024-P384 decapsulation failed: %w", err)
	}
	defer clear(sharedSecret)

	aesKey, err := clientcore.DeriveRequestEncKey(sharedSecret)
	if err != nil {
		return nil, err
	}
	defer clear(aesKey)

	block, err := aes.NewCipher(aesKey)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	aad := clientcore.BuildRequestEncAAD(req.Algorithm, req.KeyLabel, req.Operation)
	plaintext, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("the request payload doesn't authenticate")
	}
	defer clear(plaintext)

	payload, err := parseStrictRequestPayload(plaintext)
	if err != nil {
		return nil, err
	}

	// The response is encrypted to this key, so it's checked before the user approves the request
	_, err = parseTransportKey(payload.ClientTransportKey)
	if err != nil {
		return nil, err
	}

	return payload, nil
}

// parseStrictRequestPayload decodes the decrypted request JSON, rejecting non-string values (including null) and unknown or case-mismatched keys
// Mirrors parseRequestPayloadInner in client/web/src/lib/crypto.ts
func parseStrictRequestPayload(plaintext []byte) (*requestPayload, error) {
	var rawMap map[string]json.RawMessage
	err := json.Unmarshal(plaintext, &rawMap)
	if err != nil || rawMap == nil {
		return nil, fmt.Errorf("the request payload is not a valid JSON object: %w", err)
	}

	var out requestPayload
	for k, v := range rawMap {
		if len(v) == 0 || v[0] != '"' {
			return nil, fmt.Errorf("the request payload field %q must be a JSON string", k)
		}
		var s string
		err = json.Unmarshal(v, &s)
		if err != nil {
			return nil, fmt.Errorf("the request payload field %q is not a valid JSON string: %w", k, err)
		}

		switch k {
		case "value":
			out.Value = s
		case "nonce":
			out.Nonce = s
		case "tag":
			out.Tag = s
		case "additionalData":
			out.AdditionalData = s
		case "clientTransportKey":
			out.ClientTransportKey = s
		case "verificationCode":
			out.VerificationCode = s
		default:
			return nil, fmt.Errorf("the request payload has an unknown field %q", k)
		}
	}

	return &out, nil
}

// decodeEnvelope decodes and checks the fields of an MLKEM1024-P384 envelope
// Mirrors decodeEnvelopeFields in client/web/src/lib/crypto.ts, which requires canonical base64url
func decodeEnvelope(kemCiphertextB64 string, nonceB64 string, ciphertextB64 string) (kemCiphertext []byte, nonce []byte, ciphertext []byte, err error) {
	kemCiphertext, err = utils.DecodeBase64URLCanonical(kemCiphertextB64)
	if err != nil {
		return nil, nil, nil, errors.New("invalid envelope: the KEM ciphertext is not encoded as base64url")
	}
	if len(kemCiphertext) != mlkem1024p384.CiphertextSize {
		return nil, nil, nil, fmt.Errorf("invalid envelope: the KEM ciphertext must be %d bytes", mlkem1024p384.CiphertextSize)
	}

	nonce, err = utils.DecodeBase64URLCanonical(nonceB64)
	if err != nil {
		return nil, nil, nil, errors.New("invalid envelope: the nonce is not encoded as base64url")
	}
	if len(nonce) != protocolv2.EnvelopeNonceSize {
		return nil, nil, nil, fmt.Errorf("invalid envelope: the nonce must be %d bytes", protocolv2.EnvelopeNonceSize)
	}

	// Refuse an oversized ciphertext before decoding it, so it's never allocated
	if len(ciphertextB64) > base64.RawURLEncoding.EncodedLen(protocolv2.MaxEnvelopeCiphertextSize) {
		return nil, nil, nil, fmt.Errorf("invalid envelope: %w", protocolv2.ErrEnvelopeCiphertextTooLarge)
	}
	ciphertext, err = utils.DecodeBase64URLCanonical(ciphertextB64)
	if err != nil {
		return nil, nil, nil, errors.New("invalid envelope: the ciphertext is not encoded as base64url")
	}
	if len(ciphertext) < protocolv2.EnvelopeTagSize {
		return nil, nil, nil, fmt.Errorf("invalid envelope: the ciphertext must be at least %d bytes", protocolv2.EnvelopeTagSize)
	}

	return kemCiphertext, nonce, ciphertext, nil
}

// parseTransportKey decodes and validates the requester's MLKEM1024-P384 transport key
func parseTransportKey(b64 string) (*mlkem1024p384.PublicKey, error) {
	raw, err := utils.DecodeBase64URLCanonical(b64)
	if err != nil {
		return nil, errors.New("invalid MLKEM1024-P384 transport key: it is not encoded as base64url")
	}

	key, err := mlkem1024p384.NewPublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("invalid MLKEM1024-P384 transport key: %w", err)
	}

	return key, nil
}
