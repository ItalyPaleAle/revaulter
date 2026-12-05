package cryptocore

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// Approval is what the confirm endpoint takes to approve a request
type Approval struct {
	ResponseEnvelope *protocolv2.ResponseEnvelope
	// PublicKey is the signing key's public key, set only for sign requests
	PublicKey *SigningPublicKey
}

// signResult, encryptResult, and decryptResult are the JSON results the CLI decrypts, in the web client's field order
type signResult struct {
	State        string `json:"state"`
	Operation    string `json:"operation"`
	Algorithm    string `json:"algorithm"`
	KeyLabel     string `json:"keyLabel"`
	SigningKeyID string `json:"signingKeyId"`
	Signature    string `json:"signature"`
}

type encryptResult struct {
	State          string `json:"state"`
	Operation      string `json:"operation"`
	Algorithm      string `json:"algorithm"`
	Value          string `json:"value"`
	Nonce          string `json:"nonce"`
	Tag            string `json:"tag"`
	AdditionalData string `json:"additionalData,omitempty"`
}

type decryptResult struct {
	State     string `json:"state"`
	Operation string `json:"operation"`
	Algorithm string `json:"algorithm"`
	Value     string `json:"value"`
}

// Approve runs an opened request locally and encrypts the result to the requester's transport key
// shown is the request as the list shows it now, which is checked again since it may have changed while the request was opened
// Mirrors buildResponseEnvelope in client/web/src/lib/request-execution.ts, including every check of the payload, which the server can't see
func Approve(shown *RequestSummary, opened *OpenedRequest, userID string, primaryKey []byte) (*Approval, error) {
	if opened == nil {
		return nil, errors.New("the request is missing")
	}

	req := &opened.Request
	err := CheckRequestMatches(shown, req, userID)
	if err != nil {
		return nil, err
	}

	err = checkOperationAlgorithm(req.Operation, req.Algorithm)
	if err != nil {
		return nil, err
	}

	payload := &opened.payload
	value, err := decodePayloadField("value", payload.Value)
	if err != nil {
		return nil, err
	}
	defer clear(value)
	aad, err := decodePayloadField("additionalData", payload.AdditionalData)
	if err != nil {
		return nil, err
	}

	var (
		result    any
		publicKey *SigningPublicKey
	)
	switch req.Operation {
	case protocolv2.OperationSign:
		result, publicKey, err = approveSign(req, payload, value, userID, primaryKey)
	case protocolv2.OperationEncrypt:
		result, err = approveEncrypt(req, payload, value, aad, userID, primaryKey)
	case protocolv2.OperationDecrypt:
		result, err = approveDecrypt(req, payload, value, aad, userID, primaryKey)
	default:
		err = fmt.Errorf("unsupported operation %q", req.Operation)
	}
	if err != nil {
		return nil, err
	}

	plaintext, err := json.Marshal(result)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the result: %w", err)
	}
	defer clear(plaintext)

	transportAAD := clientcore.BuildTransportAAD(req.State, req.Operation, req.Algorithm)
	env, err := EncryptResponse(req.State, payload.ClientTransportKey, plaintext, transportAAD)
	if err != nil {
		return nil, err
	}

	return &Approval{
		ResponseEnvelope: env,
		PublicKey:        publicKey,
	}, nil
}

// checkOperationAlgorithm checks that the operation supports the algorithm
func checkOperationAlgorithm(operation string, algorithm string) error {
	switch operation {
	case protocolv2.OperationSign:
		// Signing keys are derived from the exact algorithm string, so only canonical names are accepted
		canonical, ok := protocolv2.NormalizeSigningAlgorithm(algorithm)
		if !ok || canonical != algorithm {
			return fmt.Errorf("unsupported signing algorithm %q", algorithm)
		}
	case protocolv2.OperationEncrypt, protocolv2.OperationDecrypt:
		_, ok := normalizeAEADAlgorithm(algorithm)
		if !ok {
			return fmt.Errorf("unsupported algorithm %q", algorithm)
		}
	default:
		return fmt.Errorf("unsupported operation %q", operation)
	}

	return nil
}

func approveSign(req *Request, payload *requestPayload, value []byte, userID string, primaryKey []byte) (*signResult, *SigningPublicKey, error) {
	// A sign request carries only the bytes to sign
	switch {
	case payload.Nonce != "":
		return nil, nil, errors.New("sign: the nonce must be empty")
	case payload.Tag != "":
		return nil, nil, errors.New("sign: the tag must be empty")
	case payload.AdditionalData != "":
		return nil, nil, errors.New("sign: the additional data must be empty")
	}

	key, err := DeriveSigningKey(primaryKey, userID, req.KeyLabel, req.Algorithm)
	if err != nil {
		return nil, nil, err
	}
	defer key.Destroy()

	// ES256 and Ed25519ph take a digest, Ed25519 the message itself, and ML-DSA μ, and Sign checks the sizes
	signature, err := key.Sign(value)
	if err != nil {
		return nil, nil, fmt.Errorf("sign: %w", err)
	}

	keyID, err := key.Thumbprint()
	if err != nil {
		return nil, nil, err
	}
	publicKey, err := key.PublicKey()
	if err != nil {
		return nil, nil, err
	}

	return &signResult{
		State:        req.State,
		Operation:    req.Operation,
		Algorithm:    req.Algorithm,
		KeyLabel:     req.KeyLabel,
		SigningKeyID: keyID,
		Signature:    base64.RawURLEncoding.EncodeToString(signature),
	}, publicKey, nil
}

func approveEncrypt(req *Request, payload *requestPayload, value []byte, aad []byte, userID string, primaryKey []byte) (*encryptResult, error) {
	// The nonce is always fresh, since one chosen by the requester could be reused under the same key
	switch {
	case payload.Nonce != "":
		return nil, errors.New("encrypt: the nonce must be empty")
	case payload.Tag != "":
		return nil, errors.New("encrypt: the tag must be empty")
	}

	ciphertext, nonce, tag, err := encryptOperationValue(primaryKey, userID, req.KeyLabel, req.Algorithm, value, aad)
	if err != nil {
		return nil, err
	}

	return &encryptResult{
		State:          req.State,
		Operation:      req.Operation,
		Algorithm:      req.Algorithm,
		Value:          base64.RawURLEncoding.EncodeToString(ciphertext),
		Nonce:          base64.RawURLEncoding.EncodeToString(nonce),
		Tag:            base64.RawURLEncoding.EncodeToString(tag),
		AdditionalData: payload.AdditionalData,
	}, nil
}

func approveDecrypt(req *Request, payload *requestPayload, value []byte, aad []byte, userID string, primaryKey []byte) (*decryptResult, error) {
	nonce, err := decodePayloadField("nonce", payload.Nonce)
	if err != nil {
		return nil, err
	}
	tag, err := decodePayloadField("tag", payload.Tag)
	if err != nil {
		return nil, err
	}

	plaintext, err := decryptOperationValue(primaryKey, userID, req.KeyLabel, req.Algorithm, value, nonce, tag, aad)
	if err != nil {
		return nil, err
	}
	defer clear(plaintext)

	return &decryptResult{
		State:     req.State,
		Operation: req.Operation,
		Algorithm: req.Algorithm,
		Value:     base64.RawURLEncoding.EncodeToString(plaintext),
	}, nil
}

// decodePayloadField decodes a base64 field of the request payload, accepting both alphabets with or without padding as the web client does
func decodePayloadField(name string, value string) ([]byte, error) {
	b, err := utils.DecodeBase64String(value)
	if err != nil {
		return nil, fmt.Errorf("the request's %s is not valid base64", name)
	}

	return b, nil
}
