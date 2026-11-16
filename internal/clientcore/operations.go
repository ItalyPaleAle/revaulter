package clientcore

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// defaultResultTimeout is how long the client waits for a response when the request does not set a timeout
const defaultResultTimeout = 15 * time.Minute

// resultTimeoutGrace is added to the request's timeout so the server's expiry fires first and produces a clean "failed" response
const resultTimeoutGrace = 30 * time.Second

// Request is a low-level request for an operation that requires the user's approval in the browser
// The payload fields are base64url-encoded because that is how they travel inside the end-to-end encrypted envelope
type Request struct {
	Operation string
	KeyLabel  string
	Algorithm string
	Timeout   time.Duration
	Note      string

	Value          string
	Nonce          string
	Tag            string
	AdditionalData string

	// OnSubmitted, when set, is invoked right after the request has been accepted by the server, and before waiting for the user's approval
	// It receives the request's state and its verification code, which the caller should show to the user
	OnSubmitted func(state string, code protocolv2.VerificationCode)
}

// PendingRequest identifies a request that was submitted to the server and is waiting for the user's approval
type PendingRequest struct {
	// State is the identifier the server assigned to the request
	State string
	// ResultToken authenticates the calls that retrieve the request's result, with the ResultToken authentication scheme
	// It's empty when the server doesn't issue result tokens, in which case the request credential is used instead
	ResultToken string
	// VerificationCode is the code the web client shows on the request, so the user can check that it's the one they made
	VerificationCode protocolv2.VerificationCode
}

// Response is the result of an operation approved by the user
type Response struct {
	// State is the identifier the server assigned to the request
	State string
	// Payload is the raw JSON payload the browser produced, after the end-to-end encrypted envelope has been decrypted
	Payload []byte
}

// operationRequestBody is the body of the request submitted to the server
type operationRequestBody struct {
	KeyLabel  string `json:"keyLabel,omitempty"`
	Algorithm string `json:"algorithm,omitempty"`

	Timeout string `json:"timeout,omitempty"`
	Note    string `json:"note,omitempty"`

	// E2EE envelope
	RequestEncAlg         string `json:"requestEncAlg"`
	KemCiphertext         string `json:"kemCiphertext"`
	EncryptedPayloadNonce string `json:"encryptedPayloadNonce"`
	EncryptedPayload      string `json:"encryptedPayload"`
}

// maxStateLength is the maximum length of the state the server assigns to a request
const maxStateLength = 128

// validState reports whether a state returned by the server can be used in the path of a URL
// The server assigns UUIDs, and a state with other characters could send the client's credential to another endpoint
func validState(state string) bool {
	if state == "" || len(state) > maxStateLength {
		return false
	}

	for i := range len(state) {
		ch := state[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '-', ch == '_':
			// All good
		default:
			return false
		}
	}

	return true
}

// normalizeRequest validates the operation, the key label, and the algorithm of a request, and returns the request with them in their canonical form
// The browser builds the AAD of both envelopes from the values the server stores, which are in canonical form, so AAD built from another spelling fails to decrypt
func normalizeRequest(req Request) (Request, error) {
	switch req.Operation {
	case protocolv2.OperationEncrypt, protocolv2.OperationDecrypt:
		// The server stores encryption algorithms as they're sent, after checking them
		if !protocolv2.IsSupportedEncryptionAlgorithm(req.Algorithm) {
			return req, fmt.Errorf("unsupported encryption algorithm %q", req.Algorithm)
		}
	case protocolv2.OperationSign:
		canonical, ok := protocolv2.NormalizeSigningAlgorithm(req.Algorithm)
		if !ok {
			return req, fmt.Errorf("unsupported signing algorithm %q", req.Algorithm)
		}
		req.Algorithm = canonical
	default:
		return req, fmt.Errorf("unsupported operation %q", req.Operation)
	}

	keyLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(req.KeyLabel)
	if !ok {
		return req, fmt.Errorf("invalid key label: must be 1-%d bytes and contain only [A-Za-z0-9_.+-]", protocolv2.MaxKeyLabelLength)
	}
	req.KeyLabel = keyLabel

	return req, nil
}

// Execute submits an operation to the server, waits for the user to approve it in the browser, and returns the decrypted response payload
func (c *Client) Execute(ctx context.Context, req Request) (*Response, error) {
	// The transport AAD below is built from the canonical values too
	req, err := normalizeRequest(req)
	if err != nil {
		return nil, err
	}

	kp, err := NewTransportKeyPair()
	if err != nil {
		return nil, err
	}

	pending, err := c.CreateRequest(ctx, req, kp)
	if err != nil {
		return nil, fmt.Errorf("failed to start operation: %w", err)
	}

	if req.OnSubmitted != nil {
		req.OnSubmitted(pending.State, pending.VerificationCode)
	}

	aad := BuildTransportAAD(pending.State, req.Operation, req.Algorithm)
	payload, err := c.GetResult(ctx, pending, kp, aad, req.Timeout)
	if err != nil {
		return nil, fmt.Errorf("failed to get response: %w", err)
	}

	return &Response{
		State:   pending.State,
		Payload: payload,
	}, nil
}

// CreateRequest submits a new operation request to the server and returns its state, along with the token to retrieve its result
// The inner payload is encrypted to the user's static public keys, so the server cannot read it
func (c *Client) CreateRequest(ctx context.Context, req Request, kp *TransportKeyPair) (*PendingRequest, error) {
	if kp == nil {
		return nil, errors.New("missing transport key pair")
	}

	req, err := normalizeRequest(req)
	if err != nil {
		return nil, err
	}

	// Fetch the user's request public key alongside the hybrid anchor bundle so the client can pin the anchor on first contact and refuse any subsequent pubkey substitution
	pubkeys, err := c.fetchAndVerifyUserPubkeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user public keys: %w", err)
	}

	// The verification code travels inside the encrypted payload, so the server can't read it, nor put it on a request it made up
	code, err := protocolv2.NewVerificationCode()
	if err != nil {
		return nil, fmt.Errorf("failed to generate verification code: %w", err)
	}

	// Build the inner payload (sensitive fields)
	innerPayload := protocolv2.RequestPayloadInner{
		Value:              req.Value,
		Nonce:              req.Nonce,
		Tag:                req.Tag,
		AdditionalData:     req.AdditionalData,
		ClientTransportKey: kp.Public,
		VerificationCode:   code,
	}

	// Build AAD from plaintext metadata
	aad := BuildRequestEncAAD(req.Algorithm, req.KeyLabel, req.Operation)

	// Encrypt the inner payload to the user's X-Wing request key
	kemCiphertext, nonce, ciphertext, err := EncryptRequestPayload(pubkeys.Xwing, innerPayload, aad)
	if err != nil {
		return nil, fmt.Errorf("failed to encrypt request payload: %w", err)
	}

	// Build the outer request body
	outerBody := operationRequestBody{
		KeyLabel:              req.KeyLabel,
		Algorithm:             req.Algorithm,
		Timeout:               FormatTimeout(req.Timeout),
		Note:                  req.Note,
		RequestEncAlg:         protocolv2.TransportAlg,
		KemCiphertext:         kemCiphertext,
		EncryptedPayloadNonce: nonce,
		EncryptedPayload:      ciphertext,
	}

	body, err := json.Marshal(outerBody)
	if err != nil {
		return nil, err
	}

	httpReq, err := c.newRequest(ctx, http.MethodPost, req.Operation, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	httpReq.Header.Set("Content-Type", "application/json")

	var res protocolv2.RequestCreateResponse
	err = c.doJSON(httpReq, &res)
	if err != nil && strings.Contains(err.Error(), "unsupported requestEncAlg") {
		return nil, fmt.Errorf("%w: the server is from a different Revaulter release than this client, so upgrade both to the same release", err)
	} else if err != nil {
		return nil, err
	}
	if !res.Pending || !validState(res.State) {
		return nil, errors.New("invalid create response")
	}

	return &PendingRequest{
		State:            res.State,
		ResultToken:      res.ResultToken,
		VerificationCode: code,
	}, nil
}

// GetResult polls the server until the operation completes and returns the decrypted response payload
func (c *Client) GetResult(ctx context.Context, pending *PendingRequest, kp *TransportKeyPair, aad []byte, timeout time.Duration) ([]byte, error) {
	if pending == nil || pending.State == "" {
		return nil, errors.New("missing pending request")
	}

	if !validState(pending.State) {
		return nil, errors.New("invalid request state")
	}

	if kp == nil {
		return nil, errors.New("missing transport key pair")
	}

	state := pending.State

	// Apply a local deadline so the client can't poll indefinitely if the server hangs, drops the state, or keeps returning pending beyond the negotiated timeout
	// Use the caller-supplied timeout plus a small grace window so the server's expiry fires first and produces a clean "failed" response - fall back to a sensible default when unset
	localTimeout := defaultResultTimeout
	if timeout > 0 {
		localTimeout = timeout + resultTimeoutGrace
	}
	var cancel context.CancelFunc
	ctx, cancel = context.WithTimeout(ctx, localTimeout)
	defer cancel()

	// The server long-polls and may return {pending:true} when its own subscription window elapses, when the broker is saturated, or when the subscriber slot is temporarily unavailable
	// Treat those as "keep waiting" and re-issue the request until the context is canceled (or its deadline is reached)
	// A short backoff avoids tight-spinning if the server ever returns pending immediately
	const minBackoff = 250 * time.Millisecond
	const maxBackoff = 2 * time.Second
	backoff := minBackoff

	for {
		err := ctx.Err()
		if err != nil {
			return nil, err
		}

		// Prefer the result token, which stays valid while the request is pending even if the credential is a short-lived OIDC token that expires in the meantime
		// Servers that don't issue result tokens get the client's credential, which a token provider can refresh on each poll
		var req *http.Request
		if pending.ResultToken != "" {
			req, err = c.newRequestWithAuthorization(ctx, http.MethodGet, protocolv2.AuthSchemeResultToken+" "+pending.ResultToken, "result/"+state, nil)
		} else {
			req, err = c.newRequest(ctx, http.MethodGet, "result/"+state, nil)
		}
		if err != nil {
			return nil, err
		}
		var res protocolv2.RequestResultResponse
		err = c.doJSON(req, &res)
		if err != nil {
			return nil, err
		}
		if res.State != state {
			return nil, errors.New("response state mismatch")
		}
		if res.Pending {
			c.log.Debug("Server long-poll returned pending, reconnecting",
				slog.String("state", state),
				slog.Duration("backoff", backoff),
			)
			// Wait briefly before reconnecting
			// The typical server long-poll already covered the bulk of the wait time, so this backoff only kicks in if the server is returning pending quickly
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(backoff):
			}
			backoff *= 2
			if backoff > maxBackoff {
				backoff = maxBackoff
			}
			continue
		}
		if res.Failed {
			return nil, errors.New("operation is canceled, denied, or failed")
		}
		if !res.Done || res.ResponseEnvelope == nil {
			return nil, errors.New("missing encrypted response envelope")
		}
		return DecryptResponseEnvelope(state, kp, res.ResponseEnvelope, aad)
	}
}

// FormatTimeout formats a timeout in the format expected by the server, returning an empty string when the timeout is not set
func FormatTimeout(d time.Duration) string {
	if d <= 0 {
		return ""
	}

	return d.String()
}
