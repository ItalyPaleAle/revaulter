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

	// OnSubmitted, if set, is called once the server accepts the request and before polling for approval
	OnSubmitted func(state string, code protocolv2.VerificationCode)
}

// PendingRequest identifies a request that was submitted to the server and is waiting for the user's approval
type PendingRequest struct {
	// State is the identifier the server assigned to the request
	State string
	// ResultToken authenticates the calls that retrieve the request's result, with the ResultToken authentication scheme
	// It's empty when the server doesn't issue result tokens, in which case the request credential is used instead
	ResultToken string
	// VerificationCode is the verification code sent inside the encrypted request payload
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

// normalizeRequest validates and canonicalizes req so client AAD matches the canonical values stored by the server
func normalizeRequest(req Request) (Request, error) {
	switch req.Operation {
	case protocolv2.OperationEncrypt, protocolv2.OperationDecrypt:
		// Encryption algorithms are stored verbatim by the server rather than normalized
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
	// Normalize before CreateRequest so BuildTransportAAD uses the same canonical values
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
	if errors.Is(err, ErrRequestDeclined) || errors.Is(err, ErrRequestExpired) {
		return nil, err
	} else if err != nil {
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

	pubkeys, err := c.fetchAndVerifyUserPubkeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to fetch user public keys: %w", err)
	}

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

	kemCiphertext, nonce, ciphertext, err := EncryptRequestPayload(pubkeys.RequestEnc, innerPayload, aad)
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
	if !res.Pending || !protocolv2.IsPathSafeID(res.State) {
		return nil, errors.New("invalid create response")
	}

	return &PendingRequest{
		State:            res.State,
		ResultToken:      res.ResultToken,
		VerificationCode: code,
	}, nil
}

var (
	// ErrRequestDeclined is returned when the user declined the request in the web UI
	ErrRequestDeclined = errors.New("the request was declined")
	// ErrRequestExpired is returned when the request expired before the user approved it
	ErrRequestExpired = errors.New("the request expired before it was approved")
)

// GetResult polls the server until the operation completes and returns the decrypted response payload
// If the request ends without being approved, the error is ErrRequestDeclined or ErrRequestExpired
func (c *Client) GetResult(ctx context.Context, pending *PendingRequest, kp *TransportKeyPair, aad []byte, timeout time.Duration) ([]byte, error) {
	if pending == nil || pending.State == "" {
		return nil, errors.New("missing pending request")
	}

	if !protocolv2.IsPathSafeID(pending.State) {
		return nil, errors.New("invalid request state")
	}

	if kp == nil {
		return nil, errors.New("missing transport key pair")
	}

	state := pending.State

	// Apply a local deadline so the client can't poll indefinitely if the server hangs, drops the state, or keeps returning pending beyond the negotiated timeout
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
		statusErr, ok := errors.AsType[*HTTPStatusError](err)
		if ok && statusErr.StatusCode == http.StatusConflict {
			// The server answers 409 when the request ended without being approved
			return nil, requestNotApprovedError(statusErr.Body)
		} else if err != nil {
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

// requestNotApprovedError returns the error for a request that ended without being approved, from the body of the server's 409 response
func requestNotApprovedError(body []byte) error {
	var res protocolv2.RequestResultResponse
	_ = json.Unmarshal(body, &res)

	switch res.Reason {
	case protocolv2.RequestResultReasonCanceled:
		return ErrRequestDeclined
	case protocolv2.RequestResultReasonExpired:
		return ErrRequestExpired
	default:
		return errors.New("the request was declined or it expired before it was approved")
	}
}

// FormatTimeout formats a timeout in the format expected by the server, returning an empty string when the timeout is not set
func FormatTimeout(d time.Duration) string {
	if d <= 0 {
		return ""
	}

	return d.String()
}
