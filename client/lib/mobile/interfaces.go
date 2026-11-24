package mobile

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"sync"
	"sync/atomic"

	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const maxHeadersJSONSize = 64 << 10

// Platform interfaces implemented in Swift using gomobile-compatible signatures
// Methods on all five interfaces may be invoked concurrently from arbitrary Go runtime OS threads, so Swift implementations must be thread-safe (Sendable)

// DeviceKeys performs private-key operations for a single device credential (backed by Secure Enclave on Apple platforms)
// Swift implementations should manage a shared, mutex-protected LAContext that re-evaluates biometrics lazily once the OS 5-minute reuse window expires
type DeviceKeys interface {
	// SignP256PublicKey returns the uncompressed P-256 signing public key (CryptoKit x963Representation)
	SignP256PublicKey() ([]byte, error)
	// KaP256PublicKey returns the uncompressed P-256 key-agreement public key (CryptoKit x963Representation)
	KaP256PublicKey() ([]byte, error)
	// SignMLDSA65PublicKey returns the raw ML-DSA-65 public key
	SignMLDSA65PublicKey() ([]byte, error)
	// KemMLKEM768PublicKey returns the raw ML-KEM-768 encapsulation key
	KemMLKEM768PublicKey() ([]byte, error)
	// SignP256 signs SHA-256(message) and returns the raw r||s signature
	SignP256(message []byte) ([]byte, error)
	// SignMLDSA65 signs message using pure ML-DSA-65 with an empty context
	SignMLDSA65(message []byte) ([]byte, error)
	// ECDH performs P-256 key agreement with an uncompressed ephemeral public key and returns the shared x-coordinate
	ECDH(ephemeralPublicKey []byte) ([]byte, error)
	// Decapsulate decapsulates an ML-KEM-768 ciphertext and returns the shared secret
	Decapsulate(ciphertext []byte) ([]byte, error)
}

// KeyFactory creates, loads, and deletes device credential keys from opaque platform handles
type KeyFactory interface {
	CreateKeys() ([]byte, error)
	LoadKeys(handles []byte) (DeviceKeys, error)
	DeleteKeys(handles []byte) error
}

type HTTPRequest struct {
	// Request ID passed to Transport.Cancel
	ID     int64
	Method string
	URL    string
	// JSON object mapping header names to values
	HeadersJSON string
	Body        []byte
}

type HTTPResponse struct {
	StatusCode int
	// JSON object mapping header names to values
	HeadersJSON string
	Body        []byte
}

func NewHTTPResponse(statusCode int, headersJSON string, body []byte) *HTTPResponse {
	return &HTTPResponse{
		StatusCode:  statusCode,
		HeadersJSON: headersJSON,
		Body:        body,
	}
}

// LineHandler receives non-empty lines (without line endings) from a streaming HTTP response
type LineHandler interface {
	OnLine(line []byte) error
}

// Transport executes HTTP requests using the host platform's networking stack
// Implementations must not follow HTTP 3xx redirects (so Bearer tokens cannot downgrade or cross origins), must honor Cancel even if called just before Do/Stream registers the task, and should cap responses to 4 MiB and stream lines to 1 MiB
type Transport interface {
	// Do sends request and returns the full response regardless of status code
	Do(request *HTTPRequest) (*HTTPResponse, error)
	// Stream passes each non-empty line of a 2xx response to handler, or returns the full body for non-2xx responses without calling handler
	Stream(request *HTTPRequest, handler LineHandler) (*HTTPResponse, error)
	// Cancel aborts an in-flight request by ID; unknown or completed IDs are ignored
	Cancel(requestID int64)
}

// PinStore persists pinned anchor fingerprints per server and user
type PinStore interface {
	// GetPin returns the pinned fingerprint, or "" if none is stored
	GetPin(server string, userID string) (string, error)
	SetPin(server string, userID string, fingerprint string) error
	DeletePin(server string, userID string) error
}

// AccountStore persists opaque JSON state for paired accounts
type AccountStore interface {
	// Load returns the stored JSON state, or "" if the account is not paired
	Load(server string, userID string) (string, error)
	Save(server string, userID string, stateJSON string) error
	Delete(server string, userID string) error
}

type deviceKeysAdapter struct {
	keys DeviceKeys
}

func (a deviceKeysAdapter) PublicKeys() (*protocolv2.DevicePublicKeys, error) {
	getters := []func() ([]byte, error){
		a.keys.SignP256PublicKey,
		a.keys.KaP256PublicKey,
		a.keys.SignMLDSA65PublicKey,
		a.keys.KemMLKEM768PublicKey,
	}
	encoded := make([]string, len(getters))
	for i, get := range getters {
		b, err := get()
		if err != nil {
			return nil, err
		}
		encoded[i] = base64.RawURLEncoding.EncodeToString(b)
	}

	keys := &protocolv2.DevicePublicKeys{
		SignP256:    encoded[0],
		KaP256:      encoded[1],
		SignMldsa65: encoded[2],
		KemMlkem768: encoded[3],
	}

	// Validate key sizes and curve membership before use
	_, err := keys.Parse()
	if err != nil {
		return nil, fmt.Errorf("invalid device public keys: %w", err)
	}

	return keys, nil
}

func (a deviceKeysAdapter) SignP256(message []byte) ([]byte, error) {
	return a.keys.SignP256(message)
}

func (a deviceKeysAdapter) SignMLDSA65(message []byte) ([]byte, error) {
	return a.keys.SignMLDSA65(message)
}

func (a deviceKeysAdapter) ECDH(ephemeralPublicKey []byte) ([]byte, error) {
	return a.keys.ECDH(ephemeralPublicKey)
}

func (a deviceKeysAdapter) Decapsulate(mlkemCiphertext []byte) ([]byte, error) {
	return a.keys.Decapsulate(mlkemCiphertext)
}

type keyFactoryAdapter struct {
	factory KeyFactory
}

func (a keyFactoryAdapter) Create() (devicekeys.DeviceKeys, []byte, error) {
	handles, err := a.factory.CreateKeys()
	if err != nil {
		return nil, nil, err
	}

	keys, err := a.Load(handles)
	if err != nil {
		_ = a.factory.DeleteKeys(handles)
		clear(handles)
		return nil, nil, err
	}

	return keys, handles, nil
}

func (a keyFactoryAdapter) Load(handles []byte) (devicekeys.DeviceKeys, error) {
	keys, err := a.factory.LoadKeys(handles)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		return nil, errors.New("key factory returned nil keys")
	}

	return deviceKeysAdapter{keys: keys}, nil
}

func (a keyFactoryAdapter) Delete(handles []byte) error {
	return a.factory.DeleteKeys(handles)
}

type accountStoreAdapter struct {
	store AccountStore
}

func (a accountStoreAdapter) Load(server string, userID string) (*session.AccountState, error) {
	stateJSON, err := a.store.Load(server, userID)
	if err != nil {
		return nil, err
	}
	if stateJSON == "" {
		return nil, nil
	}

	var state session.AccountState
	err = json.Unmarshal([]byte(stateJSON), &state)
	if err != nil {
		return nil, fmt.Errorf("invalid stored account state: %w", err)
	}
	if state.CredentialID == "" || len(state.KeyHandles) == 0 {
		return nil, errors.New("stored account state is incomplete")
	}

	return &state, nil
}

func (a accountStoreAdapter) Save(server string, userID string, state *session.AccountState) error {
	stateJSON, err := json.Marshal(state)
	if err != nil {
		return err
	}

	return a.store.Save(server, userID, string(stateJSON))
}

func (a accountStoreAdapter) Delete(server string, userID string) error {
	return a.store.Delete(server, userID)
}

type transportAdapter struct {
	transport Transport
	nextID    atomic.Int64
}

func (a *transportAdapter) Do(ctx context.Context, req *api.Request) (*api.Response, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}

	mreq, err := a.request(req)
	if err != nil {
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() {
		a.transport.Cancel(mreq.ID)
	})
	defer stop()

	res, err := a.transport.Do(mreq)
	return a.response(ctx, res, err)
}

func (a *transportAdapter) Stream(ctx context.Context, req *api.Request, onLine api.LineHandler) (*api.Response, error) {
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}

	mreq, err := a.request(req)
	if err != nil {
		return nil, err
	}

	stop := context.AfterFunc(ctx, func() {
		a.transport.Cancel(mreq.ID)
	})
	defer stop()

	handler := &lineHandlerAdapter{onLine: onLine}
	res, err := a.transport.Stream(mreq, handler)

	// Preserve the original handler error across the Swift bridge
	handlerErr := handler.error()
	if handlerErr != nil {
		return nil, handlerErr
	}

	return a.response(ctx, res, err)
}

func (a *transportAdapter) request(req *api.Request) (*HTTPRequest, error) {
	headers := make(map[string]string, len(req.Header))
	for k := range req.Header {
		headers[k] = req.Header.Get(k)
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, err
	}

	return &HTTPRequest{
		ID:          a.nextID.Add(1),
		Method:      req.Method,
		URL:         req.URL,
		HeadersJSON: string(headersJSON),
		Body:        req.Body,
	}, nil
}

func (a *transportAdapter) response(ctx context.Context, res *HTTPResponse, err error) (*api.Response, error) {
	// Prefer the context error when the call was canceled
	if ctx.Err() != nil {
		return nil, context.Cause(ctx)
	}
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("transport returned no response")
	}

	if len(res.Body) > api.MaxResponseSize {
		return nil, errors.New("response is too large")
	}
	if len(res.HeadersJSON) > maxHeadersJSONSize {
		return nil, errors.New("response headers are too large")
	}

	header := make(http.Header)
	if res.HeadersJSON != "" {
		var headers map[string]string
		err = json.Unmarshal([]byte(res.HeadersJSON), &headers)
		if err != nil {
			return nil, fmt.Errorf("transport returned invalid headers: %w", err)
		}
		for k, v := range headers {
			header.Set(k, v)
		}
	}

	return &api.Response{
		StatusCode: res.StatusCode,
		Header:     header,
		Body:       res.Body,
	}, nil
}

type lineHandlerAdapter struct {
	onLine api.LineHandler

	lock sync.Mutex
	err  error
}

func (h *lineHandlerAdapter) OnLine(line []byte) error {
	h.lock.Lock()
	defer h.lock.Unlock()

	if h.err != nil {
		return h.err
	}
	if len(line) > api.MaxStreamLineSize {
		h.err = errors.New("stream line is too large")
		return h.err
	}

	h.err = h.onLine(line)
	return h.err
}

func (h *lineHandlerAdapter) error() error {
	h.lock.Lock()
	defer h.lock.Unlock()
	return h.err
}
