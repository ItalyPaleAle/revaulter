package mobile

import (
	"bytes"
	"context"
	"crypto/ecdh"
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

// DeviceKeys performs private-key operations for a single device credential
// Platform implementations manage storage and should share a mutex-protected authentication context across operations
// That context should re-authenticate the user lazily, only once the OS reuse window for it expires
type DeviceKeys interface {
	// SignES384PublicKey returns the uncompressed P-384 signing public key, 97 bytes
	SignES384PublicKey() ([]byte, error)
	// KaP384PublicKey returns the uncompressed P-384 key-agreement public key, 97 bytes
	KaP384PublicKey() ([]byte, error)
	// SignMLDSA87PublicKey returns the raw ML-DSA-87 public key, 2,592 bytes
	SignMLDSA87PublicKey() ([]byte, error)
	// KemMLKEM1024PublicKey returns the raw ML-KEM-1024 encapsulation key, 1,568 bytes
	KemMLKEM1024PublicKey() ([]byte, error)

	// SignES384 signs SHA-384(message) with ECDSA P-384 and returns raw r||s, 96 bytes
	SignES384(message []byte) ([]byte, error)
	// SignMLDSA87 signs message using pure ML-DSA-87 with an empty context, 4,627 bytes
	SignMLDSA87(message []byte) ([]byte, error)
	// ECDHP384 performs P-384 ECDH with an uncompressed ephemeral point, returning the 48-byte x-coordinate
	ECDHP384(ephemeralPublicKey []byte) ([]byte, error)
	// DecapsulateMLKEM1024 performs ML-KEM-1024 decapsulation, returning the 32-byte shared secret
	DecapsulateMLKEM1024(ciphertext []byte) ([]byte, error)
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
		// gobind passes byte slice arguments over memory it frees when the call returns, so keep a copy
		Body: bytes.Clone(body),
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
		a.keys.SignES384PublicKey,
		a.keys.KaP384PublicKey,
		a.keys.SignMLDSA87PublicKey,
		a.keys.KemMLKEM1024PublicKey,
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
		SignEs384:    encoded[0],
		KaP384:       encoded[1],
		SignMldsa87:  encoded[2],
		KemMlkem1024: encoded[3],
	}

	// Validate key sizes and curve membership before use
	_, err := keys.Parse()
	if err != nil {
		return nil, fmt.Errorf("invalid device public keys: %w", err)
	}

	return keys, nil
}

func (a deviceKeysAdapter) SignES384(message []byte) ([]byte, error) {
	sig, err := a.keys.SignES384(message)
	if err != nil {
		return nil, bridgePlatformError(err, nil)
	}
	return sig, nil
}

func (a deviceKeysAdapter) SignMLDSA87(message []byte) ([]byte, error) {
	sig, err := a.keys.SignMLDSA87(message)
	if err != nil {
		return nil, bridgePlatformError(err, nil)
	}
	return sig, nil
}

func (a deviceKeysAdapter) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	_, err := ecdh.P384().NewPublicKey(ephemeralPublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid ephemeral P-384 public key: %w", err)
	}

	secret, err := a.keys.ECDHP384(ephemeralPublicKey)
	if err != nil {
		return nil, bridgePlatformError(err, nil)
	}
	return secret, nil
}

func (a deviceKeysAdapter) DecapsulateMLKEM1024(mlkemCiphertext []byte) ([]byte, error) {
	secret, err := a.keys.DecapsulateMLKEM1024(mlkemCiphertext)
	if err != nil {
		return nil, bridgePlatformError(err, nil)
	}
	return secret, nil
}

type keyFactoryAdapter struct {
	factory KeyFactory
}

func (a keyFactoryAdapter) Create() (devicekeys.DeviceKeys, []byte, error) {
	handles, err := a.factory.CreateKeys()
	if err != nil {
		return nil, nil, bridgePlatformError(err, nil)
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
		return nil, bridgePlatformError(err, nil)
	}
	if keys == nil {
		return nil, errors.New("key factory returned nil keys")
	}

	return deviceKeysAdapter{keys: keys}, nil
}

func (a keyFactoryAdapter) Delete(handles []byte) error {
	return bridgePlatformError(a.factory.DeleteKeys(handles), nil)
}

type pinStoreAdapter struct {
	store PinStore
}

func (a pinStoreAdapter) GetPin(server string, userID string) (string, error) {
	pin, err := a.store.GetPin(server, userID)
	if err != nil {
		return "", bridgePlatformError(err, errKeychain)
	}
	return pin, nil
}

func (a pinStoreAdapter) SetPin(server string, userID string, fingerprint string) error {
	return bridgePlatformError(a.store.SetPin(server, userID, fingerprint), errKeychain)
}

func (a pinStoreAdapter) DeletePin(server string, userID string) error {
	return bridgePlatformError(a.store.DeletePin(server, userID), errKeychain)
}

type accountStoreAdapter struct {
	store AccountStore
}

func (a accountStoreAdapter) Load(server string, userID string) (*session.AccountState, error) {
	stateJSON, err := a.store.Load(server, userID)
	if err != nil {
		return nil, bridgePlatformError(err, errKeychain)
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

	return bridgePlatformError(a.store.Save(server, userID, string(stateJSON)), errKeychain)
}

func (a accountStoreAdapter) Delete(server string, userID string) error {
	return bridgePlatformError(a.store.Delete(server, userID), errKeychain)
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
