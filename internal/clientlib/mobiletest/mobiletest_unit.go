//go:build unit

package mobiletest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sync"

	"github.com/italypaleale/revaulter/client/lib/mobile"
	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
)

// KeyFactory implements mobile.KeyFactory using software keys
type KeyFactory struct{}

func (KeyFactory) CreateKeys() ([]byte, error) {
	keys, err := devicekeys.GenerateSoftwareKeys()
	if err != nil {
		return nil, err
	}

	return keys.Handles()
}

func (KeyFactory) LoadKeys(handles []byte) (mobile.DeviceKeys, error) {
	keys, err := devicekeys.LoadSoftwareKeys(handles)
	if err != nil {
		return nil, err
	}

	return NewDeviceKeys(keys), nil
}

func (KeyFactory) DeleteKeys(handles []byte) error {
	clear(handles)
	return nil
}

// DeviceKeys wraps a devicekeys.DeviceKeys as a mobile.DeviceKeys
type DeviceKeys struct {
	keys devicekeys.DeviceKeys
}

func NewDeviceKeys(keys devicekeys.DeviceKeys) *DeviceKeys {
	return &DeviceKeys{keys: keys}
}

func (d *DeviceKeys) publicKey(pick func(signEs384, kaP384, signMldsa87, kemMlkem1024 string) string) ([]byte, error) {
	pub, err := d.keys.PublicKeys()
	if err != nil {
		return nil, err
	}

	return base64.RawURLEncoding.DecodeString(pick(pub.SignEs384, pub.KaP384, pub.SignMldsa87, pub.KemMlkem1024))
}

func (d *DeviceKeys) SignES384PublicKey() ([]byte, error) {
	return d.publicKey(func(k, _, _, _ string) string { return k })
}

func (d *DeviceKeys) KaP384PublicKey() ([]byte, error) {
	return d.publicKey(func(_, k, _, _ string) string { return k })
}

func (d *DeviceKeys) SignMLDSA87PublicKey() ([]byte, error) {
	return d.publicKey(func(_, _, k, _ string) string { return k })
}

func (d *DeviceKeys) KemMLKEM1024PublicKey() ([]byte, error) {
	return d.publicKey(func(_, _, _, k string) string { return k })
}

func (d *DeviceKeys) SignES384(message []byte) ([]byte, error) {
	return d.keys.SignES384(message)
}

func (d *DeviceKeys) SignMLDSA87(message []byte) ([]byte, error) {
	return d.keys.SignMLDSA87(message)
}

func (d *DeviceKeys) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	return d.keys.ECDHP384(ephemeralPublicKey)
}

func (d *DeviceKeys) DecapsulateMLKEM1024(ciphertext []byte) ([]byte, error) {
	return d.keys.DecapsulateMLKEM1024(ciphertext)
}

// Transport implements mobile.Transport using net/http and records canceled request IDs
type Transport struct {
	client *http.Client

	lock          sync.Mutex
	cancels       map[int64]context.CancelFunc
	precanceledID map[int64]struct{}
	Canceled      []int64
}

func NewTransport(client *http.Client) *Transport {
	return &Transport{
		client:        client,
		cancels:       make(map[int64]context.CancelFunc),
		precanceledID: make(map[int64]struct{}),
	}
}

func (t *Transport) Do(request *mobile.HTTPRequest) (*mobile.HTTPResponse, error) {
	res, done, err := t.send(request)
	if err != nil {
		return nil, err
	}
	defer done()
	defer res.Body.Close()

	body, err := readLimitedBody(res.Body)
	if err != nil {
		return nil, err
	}

	return response(res, body)
}

func (t *Transport) Stream(request *mobile.HTTPRequest, handler mobile.LineHandler) (*mobile.HTTPResponse, error) {
	res, done, err := t.send(request)
	if err != nil {
		return nil, err
	}
	defer done()
	defer res.Body.Close()

	if res.StatusCode < 200 || res.StatusCode > 299 {
		body, rErr := readLimitedBody(res.Body)
		if rErr != nil {
			return nil, rErr
		}
		return response(res, body)
	}

	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), api.MaxStreamLineSize)
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		err = handler.OnLine(line)
		if err != nil {
			return nil, err
		}
	}
	err = scanner.Err()
	if err != nil {
		return nil, err
	}

	return response(res, nil)
}

func (t *Transport) Cancel(requestID int64) {
	t.lock.Lock()
	defer t.lock.Unlock()

	t.Canceled = append(t.Canceled, requestID)
	cancel, ok := t.cancels[requestID]
	if ok {
		cancel()
		return
	}
	if len(t.precanceledID) > 256 {
		clear(t.precanceledID)
	}
	t.precanceledID[requestID] = struct{}{}
}

func (t *Transport) send(request *mobile.HTTPRequest) (*http.Response, func(), error) {
	ctx, cancel := context.WithCancel(context.Background())
	t.lock.Lock()
	_, alreadyCanceled := t.precanceledID[request.ID]
	delete(t.precanceledID, request.ID)
	t.cancels[request.ID] = cancel
	t.lock.Unlock()
	if alreadyCanceled {
		cancel()
	}

	done := func() {
		t.lock.Lock()
		delete(t.cancels, request.ID)
		delete(t.precanceledID, request.ID)
		t.lock.Unlock()
		cancel()
	}

	var body io.Reader
	if len(request.Body) > 0 {
		body = bytes.NewReader(request.Body)
	}
	req, err := http.NewRequestWithContext(ctx, request.Method, request.URL, body)
	if err != nil {
		done()
		return nil, nil, err
	}

	var headers map[string]string
	err = json.Unmarshal([]byte(request.HeadersJSON), &headers)
	if err != nil {
		done()
		return nil, nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}

	res, err := t.client.Do(req)
	if err != nil {
		done()
		return nil, nil, err
	}

	return res, done, nil
}

func readLimitedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, api.MaxResponseSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > api.MaxResponseSize {
		return nil, errors.New("response is too large")
	}

	return body, nil
}

func response(res *http.Response, body []byte) (*mobile.HTTPResponse, error) {
	headers := make(map[string]string, len(res.Header))
	for k := range res.Header {
		headers[k] = res.Header.Get(k)
	}
	headersJSON, err := json.Marshal(headers)
	if err != nil {
		return nil, err
	}

	return mobile.NewHTTPResponse(res.StatusCode, string(headersJSON), body), nil
}

// AccountStore is an in-memory mobile.AccountStore
type AccountStore struct {
	lock     sync.Mutex
	accounts map[string]string
}

func NewAccountStore() *AccountStore {
	return &AccountStore{accounts: make(map[string]string)}
}

func (s *AccountStore) Load(server string, userID string) (string, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	return s.accounts[clientcore.TrustStoreKey(server, userID)], nil
}

func (s *AccountStore) Save(server string, userID string, stateJSON string) error {
	if stateJSON == "" {
		return errors.New("empty account state")
	}

	s.lock.Lock()
	defer s.lock.Unlock()
	s.accounts[clientcore.TrustStoreKey(server, userID)] = stateJSON
	return nil
}

func (s *AccountStore) Delete(server string, userID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	delete(s.accounts, clientcore.TrustStoreKey(server, userID))
	return nil
}

// RequestHandler adapts a function to mobile.RequestHandler
type RequestHandler func(requestJSON string) error

func (h RequestHandler) OnRequest(requestJSON string) error {
	return h(requestJSON)
}
