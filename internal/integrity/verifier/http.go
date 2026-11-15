package verifier

import (
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
)

// maxDocumentSize is the largest response body read from the server, for each document
const maxDocumentSize = 5 << 20

// Sentinel errors that callers can detect with errors.Is
var (
	ErrNoIntegrity      = errors.New("server reports hasIntegrity=false: this build does not carry a signed integrity manifest")
	ErrUnexpectedAPIVer = errors.New("unexpected apiVersion")
	ErrDocumentTooLarge = errors.New("response body is larger than 5 MiB")
)

// NewHTTPClient builds an HTTP/2-capable client suitable for contacting a Revaulter server
// It optionally allows h2c (HTTP/2 Cleartext) and skipping TLS verification, to support local development
func NewHTTPClient(serverURL string, insecure, noH2C bool) (*http.Client, error) {
	parsed, err := url.Parse(serverURL)
	if err != nil {
		return nil, fmt.Errorf("invalid server URL: %w", err)
	}

	protocols := &http.Protocols{}
	if parsed.Scheme == "http" && !noH2C {
		protocols.SetUnencryptedHTTP2(true)
	} else {
		protocols.SetHTTP2(true)
	}

	transport := &http.Transport{
		IdleConnTimeout: 90 * time.Second,
		HTTP2: &http.HTTP2Config{
			WriteByteTimeout: 30 * time.Second,
		},
		Protocols: protocols,
	}

	if insecure {
		transport.TLSClientConfig = &tls.Config{
			// #nosec G402
			InsecureSkipVerify: true,
		}
	}

	return &http.Client{
		// Disable following redirects
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
		Transport: transport,
	}, nil
}

// doJSONRequest sends req and decodes a JSON response into out
// On non-2xx responses it returns an error that tries to surface the server-side error message
func doJSONRequest(client *http.Client, req *http.Request, out any) error {
	// #nosec G704 -- redirects are disabled on the client and req targets are built from the already parsed server URL used to create the verifier client
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()

	body, err := readLimitedBody(res.Body)
	if err != nil {
		return err
	}

	if res.StatusCode >= 400 {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(body, &e)
		if e.Error != "" {
			return fmt.Errorf("%s (status %d)", e.Error, res.StatusCode)
		}
		return fmt.Errorf("response status code: %d", res.StatusCode)
	}
	if out == nil {
		return nil
	}

	err = json.Unmarshal(body, out)
	if err != nil {
		return fmt.Errorf("decode response: %w", err)
	}

	return nil
}

// readLimitedBody reads a response body, failing with ErrDocumentTooLarge if it's larger than maxDocumentSize
func readLimitedBody(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, maxDocumentSize+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxDocumentSize {
		return nil, ErrDocumentTooLarge
	}

	return body, nil
}
