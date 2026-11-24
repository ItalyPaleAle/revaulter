package api

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
)

const (
	MaxResponseSize   = 4 << 20 // 4MB
	MaxStreamLineSize = 1 << 20 // 1MB
)

// Request is an outbound HTTP request passed to Transport
type Request struct {
	Method string
	// Absolute URL including query string
	URL    string
	Header http.Header
	Body   []byte
}

type Response struct {
	StatusCode int
	Header     http.Header
	Body       []byte
}

// LineHandler processes a non-empty line (without line endings) from a streaming response
// Callers must not use the slice after LineHandler returns
type LineHandler func(line []byte) error

// Transport executes HTTP requests for Client
type Transport interface {
	// Do sends req and returns the buffered response regardless of status code
	Do(ctx context.Context, req *Request) (*Response, error)
	// Stream sends req and passes each line of a 2xx response to onLine
	// 2xx responses: the returned Response has an empty Body
	// Non-2xx responses: return the full Body without calling onLine
	Stream(ctx context.Context, req *Request, onLine LineHandler) (*Response, error)
}

// HTTPTransport implements Transport
type HTTPTransport struct {
	client *http.Client
}

// NewHTTPTransport wraps client
// Note: do not set a global Timeout in the client
func NewHTTPTransport(client *http.Client) *HTTPTransport {
	if client == nil {
		// Create a default client that doesn't follow redirects
		client = &http.Client{
			Transport: http.DefaultClient.Transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}

	return &HTTPTransport{
		client: client,
	}
}

// Do implements Transport
func (t *HTTPTransport) Do(ctx context.Context, req *Request) (*Response, error) {
	res, err := t.send(ctx, req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	body, err := readLimited(res.Body)
	if err != nil {
		return nil, err
	}

	return &Response{
		StatusCode: res.StatusCode,
		Header:     res.Header,
		Body:       body,
	}, nil
}

// Stream implements Transport
func (t *HTTPTransport) Stream(ctx context.Context, req *Request, onLine LineHandler) (*Response, error) {
	res, err := t.send(ctx, req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()

	out := &Response{
		StatusCode: res.StatusCode,
		Header:     res.Header,
	}

	// Buffer error bodies so the caller can extract the server error message
	if res.StatusCode < 200 || res.StatusCode > 299 {
		out.Body, err = readLimited(res.Body)
		if err != nil {
			return nil, err
		}
		return out, nil
	}

	scanner := bufio.NewScanner(res.Body)
	scanner.Buffer(make([]byte, 0, 64<<10), MaxStreamLineSize) // 64KB buffer
	for scanner.Scan() {
		line := bytes.TrimSpace(scanner.Bytes())
		if len(line) == 0 {
			continue
		}

		err = onLine(line)
		if err != nil {
			return nil, err
		}
	}

	err = scanner.Err()
	if err != nil {
		return nil, fmt.Errorf("failed to read stream: %w", err)
	}

	return out, nil
}

func (t *HTTPTransport) send(ctx context.Context, req *Request) (*http.Response, error) {
	var body io.Reader
	if len(req.Body) > 0 {
		body = bytes.NewReader(req.Body)
	}

	httpReq, err := http.NewRequestWithContext(ctx, req.Method, req.URL, body)
	if err != nil {
		return nil, fmt.Errorf("failed to create request: %w", err)
	}

	maps.Copy(httpReq.Header, req.Header)

	res, err := t.client.Do(httpReq)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}

	return res, nil
}

func readLimited(r io.Reader) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r, MaxResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("failed to read response: %w", err)
	}
	if len(body) > MaxResponseSize {
		return nil, errors.New("response is too large")
	}

	return body, nil
}
