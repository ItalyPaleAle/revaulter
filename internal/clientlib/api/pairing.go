package api

import (
	"context"
	"errors"
	"net/url"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// PairingCreate opens a pairing session for server
func (c *Client) PairingCreate(ctx context.Context, server string) (*protocolv2.PairingCreateResponse, error) {
	var out protocolv2.PairingCreateResponse
	err := c.post(ctx, "/v2/auth/pairing/create", protocolv2.PairingCreateRequest{Server: server}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	if !protocolv2.IsPathSafeID(out.SessionID) {
		return nil, errors.New("server sent an invalid pairing session ID")
	}

	return &out, nil
}

// PairingGet fetches a pairing session
// When knownStatus is non-empty, the call long-polls until the status changes or the session expires
func (c *Client) PairingGet(ctx context.Context, sessionID string, knownStatus string) (*protocolv2.PairingSessionResponse, error) {
	path := "/v2/auth/pairing/" + sessionID
	opts := callOptions{}
	if knownStatus != "" {
		path += "?" + url.Values{protocolv2.PairingKnownStatusParam: []string{knownStatus}}.Encode()
		opts.longPoll = longPollTimeout
	}

	var out protocolv2.PairingSessionResponse
	err := c.get(ctx, path, &out, opts)
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// PairingNonce submits the existing client's nonce and MAC for an accepted hello
func (c *Client) PairingNonce(ctx context.Context, req *protocolv2.PairingNonceRequest) error {
	return c.post(ctx, "/v2/auth/pairing/nonce", req, &okResponse{}, callOptions{})
}

// PairingComplete registers the paired device credential
func (c *Client) PairingComplete(ctx context.Context, req *protocolv2.PairingCompleteRequest) (*protocolv2.PairingCompleteResponse, error) {
	var out protocolv2.PairingCompleteResponse
	err := c.post(ctx, "/v2/auth/pairing/complete", req, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// PairingCancel cancels an open pairing session
func (c *Client) PairingCancel(ctx context.Context, sessionID string) error {
	return c.post(ctx, "/v2/auth/pairing/cancel", protocolv2.PairingCancelRequest{SessionID: sessionID}, &okResponse{}, callOptions{})
}

// PairingHello submits the joining device's hello (unauthenticated)
func (c *Client) PairingHello(ctx context.Context, req *protocolv2.PairingHelloRequest) error {
	return c.post(ctx, "/v2/auth/pairing/hello", req, &okResponse{}, callOptions{anonymous: true})
}

// PairingDeviceStatus fetches the pairing status for the joining device (unauthenticated)
// When req.KnownStatus is non-empty, the call long-polls until the status changes or the session expires
func (c *Client) PairingDeviceStatus(ctx context.Context, req *protocolv2.PairingDeviceStatusRequest) (*protocolv2.PairingDeviceStatusResponse, error) {
	opts := callOptions{anonymous: true}
	if req.KnownStatus != "" {
		opts.longPoll = longPollTimeout
	}

	var out protocolv2.PairingDeviceStatusResponse
	err := c.post(ctx, "/v2/auth/pairing/device-status", req, &out, opts)
	if err != nil {
		return nil, err
	}

	return &out, nil
}
