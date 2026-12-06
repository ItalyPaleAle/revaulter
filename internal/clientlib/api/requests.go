package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// RequestStatusRemoved marks a request that is no longer pending in the WatchRequests stream
const RequestStatusRemoved = "removed"

var (
	// streamIdleTimeout closes a WatchRequests stream if no lines (including keepalives) arrive within this window
	streamIdleTimeout = 5 * time.Minute

	errStreamIdle          = errors.New("request stream idle")
	errInvalidRequestState = errors.New("server sent an invalid request state")
)

func (c *Client) ListRequests(ctx context.Context) ([]cryptocore.RequestSummary, error) {
	var out []cryptocore.RequestSummary
	err := c.get(ctx, "/v2/api/list", &out, callOptions{})
	if err != nil {
		return nil, err
	}

	for i := range out {
		if !protocolv2.IsPathSafeID(out[i].State) {
			return nil, errInvalidRequestState
		}
	}

	return out, nil
}

// WatchRequests streams pending request snapshots and updates until ctx is canceled or the stream closes
// Server-closed or idle streams return nil so the caller can reconnect
func (c *Client) WatchRequests(ctx context.Context, onRequest func(item *cryptocore.RequestSummary) error) error {
	return c.WatchRequestsWithToken(ctx, "", onRequest)
}

// WatchRequestsWithToken streams pending request snapshots and updates using sessionToken when non-empty
func (c *Client) WatchRequestsWithToken(ctx context.Context, sessionToken string, onRequest func(item *cryptocore.RequestSummary) error) error {
	ctx, cancel := context.WithCancelCause(ctx)
	defer cancel(nil)

	req, err := c.newRequest(http.MethodGet, "/v2/api/list", nil, callOptions{sessionToken: sessionToken})
	if err != nil {
		return err
	}
	req.Header.Set("Accept", ndJSONContentType)

	idle := time.AfterFunc(streamIdleTimeout, func() {
		cancel(errStreamIdle)
	})
	defer idle.Stop()

	res, err := c.transport.Stream(ctx, req, func(line []byte) error {
		idle.Reset(streamIdleTimeout)

		var item cryptocore.RequestSummary
		err := json.Unmarshal(line, &item)
		if err != nil {
			return fmt.Errorf("failed to decode list update: %w", err)
		}

		// Ignore empty keepalive objects
		if item.State == "" || item.Status == "" {
			return nil
		}
		if !protocolv2.IsPathSafeID(item.State) {
			return errInvalidRequestState
		}

		return onRequest(&item)
	})
	if errors.Is(context.Cause(ctx), errStreamIdle) {
		return nil
	} else if err != nil {
		return err
	}

	err = responseError(res)
	if err != nil {
		return err
	}
	if !isContentType(res.Header, ndJSONContentType) {
		return errors.New("stream response is not NDJSON")
	}

	return nil
}

// GetRequest fetches a pending request and its encrypted payload
func (c *Client) GetRequest(ctx context.Context, state string) (*cryptocore.Request, error) {
	var out cryptocore.Request
	err := c.get(ctx, "/v2/api/request/"+state, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// ConfirmRequest submits the encrypted response for an approved request
// For sign requests, publicKey registers the derived signing key if not already stored
func (c *Client) ConfirmRequest(ctx context.Context, state string, envelope *protocolv2.ResponseEnvelope, publicKey *cryptocore.SigningPublicKey) error {
	body := map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": envelope,
	}
	if publicKey != nil {
		body["publicKey"] = publicKey
	}

	return c.post(ctx, "/v2/api/confirm", body, nil, callOptions{})
}

func (c *Client) CancelRequest(ctx context.Context, state string) error {
	return c.post(ctx, "/v2/api/confirm", map[string]any{
		"state":  state,
		"cancel": true,
	}, nil, callOptions{})
}
