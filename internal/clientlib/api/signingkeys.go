package api

import (
	"context"
	"errors"
	"net/http"
	"net/url"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

var errInvalidSigningKeyID = errors.New("server sent an invalid signing key ID")

// ListSigningKeys returns metadata for the user's stored signing keys
func (c *Client) ListSigningKeys(ctx context.Context) ([]SigningKey, error) {
	var out []SigningKey
	err := c.get(ctx, "/v2/api/signing-keys", &out, callOptions{})
	if err != nil {
		return nil, err
	}

	for i := range out {
		if !protocolv2.IsPathSafeID(out[i].ID) {
			return nil, errInvalidSigningKeyID
		}
	}

	return out, nil
}

// GetSigningKey returns a stored signing key including its public key and publication proof
func (c *Client) GetSigningKey(ctx context.Context, id string) (*SigningKeyDetail, error) {
	var out SigningKeyDetail
	err := c.get(ctx, "/v2/api/signing-keys/"+id, &out, callOptions{})
	if err != nil {
		return nil, err
	}
	if !protocolv2.IsPathSafeID(out.ID) {
		return nil, errInvalidSigningKeyID
	}

	return &out, nil
}

func (c *Client) CreateSigningKey(ctx context.Context, req *CreateSigningKeyRequest) (*SigningKey, error) {
	var out SigningKey
	err := c.post(ctx, "/v2/api/signing-keys", req, &out, callOptions{})
	if err != nil {
		return nil, err
	}
	if !protocolv2.IsPathSafeID(out.ID) {
		return nil, errInvalidSigningKeyID
	}

	return &out, nil
}

// SetSigningKeyPublished publishes or unpublishes a stored signing key
// Publishing a key that has no stored proof requires proof to be non-nil
func (c *Client) SetSigningKeyPublished(ctx context.Context, id string, published bool, proof *SigningKeyPublicationProof) (*SigningKey, error) {
	body := struct {
		SigningKeyPublicationProof

		Published bool `json:"published"`
	}{
		Published: published,
	}
	if proof != nil {
		body.SigningKeyPublicationProof = *proof
	}

	var out SigningKey
	err := c.post(ctx, "/v2/api/signing-keys/"+id, body, &out, callOptions{})
	if err != nil {
		return nil, err
	}
	if !protocolv2.IsPathSafeID(out.ID) {
		return nil, errInvalidSigningKeyID
	}

	return &out, nil
}

func (c *Client) DeleteSigningKey(ctx context.Context, id string) error {
	return c.call(ctx, http.MethodDelete, "/v2/api/signing-keys/"+id, nil, nil, callOptions{})
}

// AuditEvents returns a newest-first page of audit events, optionally filtered by cursor and eventType
func (c *Client) AuditEvents(ctx context.Context, cursor string, eventType string) (*AuditEvents, error) {
	params := url.Values{}
	if cursor != "" {
		params.Set("cursor", cursor)
	}
	if eventType != "" {
		params.Set("eventType", eventType)
	}

	path := "/v2/api/audit-events"
	if len(params) > 0 {
		path += "?" + params.Encode()
	}

	var out AuditEvents
	err := c.get(ctx, path, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}
