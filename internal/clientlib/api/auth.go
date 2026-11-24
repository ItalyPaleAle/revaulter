package api

import (
	"context"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

type okResponse struct {
	OK bool `json:"ok"`
}

// Info returns server version metadata
func (c *Client) Info(ctx context.Context) (*ServerInfo, error) {
	var out ServerInfo
	err := c.get(ctx, "/info", &out, callOptions{anonymous: true})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// DeviceLoginBegin requests a login challenge for a device credential
func (c *Client) DeviceLoginBegin(ctx context.Context, userID string, credentialID string) (*protocolv2.DeviceLoginBeginResponse, error) {
	var out protocolv2.DeviceLoginBeginResponse
	err := c.post(ctx, "/v2/auth/device/login/begin", protocolv2.DeviceLoginBeginRequest{
		UserID:       userID,
		CredentialID: credentialID,
	}, &out, callOptions{anonymous: true})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// DeviceLoginFinish completes device login and returns the session token and wrapped keys
func (c *Client) DeviceLoginFinish(ctx context.Context, req *protocolv2.DeviceLoginFinishRequest) (*protocolv2.DeviceLoginFinishResponse, error) {
	var out protocolv2.DeviceLoginFinishResponse
	err := c.post(ctx, "/v2/auth/device/login/finish", req, &out, callOptions{anonymous: true})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// Session returns the signed-in user's account and session state
func (c *Client) Session(ctx context.Context) (*SessionInfo, error) {
	var out SessionInfo
	err := c.get(ctx, "/v2/auth/session", &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// PubkeyBundle fetches the user's signed public key bundle
func (c *Client) PubkeyBundle(ctx context.Context) (*PubkeyBundle, error) {
	var out PubkeyBundle
	err := c.get(ctx, "/v2/auth/pubkey-bundle", &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// SetPubkeyBundle publishes the initial v3 public key bundle when migrating a pre-v3 account
func (c *Client) SetPubkeyBundle(ctx context.Context, req *SetPubkeyBundleRequest) error {
	return c.post(ctx, "/v2/auth/pubkey-bundle", req, nil, callOptions{})
}

// Logout records a sign-out event in the audit log
// Note: sessions are managed with bearer tokens and are not revoked server-side
func (c *Client) Logout(ctx context.Context) error {
	return c.post(ctx, "/v2/auth/logout", struct{}{}, nil, callOptions{})
}

// UpdateDisplayName updates the user's display name and returns the stored value
func (c *Client) UpdateDisplayName(ctx context.Context, displayName string) (string, error) {
	var out struct {
		DisplayName string `json:"displayName"`
	}
	err := c.post(ctx, "/v2/auth/update-display-name", map[string]string{"displayName": displayName}, &out, callOptions{})
	if err != nil {
		return "", err
	}

	return out.DisplayName, nil
}

// ReauthBegin requests a confirmation challenge for one of the ReauthAction constants
func (c *Client) ReauthBegin(ctx context.Context, action string) (*ReauthChallenge, error) {
	var out ReauthChallenge
	err := c.post(ctx, "/v2/auth/reauth/begin", map[string]string{"action": action}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// SetAllowedIPs replaces the CLI source IP allowlist
func (c *Client) SetAllowedIPs(ctx context.Context, allowedIPs []string, reauth *Reauth) ([]string, error) {
	if allowedIPs == nil {
		allowedIPs = []string{}
	}

	var out struct {
		AllowedIPs []string `json:"allowedIps"`
	}
	err := c.post(ctx, "/v2/auth/allowed-ips", map[string]any{
		"allowedIps": allowedIPs,
		"reauth":     reauth,
	}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return out.AllowedIPs, nil
}

// RegenerateRequestKey rotates the user's request key and returns the new key
func (c *Client) RegenerateRequestKey(ctx context.Context, reauth *Reauth) (string, error) {
	var out struct {
		RequestKey string `json:"requestKey"`
	}
	err := c.post(ctx, "/v2/auth/regenerate-request-key", map[string]any{"reauth": reauth}, &out, callOptions{})
	if err != nil {
		return "", err
	}

	return out.RequestKey, nil
}

// SetRequestAuthMethods updates which CLI request authentication methods are enabled
func (c *Client) SetRequestAuthMethods(ctx context.Context, methods RequestAuthMethods, reauth *Reauth) (*RequestAuthMethods, error) {
	var out RequestAuthMethods
	err := c.post(ctx, "/v2/auth/request-auth-methods", map[string]any{
		"requestKeyEnabled":  methods.RequestKeyEnabled,
		"requestOidcEnabled": methods.RequestOIDCEnabled,
		"reauth":             reauth,
	}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

// AddRequestOIDCIssuer adds a trusted OIDC issuer and returns the updated list
func (c *Client) AddRequestOIDCIssuer(ctx context.Context, issuer NewRequestOIDCIssuer, reauth *Reauth) ([]RequestOIDCIssuer, error) {
	var out struct {
		Issuers []RequestOIDCIssuer `json:"requestOidcIssuers"`
	}
	err := c.post(ctx, "/v2/auth/request-oidc-issuers/add", map[string]any{
		"displayName": issuer.DisplayName,
		"issuer":      issuer.Issuer,
		"audience":    issuer.Audience,
		"subject":     issuer.Subject,
		"jwksUrl":     issuer.JWKSURL,
		"reauth":      reauth,
	}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return out.Issuers, nil
}

// DeleteRequestOIDCIssuer deletes a trusted OIDC issuer and returns the updated list
func (c *Client) DeleteRequestOIDCIssuer(ctx context.Context, id string, reauth *Reauth) ([]RequestOIDCIssuer, error) {
	var out struct {
		Issuers []RequestOIDCIssuer `json:"requestOidcIssuers"`
	}
	err := c.post(ctx, "/v2/auth/request-oidc-issuers/delete", map[string]any{
		"id":     id,
		"reauth": reauth,
	}, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return out.Issuers, nil
}

// UpdateWrappedKey updates the current credential's key wrappers and any additional device wrappers in req.Devices
func (c *Client) UpdateWrappedKey(ctx context.Context, req *UpdateWrappedKeyRequest) (*UpdateWrappedKeyResponse, error) {
	var out UpdateWrappedKeyResponse
	err := c.post(ctx, "/v2/auth/update-wrapped-key", req, &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return &out, nil
}

func (c *Client) ListCredentials(ctx context.Context) ([]Credential, error) {
	var out []Credential
	err := c.get(ctx, "/v2/auth/credentials", &out, callOptions{})
	if err != nil {
		return nil, err
	}

	return out, nil
}

// RenameCredential updates a credential's display name by record ID
func (c *Client) RenameCredential(ctx context.Context, id string, displayName string) error {
	return c.post(ctx, "/v2/auth/credentials/rename", map[string]string{
		"id":          id,
		"displayName": displayName,
	}, &okResponse{}, callOptions{})
}

// DeleteCredential deletes a credential by record ID
func (c *Client) DeleteCredential(ctx context.Context, id string, reauth *Reauth) error {
	return c.post(ctx, "/v2/auth/credentials/delete", map[string]any{
		"id":     id,
		"reauth": reauth,
	}, &okResponse{}, callOptions{})
}
