package api

import (
	"encoding/json"
	"time"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// Binary fields are unpadded base64url
// Timestamps are Unix seconds

type ServerInfo struct {
	Product      string `json:"product"`
	APIVersion   int    `json:"apiVersion"`
	Version      string `json:"version,omitempty"`
	Commit       string `json:"commit,omitempty"`
	BuildDate    string `json:"buildDate,omitempty"`
	HasIntegrity bool   `json:"hasIntegrity"`
}

type RequestOIDCIssuer struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName,omitempty"`
	Issuer      string `json:"issuer"`
	Audience    string `json:"audience"`
	Subject     string `json:"subject"`
	JWKSURL     string `json:"jwksUrl,omitempty"`
	CreatedAt   int64  `json:"createdAt"`
}

type NewRequestOIDCIssuer struct {
	DisplayName string `json:"displayName"`
	Issuer      string `json:"issuer"`
	Audience    string `json:"audience"`
	Subject     string `json:"subject"`
	JWKSURL     string `json:"jwksUrl"`
}

type RequestAuthMethods struct {
	RequestKeyEnabled  bool `json:"requestKeyEnabled"`
	RequestOIDCEnabled bool `json:"requestOidcEnabled"`
}

type SessionInfo struct {
	Authenticated             bool                `json:"authenticated"`
	UserID                    string              `json:"userId"`
	DisplayName               string              `json:"displayName"`
	RequestKey                string              `json:"requestKey"`
	RequestKeyEnabled         bool                `json:"requestKeyEnabled"`
	RequestOIDCEnabled        bool                `json:"requestOidcEnabled"`
	RequestOIDCIssuers        []RequestOIDCIssuer `json:"requestOidcIssuers"`
	AnchorFingerprint         string              `json:"anchorFingerprint"`
	WrappedKeyEpoch           int64               `json:"wrappedKeyEpoch"`
	AllowedIPs                []string            `json:"allowedIps"`
	TTL                       int                 `json:"ttl"`
	CredentialWrappedKeyEpoch int64               `json:"credentialWrappedKeyEpoch"`
	PubkeyBundleVersion       int64               `json:"pubkeyBundleVersion"`
}

type PubkeyBundle struct {
	UserID                       string `json:"userId"`
	RequestEncAlg                string `json:"requestEncAlg"`
	RequestEncPubkey             string `json:"requestEncPubkey"`
	AnchorEs384PublicKey         string `json:"anchorEs384PublicKey"`
	AnchorMldsa87PublicKey       string `json:"anchorMldsa87PublicKey"`
	PubkeyBundleVersion          int64  `json:"pubkeyBundleVersion"`
	PubkeyBundleSignatureEs384   string `json:"pubkeyBundleSignatureEs384"`
	PubkeyBundleSignatureMldsa87 string `json:"pubkeyBundleSignatureMldsa87"`
}

type SetPubkeyBundleRequest struct {
	RequestEncAlg                string `json:"requestEncAlg"`
	RequestEncPubkey             string `json:"requestEncPubkey"`
	PubkeyBundleSignatureEs384   string `json:"pubkeyBundleSignatureEs384"`
	PubkeyBundleSignatureMldsa87 string `json:"pubkeyBundleSignatureMldsa87"`
	PubkeyBundleVersion          int64  `json:"pubkeyBundleVersion"`
}

type Credential struct {
	ID              string `json:"id"`
	CredentialID    string `json:"credentialId"`
	Type            string `json:"type"`
	DisplayName     string `json:"displayName"`
	WrappedKeyEpoch int64  `json:"wrappedKeyEpoch"`
	WrappedKeyStale bool   `json:"wrappedKeyStale"`
	CreatedAt       int64  `json:"createdAt"`
	LastUsedAt      int64  `json:"lastUsedAt"`

	// Populated for device credentials
	PublicKeys                  *protocolv2.DevicePublicKeys `json:"publicKeys,omitempty"`
	AttestationPayload          string                       `json:"attestationPayload,omitempty"`
	AttestationSignatureEs384   string                       `json:"attestationSignatureEs384,omitempty"`
	AttestationSignatureMldsa87 string                       `json:"attestationSignatureMldsa87,omitempty"`
}

// Sensitive actions requiring passkey or device re-authentication
const (
	ReauthActionUpdateWrappedKey        = "update-wrapped-key"
	ReauthActionDeleteCredential        = "delete-credential" // #nosec G101 -- not a credential
	ReauthActionAllowedIPs              = "allowed-ips"
	ReauthActionRegenerateRequestKey    = "regenerate-request-key"
	ReauthActionRequestAuthMethods      = "request-auth-methods"
	ReauthActionAddRequestOIDCIssuer    = "add-request-oidc-issuer"
	ReauthActionDeleteRequestOIDCIssuer = "delete-request-oidc-issuer"
)

type ReauthChallenge struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`

	// WebAuthn options for passkey sessions only
	Options json.RawMessage `json:"options,omitempty"`
}

type Reauth struct {
	ChallengeID      string          `json:"challengeId"`
	Credential       json.RawMessage `json:"credential,omitempty"`
	SignatureEs384   string          `json:"signatureEs384,omitempty"`
	SignatureMldsa87 string          `json:"signatureMldsa87,omitempty"`
}

type UpdateWrappedKeyRequest struct {
	CredentialID                string                   `json:"credentialId"`
	WrappedPrimaryKey           string                   `json:"wrappedPrimaryKey"`
	WrappedAnchorKey            string                   `json:"wrappedAnchorKey"`
	AdvanceEpoch                bool                     `json:"advanceEpoch"`
	ExpectedWrappedKeyEpoch     *int64                   `json:"expectedWrappedKeyEpoch,omitempty"`
	ExpectedDeviceCredentialIDs *[]string                `json:"expectedDeviceCredentialIds,omitempty"`
	SignatureEs384              string                   `json:"signatureEs384"`
	SignatureMldsa87            string                   `json:"signatureMldsa87"`
	Reauth                      *Reauth                  `json:"reauth"`
	Devices                     []DeviceWrappedKeyUpdate `json:"devices,omitempty"`
}

type DeviceWrappedKeyUpdate struct {
	CredentialID      string `json:"credentialId"`
	WrappedPrimaryKey string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey  string `json:"wrappedAnchorKey"`
	SignatureEs384    string `json:"signatureEs384"`
	SignatureMldsa87  string `json:"signatureMldsa87"`
}

type UpdateWrappedKeyResponse struct {
	OK              bool  `json:"ok"`
	WrappedKeyEpoch int64 `json:"wrappedKeyEpoch"`
}

type SigningKey struct {
	ID                 string    `json:"id"`
	Algorithm          string    `json:"algorithm"`
	KeyLabel           string    `json:"keyLabel"`
	Published          bool      `json:"published"`
	HasProof           bool      `json:"hasProof"`
	PossessionVerified bool      `json:"possessionVerified"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
}

type SigningKeyDetail struct {
	SigningKey

	JWK                         json.RawMessage `json:"jwk"`
	PEM                         string          `json:"pem"`
	PublicationPayload          string          `json:"publicationPayload,omitempty"`
	PublicationSignatureEs384   string          `json:"publicationSignatureEs384,omitempty"`
	PublicationSignatureMldsa87 string          `json:"publicationSignatureMldsa87,omitempty"`
}

type SigningKeyPublicationProof struct {
	PublicationPayload          string `json:"publicationPayload,omitempty"`
	PublicationSignatureEs384   string `json:"publicationSignatureEs384,omitempty"`
	PublicationSignatureMldsa87 string `json:"publicationSignatureMldsa87,omitempty"`
	PossessionSignature         string `json:"possessionSignature,omitempty"`
}

type CreateSigningKeyRequest struct {
	SigningKeyPublicationProof

	Algorithm string          `json:"algorithm"`
	KeyLabel  string          `json:"keyLabel"`
	JWK       json.RawMessage `json:"jwk"`
	PEM       string          `json:"pem"`
	Published bool            `json:"published"`
}

type AuditEvent struct {
	ID            string          `json:"id"`
	CreatedAt     int64           `json:"createdAt"`
	EventType     string          `json:"eventType"`
	Outcome       string          `json:"outcome"`
	AuthMethod    string          `json:"authMethod"`
	ActorUserID   string          `json:"actorUserId,omitempty"`
	TargetUserID  string          `json:"targetUserId,omitempty"`
	SigningKeyID  string          `json:"signingKeyId,omitempty"`
	CredentialID  string          `json:"credentialId,omitempty"`
	RequestState  string          `json:"requestState,omitempty"`
	HTTPRequestID string          `json:"httpRequestId,omitempty"`
	ClientIP      string          `json:"clientIp,omitempty"`
	UserAgent     string          `json:"userAgent,omitempty"`
	Metadata      json.RawMessage `json:"metadata"`
}

type AuditEvents struct {
	Events     []AuditEvent `json:"events"`
	NextCursor string       `json:"nextCursor"`
}
