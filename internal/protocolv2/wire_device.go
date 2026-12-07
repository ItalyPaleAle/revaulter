package protocolv2

// Request and response bodies of the device login and pairing endpoints, shared by the server and the native client library
// Binary values are unpadded base64url and timestamps are Unix seconds

// DeviceLoginBeginRequest is the body of POST /v2/auth/device/login/begin
type DeviceLoginBeginRequest struct {
	UserID       string `json:"userId"`
	CredentialID string `json:"credentialId"`
}

// DeviceLoginBeginResponse carries the challenge the device signs
type DeviceLoginBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
}

// DeviceLoginFinishRequest is the body of POST /v2/auth/device/login/finish
// Both signatures cover CanonicalDeviceLoginMessage
type DeviceLoginFinishRequest struct {
	ChallengeID      string `json:"challengeId"`
	CredentialID     string `json:"credentialId"`
	SignatureEs384   string `json:"signatureEs384"`
	SignatureMldsa87 string `json:"signatureMldsa87"`
}

// DeviceLoginFinishResponse returns the bearer session token and the device's wrapped keys
// Other session details come from GET /v2/auth/session
type DeviceLoginFinishResponse struct {
	Authenticated             bool   `json:"authenticated"`
	SessionToken              string `json:"sessionToken"`
	SessionExpiresAt          int64  `json:"sessionExpiresAt"`
	UserID                    string `json:"userId"`
	WrappedPrimaryKey         string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey          string `json:"wrappedAnchorKey"`
	CredentialWrappedKeyEpoch int64  `json:"credentialWrappedKeyEpoch"`
	WrappedKeyStale           bool   `json:"wrappedKeyStale"`
}

// Pairing session statuses, which only move forward: created, hello, nonce, completed
// A session can be canceled at any point before it completes
// PairingStatusExpired is never stored, and is reported for a session that expired before it ended
const (
	PairingStatusCreated   = "created"
	PairingStatusHello     = "hello"
	PairingStatusNonce     = "nonce"
	PairingStatusCompleted = "completed"
	PairingStatusCanceled  = "canceled"
	PairingStatusExpired   = "expired"
)

// PairingKnownStatusParam is the GET /v2/auth/pairing/:id query parameter that makes it a long-poll
const PairingKnownStatusParam = "knownStatus"

// IsValidPairingStatus reports whether s is one of the pairing session statuses
func IsValidPairingStatus(s string) bool {
	switch s {
	case PairingStatusCreated, PairingStatusHello, PairingStatusNonce, PairingStatusCompleted, PairingStatusCanceled, PairingStatusExpired:
		return true
	default:
		return false
	}
}

// PairingCreateRequest is the body of POST /v2/auth/pairing/create, sent by the existing client
// Server is the payload's base URL, stored to rebuild the transcript when verifying the hello
type PairingCreateRequest struct {
	Server string `json:"server"`
}

// PairingCreateResponse returns the new session's ID and expiry
type PairingCreateResponse struct {
	SessionID string `json:"sessionId"`
	ExpiresAt int64  `json:"expiresAt"`
}

// PairingHelloRequest is the body of POST /v2/auth/pairing/hello, sent by the new device
// UserID and SessionID come from the pairing payload, and the session ID is the device's capability for the session
type PairingHelloRequest struct {
	UserID    string       `json:"userId"`
	SessionID string       `json:"sessionId"`
	Hello     PairingHello `json:"hello"`
}

// PairingSessionResponse is returned by GET /v2/auth/pairing/:id to the existing client
// With knownStatus, it long-polls until the status changes, the session expires, or the client disconnects
type PairingSessionResponse struct {
	SessionID         string        `json:"sessionId"`
	Status            string        `json:"status"`
	ExpiresAt         int64         `json:"expiresAt"`
	Hello             *PairingHello `json:"hello,omitempty"`
	CompletedRecordID string        `json:"completedRecordId,omitempty"`
}

// PairingNonceRequest is the body of POST /v2/auth/pairing/nonce, sent by the existing client
// NonceMAC is PairingNonceMAC over a PairingNoncePayload that binds the nonce to the accepted hello
// The signatures are the anchor's, over the PairingNonceSignaturePayload of the same nonce
type PairingNonceRequest struct {
	SessionID        string `json:"sessionId"`
	Nonce            string `json:"nonce"`
	NonceMAC         string `json:"nonceMac"`
	SignatureEs384   string `json:"signatureEs384"`
	SignatureMldsa87 string `json:"signatureMldsa87"`
}

// PairingDeviceStatusRequest is the body of POST /v2/auth/pairing/device-status, sent by the new device
// It's a POST to keep the session ID, the device's capability, out of URLs and access logs
// With KnownStatus, it long-polls until the status changes, the session expires, or the client disconnects
type PairingDeviceStatusRequest struct {
	UserID      string `json:"userId"`
	SessionID   string `json:"sessionId"`
	KnownStatus string `json:"knownStatus,omitempty"`
}

// PairingDeviceStatusResponse is returned by POST /v2/auth/pairing/device-status to the new device
// The nonce fields are set once the existing client sends them
// The anchor public keys come from the user's record, and the device checks them against the fingerprint it pinned from the payload
type PairingDeviceStatusResponse struct {
	Status                 string `json:"status"`
	ExpiresAt              int64  `json:"expiresAt"`
	Nonce                  string `json:"nonce,omitempty"`
	NonceMAC               string `json:"nonceMac,omitempty"`
	NonceSignatureEs384    string `json:"nonceSignatureEs384,omitempty"`
	NonceSignatureMldsa87  string `json:"nonceSignatureMldsa87,omitempty"`
	AnchorEs384PublicKey   string `json:"anchorEs384PublicKey,omitempty"`
	AnchorMldsa87PublicKey string `json:"anchorMldsa87PublicKey,omitempty"`
}

// PairingCompleteRequest is the body of POST /v2/auth/pairing/complete, sent by the existing client
// The attestation is an AttestationPayloadV2 for a device credential, signed by the user's anchor
type PairingCompleteRequest struct {
	SessionID                   string `json:"sessionId"`
	DisplayName                 string `json:"displayName"`
	WrappedPrimaryKey           string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey            string `json:"wrappedAnchorKey"`
	AttestationPayload          string `json:"attestationPayload"`
	AttestationSignatureEs384   string `json:"attestationSignatureEs384"`
	AttestationSignatureMldsa87 string `json:"attestationSignatureMldsa87"`
}

// PairingCompleteResponse identifies the added credential
// ID is the server's record ID for the credential endpoints, and CredentialID is the device's ID from the hello
type PairingCompleteResponse struct {
	ID           string `json:"id"`
	CredentialID string `json:"credentialId"`
}

// PairingCancelRequest is the body of POST /v2/auth/pairing/cancel, sent by the existing client
type PairingCancelRequest struct {
	SessionID string `json:"sessionId"`
}
