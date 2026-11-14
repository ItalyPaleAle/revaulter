package server

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"maps"
	"net/http"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/db"
)

// reauthAction is a sensitive action that a signed-in user must authorize with a fresh passkey assertion
// A session alone isn't enough for these actions, as a stolen session cookie could otherwise destroy the user's keys or open a long-lived channel for requests
type reauthAction string

const (
	reauthActionUpdateWrappedKey        reauthAction = "update-wrapped-key"
	reauthActionDeleteCredential        reauthAction = "delete-credential" // #nosec G101 -- This is the name of an action, not a credential
	reauthActionAllowedIPs              reauthAction = "allowed-ips"
	reauthActionRegenerateRequestKey    reauthAction = "regenerate-request-key"
	reauthActionRequestAuthMethods      reauthAction = "request-auth-methods"
	reauthActionAddRequestOIDCIssuer    reauthAction = "add-request-oidc-issuer"
	reauthActionDeleteRequestOIDCIssuer reauthAction = "delete-request-oidc-issuer"
)

// Reasons recorded in the audit events of actions that were denied because the passkey assertion was missing or invalid
const (
	reauthDeniedMissing            = "reauthMissing"
	reauthDeniedInvalidChallenge   = "reauthInvalidChallenge"
	reauthDeniedWrongAction        = "reauthWrongAction"
	reauthDeniedVerificationFailed = "reauthVerificationFailed"
	reauthDeniedWrongCredential    = "reauthWrongCredential" // #nosec G101 -- This is an audit reason, not a credential
	reauthDeniedSignCount          = "reauthSignCount"
)

// eventType returns the type of the audit event of the action, and false if the action isn't valid
func (a reauthAction) eventType() (db.EventType, bool) {
	switch a {
	case reauthActionUpdateWrappedKey:
		return db.AuditAuthWrappedKeyUpdate, true
	case reauthActionDeleteCredential:
		return db.AuditAuthCredentialDelete, true
	case reauthActionAllowedIPs:
		return db.AuditAuthAllowedIPsChange, true
	case reauthActionRegenerateRequestKey:
		return db.AuditAuthRequestKeyRegen, true
	case reauthActionRequestAuthMethods:
		return db.AuditAuthRequestAuthMethods, true
	case reauthActionAddRequestOIDCIssuer:
		return db.AuditAuthOIDCIssuerAdd, true
	case reauthActionDeleteRequestOIDCIssuer:
		return db.AuditAuthOIDCIssuerDelete, true
	default:
		return "", false
	}
}

//nolint:errname
var (
	reauthRequiredResponseError = NewResponseError(http.StatusForbidden, "This action must be confirmed with a passkey")
	// Sessions issued by older versions don't record the passkey the user signed in with
	sessionMissingCredentialResponseError = NewResponseError(http.StatusForbidden, "Sign in again to perform this action")
)

// v2ReauthAssertion is a fresh passkey assertion, which a signed-in user sends with a request to authorize a sensitive action
type v2ReauthAssertion struct {
	ChallengeID string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"`
}

type v2AuthReauthBeginRequest struct {
	Action reauthAction `json:"action"`
}

type v2AuthReauthBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
	Options     any    `json:"options"`
}

// v2ReauthChallengePayload is stored in the reauth challenge, until the request that performs the action consumes it
type v2ReauthChallengePayload struct {
	Action reauthAction `json:"action"`
	// Set when the action must be authorized with a specific passkey
	CredentialID    string                   `json:"credentialId,omitempty"`
	WebAuthnSession *webauthnlib.SessionData `json:"webauthnSession,omitempty"`
}

// reauthResult is a verified passkey assertion that authorizes an action
type reauthResult struct {
	user         *db.User
	credentialID string
	signCount    int64
	// WebAuthn challenge the passkey signed, which other signatures can bind to
	challenge string
}

// RouteV2AuthReauthBegin is the handler for POST /v2/auth/reauth/begin
// It starts the passkey assertion that authorizes one sensitive action, such as changing the password or deleting a passkey
func (s *Server) RouteV2AuthReauthBegin(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthReauthBeginRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	_, ok := req.Action.eventType()
	if !ok {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid action"))
		return
	}

	// Begin the ceremony
	res, err := s.reauthBegin(c, userID, req.Action)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, res)
}

func (s *Server) reauthBegin(c *gin.Context, userID string, action reauthAction) (*v2AuthReauthBeginResponse, error) {
	ctx := c.Request.Context()
	as := s.db.AuthStore()

	// Load the user with their passkeys
	user, err := as.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Status != "active" || !user.Ready {
		return nil, NewResponseError(http.StatusForbidden, "User account is not active")
	}
	userRecord, err := loadWebAuthnUser(ctx, as, user)
	if err != nil {
		return nil, err
	}
	if userRecord == nil {
		return nil, NewResponseError(http.StatusNotFound, "User not found")
	}

	// Every action requires user verification, so a passkey taken without its PIN or biometric isn't enough
	opts := []webauthnlib.LoginOption{
		webauthnlib.WithUserVerification(protocol.VerificationRequired),
	}

	// The browser wraps the keys of a passkey with that passkey's PRF output, so only the passkey the user signed in with can authorize replacing its wrapped keys
	var credentialID string
	if action == reauthActionUpdateWrappedKey {
		credentialID = c.GetString(contextKeyCredentialID)
		if credentialID == "" {
			return nil, sessionMissingCredentialResponseError
		}
		desc, ok := userRecord.credentialDescriptor(credentialID)
		if !ok {
			return nil, NewResponseError(http.StatusNotFound, "The passkey you signed in with is no longer registered")
		}
		opts = append(opts, webauthnlib.WithAllowedCredentials([]protocol.CredentialDescriptor{desc}))
	}

	assertion, session, err := s.webAuthn.BeginLogin(userRecord, opts...)
	if err != nil {
		return nil, err
	}

	payload, err := json.Marshal(v2ReauthChallengePayload{
		Action:          action,
		CredentialID:    credentialID,
		WebAuthnSession: session,
	})
	if err != nil {
		return nil, err
	}

	// Store the challenge in the revaulter.challenge actor of the user, replacing any previous one
	expiresAt := challengeExpiry(session)
	challengeID, err := s.actors.BeginChallenge(ctx, actors.ChallengeKindReauth, userID, expiresAt, payload)
	if err != nil {
		return nil, err
	}

	return &v2AuthReauthBeginResponse{
		ChallengeID: challengeID,
		Challenge:   session.Challenge,
		ExpiresAt:   expiresAt.Unix(),
		Options:     assertion,
	}, nil
}

// verifyReauth checks the passkey assertion that authorizes an action, and consumes its challenge so it can be used once only
// When the assertion is missing or invalid, it records a denied audit event for the action, as that's what a stolen session trying the action looks like
// The caller must call record on the result in the transaction that performs the action
func (s *Server) verifyReauth(c *gin.Context, userID string, action reauthAction, in *v2ReauthAssertion) (*reauthResult, error) {
	ctx := c.Request.Context()

	if in == nil || in.ChallengeID == "" || len(in.Credential) == 0 {
		return nil, s.denyReauth(c, userID, action, reauthDeniedMissing, reauthRequiredResponseError)
	}

	// Consume the challenge, which is bound to the user, so it can be used once only even if the verification fails
	payloadJSON, err := s.actors.ConsumeChallenge(ctx, actors.ChallengeKindReauth, in.ChallengeID, userID)
	if errors.Is(err, actors.ErrInvalidChallenge) {
		return nil, s.denyReauth(c, userID, action, reauthDeniedInvalidChallenge, NewResponseError(http.StatusConflict, "Passkey confirmation is invalid or expired, try again"))
	} else if err != nil {
		return nil, err
	}

	var payload v2ReauthChallengePayload
	err = json.Unmarshal(payloadJSON, &payload)
	if err != nil || payload.WebAuthnSession == nil {
		return nil, NewResponseError(http.StatusConflict, "Passkey confirmation is missing WebAuthn session data")
	}
	if payload.Action != action {
		return nil, s.denyReauth(c, userID, action, reauthDeniedWrongAction, NewResponseError(http.StatusBadRequest, "Passkey confirmation was requested for a different action"))
	}

	// Load the user with their passkeys
	as := s.db.AuthStore()
	user, err := as.GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Status != "active" || !user.Ready {
		return nil, NewResponseError(http.StatusForbidden, "User account is not active")
	}
	userRecord, err := loadWebAuthnUser(ctx, as, user)
	if err != nil {
		return nil, err
	}
	if userRecord == nil {
		return nil, NewResponseError(http.StatusNotFound, "User not found")
	}

	// Discard the PRF output, if any, so it never reaches the WebAuthn library
	credential, err := stripWebAuthnPRFResults(in.Credential)
	if err != nil {
		return nil, NewResponseError(http.StatusBadRequest, "Invalid WebAuthn credential")
	}
	waReq, err := newJSONHTTPRequest(c, credential)
	if err != nil {
		return nil, err
	}

	// The session data requires user verification, which the library enforces
	// As on login, the library's error is only logged
	cred, err := s.webAuthn.FinishLogin(userRecord, *payload.WebAuthnSession, waReq)
	if err != nil {
		logWebAuthnError(ctx, "reauth", err)
		return nil, s.denyReauth(c, userID, action, reauthDeniedVerificationFailed, NewResponseError(http.StatusForbidden, "Passkey verification failed"))
	}

	// The library already restricts the assertion to the allowed credentials, so this is defense in depth
	credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
	if payload.CredentialID != "" && credentialID != payload.CredentialID {
		return nil, s.denyReauth(c, userID, action, reauthDeniedWrongCredential, NewResponseError(http.StatusForbidden, "Confirm with the passkey you signed in with"))
	}

	err = s.validateAuthenticatorSignCount(c, userRecord, cred)
	if err != nil {
		return nil, s.denyReauth(c, userID, action, reauthDeniedSignCount, err)
	}

	return &reauthResult{
		user:         user,
		credentialID: credentialID,
		signCount:    int64(cred.Authenticator.SignCount),
		challenge:    payload.WebAuthnSession.Challenge,
	}, nil
}

// denyReauth records the denied attempt in the audit log, and returns err
func (s *Server) denyReauth(c *gin.Context, userID string, action reauthAction, reason string, err error) error {
	eventType, ok := action.eventType()
	if !ok {
		return err
	}

	s.auditEvent(c, auditFields{
		EventType:    eventType,
		Outcome:      db.AuditOutcomeDenied,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		Metadata: jsonMetadata(map[string]any{
			"reason": reason,
		}),
	})

	return err
}

// record updates the sign count and last use of the passkey, in the transaction that performs the action
func (r *reauthResult) record(ctx context.Context, tx *db.DbTx) error {
	// Login only records the use of the passkey
	err := tx.AuthStore().Login(ctx, db.LoginInput{
		UserID:       r.user.ID,
		CredentialID: r.credentialID,
		SignCount:    r.signCount,
	})
	if errors.Is(err, db.ErrInvalidLogin) {
		// Another assertion with the same or a higher sign count was recorded in the meantime, or the passkey was deleted
		return NewResponseError(http.StatusConflict, "Passkey confirmation is out of date, try again")
	} else if err != nil {
		return err
	}

	return nil
}

// auditMetadata returns the metadata of the action's audit event, with the ID of the passkey that authorized it
func (r *reauthResult) auditMetadata(fields map[string]any) json.RawMessage {
	out := make(map[string]any, len(fields)+1)
	maps.Copy(out, fields)
	out["reauthCredentialId"] = r.credentialID
	return jsonMetadata(out)
}

// credentialDescriptor returns the descriptor of the user's passkey with the given ID, encoded as base64url
func (u *v2WebAuthnUser) credentialDescriptor(credentialID string) (protocol.CredentialDescriptor, bool) {
	for _, cred := range u.credentials {
		if base64.RawURLEncoding.EncodeToString(cred.ID) == credentialID {
			return cred.Descriptor(), true
		}
	}

	return protocol.CredentialDescriptor{}, false
}
