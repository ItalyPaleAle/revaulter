package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"maps"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

const (
	// deviceReauthChallengeTTL is shorter than a passkey ceremony's, since the app signs without prompting
	deviceReauthChallengeTTL  = 60 * time.Second
	deviceReauthChallengeSize = 32
)

// reauthAction is a sensitive action that needs a fresh passkey assertion, or device signatures from a device session
// A session alone isn't enough, as a stolen session cookie or token could otherwise destroy the user's keys or open a long-lived channel for requests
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
	reauthRequiredResponseError       = NewResponseError(http.StatusForbidden, "This action must be confirmed with a passkey")
	deviceReauthRequiredResponseError = NewResponseError(http.StatusForbidden, "This action must be confirmed with the device's signatures")
)

func reauthRequiredErrorForSession(c *gin.Context) error {
	if c.GetString(contextKeyCredentialType) == protocolv2.CredentialTypeDevice {
		return deviceReauthRequiredResponseError
	}

	return reauthRequiredResponseError
}

// v2ReauthAssertion authorizes the sensitive action of the request it's sent with
// Passkey sessions send an assertion in credential, and device sessions send the device's two signatures instead
type v2ReauthAssertion struct {
	ChallengeID      string          `json:"challengeId"`
	Credential       json.RawMessage `json:"credential,omitempty"`
	SignatureEs384   string          `json:"signatureEs384,omitempty"`
	SignatureMldsa87 string          `json:"signatureMldsa87,omitempty"`
}

// isEmpty reports whether the confirmation carries neither a passkey assertion nor device signatures
func (a *v2ReauthAssertion) isEmpty() bool {
	return a == nil || a.ChallengeID == "" || (len(a.Credential) == 0 && a.SignatureEs384 == "" && a.SignatureMldsa87 == "")
}

// isMixed reports whether the confirmation supplies both a WebAuthn assertion and device signatures
func (a *v2ReauthAssertion) isMixed() bool {
	return a != nil && len(a.Credential) > 0 && (a.SignatureEs384 != "" || a.SignatureMldsa87 != "")
}

type v2AuthReauthBeginRequest struct {
	Action reauthAction `json:"action"`
}

// v2AuthReauthBeginResponse is the challenge that authorizes one action
type v2AuthReauthBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
	// Omitted for device sessions, which sign the challenge with their device keys
	Options any `json:"options,omitempty"`
}

// v2ReauthChallengePayload is stored in the reauth challenge, until the request that performs the action consumes it
type v2ReauthChallengePayload struct {
	Action reauthAction `json:"action"`
	// Set when the action must be authorized with the session's passkey or device
	CredentialID    string                   `json:"credentialId,omitempty"`
	WebAuthnSession *webauthnlib.SessionData `json:"webauthnSession,omitempty"`
	// Set for device sessions, which sign the challenge instead of a passkey
	DeviceChallenge string `json:"deviceChallenge,omitempty"`
	// User's wrapped-key epoch when the confirmation started, checked on update-wrapped-key
	UserWrappedKeyEpoch int64 `json:"userWrappedKeyEpoch,omitempty"`
}

// reauthResult is a verified passkey assertion or device confirmation that authorizes an action
type reauthResult struct {
	user         *db.User
	credentialID string
	signCount    int64
	// Challenge the passkey or the device signed, which other signatures can bind to
	challenge string
	// Set when a device confirmed the action
	device              bool
	userWrappedKeyEpoch int64
}

type reauthOutcome struct {
	result *reauthResult
	denied error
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

	// The credential the user signed in with must still be registered, with the same type
	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		return nil, noSessionResponseError
	}

	// Load the user, the session's credential, and the user's passkeys in one transaction
	// The challenge is stored in an actor after the transaction ends
	type reauthBeginState struct {
		user        *db.User
		sessionCred *db.AuthCredentialRecord
		userRecord  *v2WebAuthnUser
	}
	state, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (reauthBeginState, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, userID)
		if rErr != nil {
			return reauthBeginState{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return reauthBeginState{}, NewResponseError(http.StatusForbidden, "User account is not active")
		}

		sessionCred, rErr := as.GetCredentialForUser(ctx, user.ID, sessionCredentialID)
		if rErr != nil {
			return reauthBeginState{}, rErr
		}
		if sessionCred == nil || sessionCred.CredentialType != c.GetString(contextKeyCredentialType) {
			return reauthBeginState{}, noSessionResponseError
		}

		// Device sessions don't use the passkeys
		if sessionCred.CredentialType == protocolv2.CredentialTypeDevice {
			return reauthBeginState{user: user, sessionCred: sessionCred}, nil
		}

		userRecord, rErr := loadWebAuthnUser(ctx, as, user)
		if rErr != nil {
			return reauthBeginState{}, rErr
		}
		if userRecord == nil {
			return reauthBeginState{}, NewResponseError(http.StatusNotFound, "User not found")
		}

		return reauthBeginState{user: user, sessionCred: sessionCred, userRecord: userRecord}, nil
	})
	if err != nil {
		return nil, err
	}

	user := state.user
	userRecord := state.userRecord

	// A device session confirms with its device keys, as the app can't use passkeys
	if state.sessionCred.CredentialType == protocolv2.CredentialTypeDevice {
		return s.deviceReauthBegin(ctx, user.ID, state.sessionCred.CredentialID, action, user.WrappedKeyEpoch)
	}

	// Every action requires user verification, so a passkey taken without its PIN or biometric isn't enough
	opts := []webauthnlib.LoginOption{
		webauthnlib.WithUserVerification(protocol.VerificationRequired),
	}

	// The browser wraps the keys of a passkey with that passkey's PRF output, so only the passkey the user signed in with can authorize replacing its wrapped keys
	var credentialID string
	if action == reauthActionUpdateWrappedKey {
		credentialID = sessionCredentialID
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
		Action:              action,
		CredentialID:        credentialID,
		WebAuthnSession:     session,
		UserWrappedKeyEpoch: user.WrappedKeyEpoch,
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

// deviceReauthBegin issues a confirmation challenge for the session's device to sign
func (s *Server) deviceReauthBegin(ctx context.Context, userID string, credentialID string, action reauthAction, userWrappedKeyEpoch int64) (*v2AuthReauthBeginResponse, error) {
	challengeBytes := make([]byte, deviceReauthChallengeSize)
	_, err := rand.Read(challengeBytes)
	if err != nil {
		return nil, err
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)

	payload, err := json.Marshal(v2ReauthChallengePayload{
		Action:              action,
		CredentialID:        credentialID,
		DeviceChallenge:     challenge,
		UserWrappedKeyEpoch: userWrappedKeyEpoch,
	})
	if err != nil {
		return nil, err
	}

	// Store it in the user's revaulter.challenge actor, replacing any previous one
	expiresAt := time.Now().Add(deviceReauthChallengeTTL)
	challengeID, err := s.actors.BeginChallenge(ctx, actors.ChallengeKindReauth, userID, expiresAt, payload)
	if err != nil {
		return nil, err
	}

	return &v2AuthReauthBeginResponse{
		ChallengeID: challengeID,
		Challenge:   challenge,
		ExpiresAt:   expiresAt.Unix(),
	}, nil
}

// verifyReauth checks the passkey assertion or device confirmation that authorizes an action, and consumes its challenge so it can be used once only
// When the confirmation is missing or invalid, it records a denied audit event for the action, as that's what a stolen session trying the action looks like
// The caller must call record on the result in the transaction that performs the action
func (s *Server) verifyReauth(c *gin.Context, userID string, action reauthAction, in *v2ReauthAssertion) (*reauthResult, error) {
	ctx := c.Request.Context()

	if in.isEmpty() {
		return nil, s.denyReauth(c, userID, action, reauthDeniedMissing, reauthRequiredErrorForSession(c))
	}

	if in.isMixed() {
		return nil, s.denyReauth(c, userID, action, reauthDeniedVerificationFailed, NewResponseError(http.StatusBadRequest, "Confirmation cannot combine WebAuthn and device signatures"))
	}

	// Consume the challenge, which is bound to the user, so it can be used once only even if the verification fails
	payloadJSON, err := s.actors.ConsumeChallenge(ctx, actors.ChallengeKindReauth, in.ChallengeID, userID)
	if errors.Is(err, actors.ErrInvalidChallenge) {
		return nil, s.denyReauth(c, userID, action, reauthDeniedInvalidChallenge, NewResponseError(http.StatusConflict, "Confirmation is invalid or expired, try again"))
	} else if err != nil {
		return nil, err
	}

	var payload v2ReauthChallengePayload
	err = json.Unmarshal(payloadJSON, &payload)
	if err != nil {
		return nil, NewResponseError(http.StatusConflict, "Confirmation challenge is invalid")
	}
	if payload.Action != action {
		return nil, s.denyReauth(c, userID, action, reauthDeniedWrongAction, NewResponseError(http.StatusBadRequest, "Confirmation was requested for a different action"))
	}

	// A challenge issued to a device session must be signed by that device
	if payload.DeviceChallenge != "" {
		return s.verifyDeviceReauth(c, userID, action, &payload, in)
	}
	if c.GetString(contextKeyCredentialType) == protocolv2.CredentialTypeDevice {
		return nil, s.denyReauth(c, userID, action, reauthDeniedWrongCredential, deviceReauthRequiredResponseError)
	}
	if payload.WebAuthnSession == nil {
		return nil, NewResponseError(http.StatusConflict, "Passkey confirmation is missing WebAuthn session data")
	}
	if len(in.Credential) == 0 {
		return nil, s.denyReauth(c, userID, action, reauthDeniedMissing, reauthRequiredResponseError)
	}

	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		return nil, noSessionResponseError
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

	// Load the user with their passkeys, verify the assertion, and record a denial, in one transaction
	out, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (reauthOutcome, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, userID)
		if rErr != nil {
			return reauthOutcome{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return reauthOutcome{}, NewResponseError(http.StatusForbidden, "User account is not active")
		}

		sessionCred, rErr := as.GetCredentialForUser(ctx, user.ID, sessionCredentialID)
		if rErr != nil {
			return reauthOutcome{}, rErr
		}
		if sessionCred == nil || sessionCred.CredentialType != protocolv2.CredentialTypePasskey {
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedWrongCredential, NewResponseError(http.StatusForbidden, "The passkey you signed in with is no longer registered"))
		}

		userRecord, rErr := loadWebAuthnUser(ctx, as, user)
		if rErr != nil {
			return reauthOutcome{}, rErr
		}
		if userRecord == nil {
			return reauthOutcome{}, NewResponseError(http.StatusNotFound, "User not found")
		}

		// The session data requires user verification, which the library enforces
		// As on login, the library's error is only logged
		cred, rErr := s.webAuthn.FinishLogin(userRecord, *payload.WebAuthnSession, waReq)
		if rErr != nil {
			logWebAuthnError(ctx, "reauth", rErr)
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedVerificationFailed, NewResponseError(http.StatusForbidden, "Passkey verification failed"))
		}

		// The library already restricts the assertion to the allowed credentials, so this is defense in depth
		credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
		if payload.CredentialID != "" && credentialID != payload.CredentialID {
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedWrongCredential, NewResponseError(http.StatusForbidden, "Confirm with the passkey you signed in with"))
		}

		rErr = s.validateAuthenticatorSignCount(c, userRecord, cred)
		if rErr != nil {
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedSignCount, rErr)
		}

		return reauthOutcome{
			result: &reauthResult{
				user:                user,
				credentialID:        credentialID,
				signCount:           int64(cred.Authenticator.SignCount),
				challenge:           payload.WebAuthnSession.Challenge,
				userWrappedKeyEpoch: payload.UserWrappedKeyEpoch,
			},
		}, nil
	})
	if err != nil {
		return nil, err
	}
	if out.denied != nil {
		return nil, out.denied
	}

	return out.result, nil
}

// verifyDeviceReauth checks the two device signatures that confirm an action from a device session
// The caller already consumed the challenge, so it's single-use even when verification fails
func (s *Server) verifyDeviceReauth(c *gin.Context, userID string, action reauthAction, payload *v2ReauthChallengePayload, in *v2ReauthAssertion) (*reauthResult, error) {
	ctx := c.Request.Context()

	// Only the session's own device can answer the challenge, not another device of the user
	if payload.CredentialID == "" || payload.CredentialID != c.GetString(contextKeyCredentialID) {
		return nil, s.denyReauth(c, userID, action, reauthDeniedWrongCredential, NewResponseError(http.StatusForbidden, "Confirm with the device you signed in with"))
	}
	if in.SignatureEs384 == "" || in.SignatureMldsa87 == "" {
		return nil, s.denyReauth(c, userID, action, reauthDeniedMissing, NewResponseError(http.StatusForbidden, "This action must be confirmed with the device's signatures"))
	}

	sigEs384, err := protocolv2.DecodeBase64Signature(in.SignatureEs384, protocolv2.ES384SignatureSize)
	if err != nil {
		return nil, s.denyReauth(c, userID, action, reauthDeniedVerificationFailed, NewResponseErrorf(http.StatusBadRequest, "invalid signatureEs384: %v", err))
	}
	sigMldsa87, err := protocolv2.DecodeBase64Signature(in.SignatureMldsa87, protocolv2.MLDSA87SignatureSize)
	if err != nil {
		return nil, s.denyReauth(c, userID, action, reauthDeniedVerificationFailed, NewResponseErrorf(http.StatusBadRequest, "invalid signatureMldsa87: %v", err))
	}

	// Load the user and the device, verify the signatures, and record a denial, in one transaction
	out, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (reauthOutcome, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, userID)
		if rErr != nil {
			return reauthOutcome{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return reauthOutcome{}, NewResponseError(http.StatusForbidden, "User account is not active")
		}

		cred, rErr := as.GetCredentialForUser(ctx, user.ID, payload.CredentialID)
		if rErr != nil {
			return reauthOutcome{}, rErr
		}
		if cred == nil || cred.CredentialType != protocolv2.CredentialTypeDevice {
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedWrongCredential, NewResponseError(http.StatusForbidden, "The device you signed in with is no longer registered"))
		}

		keys, rErr := parseStoredDevicePublicKeys(cred.PublicKey)
		if rErr != nil {
			return reauthOutcome{}, NewResponseErrorf(http.StatusInternalServerError, "stored device public keys are invalid: %v", rErr)
		}

		// Build the signed message from server-side state only
		rErr = protocolv2.VerifyDeviceReauth(keys, &protocolv2.DeviceReauthPayload{
			Action:       string(action),
			Challenge:    payload.DeviceChallenge,
			CredentialID: cred.CredentialID,
			UserID:       user.ID,
			V:            protocolv2.DeviceReauthVersion,
		}, sigEs384, sigMldsa87)
		if rErr != nil {
			logging.LogFromContext(ctx).WarnContext(ctx, "Device confirmation signature verification failed",
				slog.String("userId", user.ID),
				slog.Any("error", rErr),
			)
			return s.denyReauthTx(c, tx, userID, action, reauthDeniedVerificationFailed, NewResponseError(http.StatusForbidden, "Device verification failed"))
		}

		return reauthOutcome{
			result: &reauthResult{
				user:         user,
				credentialID: cred.CredentialID,
				// Pass SignCount 0 so device confirmations only update last_used_at
				signCount:           0,
				challenge:           payload.DeviceChallenge,
				device:              true,
				userWrappedKeyEpoch: payload.UserWrappedKeyEpoch,
			},
		}, nil
	})
	if err != nil {
		return nil, err
	}
	if out.denied != nil {
		return nil, out.denied
	}

	return out.result, nil
}

// denyReauth records the denied attempt in the audit log, and returns err
// Only used for denials that don't happen in a transaction, which write the audit row on their own
func (s *Server) denyReauth(c *gin.Context, userID string, action reauthAction, reason string, err error) error {
	fields, ok := reauthDeniedAuditFields(userID, action, reason)
	if ok {
		s.auditEvent(c, fields)
	}

	return err
}

// denyReauthTx records the denied attempt in the audit log in the transaction tx
// Returns err in the response - not as an error which would cause a transaction rollback
func (s *Server) denyReauthTx(c *gin.Context, tx *db.DbTx, userID string, action reauthAction, reason string, err error) (reauthOutcome, error) {
	fields, ok := reauthDeniedAuditFields(userID, action, reason)
	if ok {
		aErr := s.auditEventTx(c, tx, fields)
		if aErr != nil {
			return reauthOutcome{}, aErr
		}
	}

	return reauthOutcome{denied: err}, nil
}

// reauthDeniedAuditFields returns the audit event of a denied confirmation for the action
func reauthDeniedAuditFields(userID string, action reauthAction, reason string) (auditFields, bool) {
	eventType, ok := action.eventType()
	if !ok {
		return auditFields{}, false
	}

	return auditFields{
		EventType:    eventType,
		Outcome:      db.AuditOutcomeDenied,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		Metadata: jsonMetadata(map[string]any{
			"reason": reason,
		}),
	}, true
}

// record updates the sign count and last use of the passkey or device, in the transaction that performs the action
func (r *reauthResult) record(ctx context.Context, tx *db.DbTx) error {
	// Login only records the use of the passkey
	err := tx.AuthStore().Login(ctx, db.LoginInput{
		UserID:       r.user.ID,
		CredentialID: r.credentialID,
		SignCount:    r.signCount,
	})
	if errors.Is(err, db.ErrInvalidLogin) {
		// Another assertion with the same or a higher sign count was recorded in the meantime, or the credential was deleted
		return NewResponseError(http.StatusConflict, "Confirmation is out of date, try again")
	} else if err != nil {
		return err
	}

	return nil
}

// auditMetadata returns the metadata of the action's audit event, with the ID of the passkey or device that authorized it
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
