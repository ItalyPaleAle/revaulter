package server

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
	"uuid"

	location "github.com/gin-contrib/location/v2"
	"github.com/gin-gonic/gin"
	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	webauthnlib "github.com/go-webauthn/webauthn/webauthn"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

type v2AuthRegisterBeginRequest struct {
	DisplayName string `json:"displayName"`
}

type v2AuthRegisterFinishRequest struct {
	ChallengeID string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"`
}

type v2AuthLoginFinishRequest struct {
	ChallengeID string          `json:"challengeId"`
	Credential  json.RawMessage `json:"credential"`
}

type v2LoginChallengePayload struct {
	Challenge       string                   `json:"challenge,omitempty"`
	WebAuthnSession *webauthnlib.SessionData `json:"webauthnSession,omitempty"`
}

type v2AuthRegisterBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
	Mode        string `json:"mode"`
	Options     any    `json:"options,omitempty"`
	BasePrfSalt string `json:"basePrfSalt"`
}

type v2AuthSessionInfo struct {
	UserID                    string                 `json:"userId"`
	DisplayName               string                 `json:"displayName"`
	RequestKey                string                 `json:"requestKey"`
	RequestKeyEnabled         bool                   `json:"requestKeyEnabled"`
	RequestOIDCEnabled        bool                   `json:"requestOidcEnabled"`
	RequestOIDCIssuers        []db.RequestOIDCIssuer `json:"requestOidcIssuers"`
	AnchorFingerprint         string                 `json:"anchorFingerprint"`
	WrappedKeyEpoch           int64                  `json:"wrappedKeyEpoch"`
	CredentialWrappedKeyEpoch int64                  `json:"credentialWrappedKeyEpoch"`
	PubkeyBundleVersion       int64                  `json:"pubkeyBundleVersion"`
	AllowedIPs                []string               `json:"allowedIps"`
	Ready                     bool                   `json:"ready"`
	TTL                       int                    `json:"ttl"`
}

type v2AuthRegisterFinishResponse struct {
	Registered bool               `json:"registered"`
	Session    *v2AuthSessionInfo `json:"session,omitempty"`
}

type v2AuthLoginBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
	Mode        string `json:"mode"`
	Options     any    `json:"options,omitempty"`
	BasePrfSalt string `json:"basePrfSalt"`
}

type v2AuthLoginFinishResponse struct {
	Authenticated             bool               `json:"authenticated"`
	Session                   *v2AuthSessionInfo `json:"session,omitempty"`
	WrappedPrimaryKey         string             `json:"wrappedPrimaryKey,omitempty"`
	WrappedAnchorKey          string             `json:"wrappedAnchorKey,omitempty"`
	CredentialWrappedKeyEpoch int64              `json:"credentialWrappedKeyEpoch,omitempty"`
	WrappedKeyStale           bool               `json:"wrappedKeyStale"`
}

type v2AuthFinalizeSignupRequest struct {
	// Algorithm and base64url-encoded public key that clients encrypt requests to
	RequestEncAlg     string `json:"requestEncAlg"`
	RequestEncPubkey  string `json:"requestEncPubkey"`
	WrappedPrimaryKey string `json:"wrappedPrimaryKey,omitempty"`

	// Hybrid anchor (long-lived identity root)
	AnchorEs384PublicKey   string `json:"anchorEs384PublicKey"`
	AnchorMldsa87PublicKey string `json:"anchorMldsa87PublicKey"`

	// Self-signatures by the anchor over the canonical pubkey bundle
	PubkeyBundleSignatureEs384   string `json:"pubkeyBundleSignatureEs384"`
	PubkeyBundleSignatureMldsa87 string `json:"pubkeyBundleSignatureMldsa87"`
	PubkeyBundleVersion          int64  `json:"pubkeyBundleVersion"`

	// First-credential attestation signed by the anchor
	WrappedAnchorKey            string `json:"wrappedAnchorKey"`
	AttestationPayload          string `json:"attestationPayload"`
	AttestationSignatureEs384   string `json:"attestationSignatureEs384"`
	AttestationSignatureMldsa87 string `json:"attestationSignatureMldsa87"`
}

// v2AuthSetPubkeyBundleRequest is the body of POST /v2/auth/pubkey-bundle
type v2AuthSetPubkeyBundleRequest struct {
	RequestEncAlg                string `json:"requestEncAlg"`
	RequestEncPubkey             string `json:"requestEncPubkey"`
	PubkeyBundleSignatureEs384   string `json:"pubkeyBundleSignatureEs384"`
	PubkeyBundleSignatureMldsa87 string `json:"pubkeyBundleSignatureMldsa87"`
	PubkeyBundleVersion          int64  `json:"pubkeyBundleVersion"`
}

type v2AuthFinalizeSignupResponse struct {
	OK      bool               `json:"ok"`
	Session *v2AuthSessionInfo `json:"session,omitempty"`
}

type v2AuthAllowedIPsRequest struct {
	AllowedIPs []string           `json:"allowedIps"`
	Reauth     *v2ReauthAssertion `json:"reauth"`
}

type v2AuthRequestKeyRegenerateRequest struct {
	Reauth *v2ReauthAssertion `json:"reauth"`
}

type v2AuthSessionResponse struct {
	v2AuthSessionInfo

	Authenticated bool `json:"authenticated"`
}

type v2AuthLogoutResponse struct {
	LoggedOut bool `json:"loggedOut"`
}

type v2AuthOKResponse struct {
	OK bool `json:"ok"`
}

type v2AuthUpdateWrappedKeyResponse struct {
	OK              bool  `json:"ok"`
	WrappedKeyEpoch int64 `json:"wrappedKeyEpoch"`
}

type v2AuthAllowedIPsResponse struct {
	OK         bool     `json:"ok"`
	AllowedIPs []string `json:"allowedIps"`
}

type v2AuthRequestKeyResponse struct {
	OK         bool   `json:"ok"`
	RequestKey string `json:"requestKey"`
}

type v2AuthDisplayNameResponse struct {
	OK          bool   `json:"ok"`
	DisplayName string `json:"displayName"`
}

type v2AuthAddCredentialBeginResponse struct {
	ChallengeID string `json:"challengeId"`
	Challenge   string `json:"challenge"`
	ExpiresAt   int64  `json:"expiresAt"`
	Options     any    `json:"options,omitempty"`
	BasePrfSalt string `json:"basePrfSalt"`
}

type v2AuthUpdateDisplayNameRequest struct {
	DisplayName string `json:"displayName"`
}

type v2AuthUpdateWrappedKeyRequest struct {
	CredentialID      string `json:"credentialId"`
	WrappedPrimaryKey string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey  string `json:"wrappedAnchorKey"`
	AdvanceEpoch      bool   `json:"advanceEpoch"`
	// Anchor signatures over the protocolv2.WrappedKeyUpdatePayload
	SignatureEs384   string                         `json:"signatureEs384"`
	SignatureMldsa87 string                         `json:"signatureMldsa87"`
	Reauth           *v2ReauthAssertion             `json:"reauth"`
	Devices          []v2AuthDeviceWrappedKeyUpdate `json:"devices"`
	// Optional expected user wrapped-key epoch, rejected on concurrent rotation
	ExpectedWrappedKeyEpoch *int64 `json:"expectedWrappedKeyEpoch,omitempty"`
	// Optional expected device credential IDs on the account, rejected on concurrent pairing or removal
	ExpectedDeviceCredentialIDs *[]string `json:"expectedDeviceCredentialIds,omitempty"`
}

// v2AuthDeviceWrappedKeyUpdate replaces the wrappers of one device credential
// Its anchor-signed protocolv2.WrappedKeyUpdatePayload binds to the same passkey assertion as the rest of the update
type v2AuthDeviceWrappedKeyUpdate struct {
	CredentialID      string `json:"credentialId"`
	WrappedPrimaryKey string `json:"wrappedPrimaryKey"`
	WrappedAnchorKey  string `json:"wrappedAnchorKey"`
	SignatureEs384    string `json:"signatureEs384"`
	SignatureMldsa87  string `json:"signatureMldsa87"`
}

// maxDeviceWrappedKeyUpdates caps the devices one update-wrapped-key request can re-wrap
const maxDeviceWrappedKeyUpdates = 100

// maxExpectedDeviceCredentialIDs caps the device membership snapshot accepted by update-wrapped-key
const maxExpectedDeviceCredentialIDs = 256

type v2AuthCredentialItem struct {
	ID              string `json:"id"`
	CredentialID    string `json:"credentialId"`
	Type            string `json:"type"`
	DisplayName     string `json:"displayName"`
	WrappedKeyEpoch int64  `json:"wrappedKeyEpoch"`
	WrappedKeyStale bool   `json:"wrappedKeyStale"`
	CreatedAt       int64  `json:"createdAt"`
	LastUsedAt      int64  `json:"lastUsedAt"`

	// Set for devices only
	PublicKeys                  *protocolv2.DevicePublicKeys `json:"publicKeys,omitempty"`
	AttestationPayload          string                       `json:"attestationPayload,omitempty"`
	AttestationSignatureEs384   string                       `json:"attestationSignatureEs384,omitempty"`
	AttestationSignatureMldsa87 string                       `json:"attestationSignatureMldsa87,omitempty"`
}

type v2AddCredentialChallengePayload struct {
	UserID              string                   `json:"userId"`
	WebAuthnUserID      string                   `json:"webauthnUserId"`
	DisplayName         string                   `json:"displayName"`
	WebAuthnSession     *webauthnlib.SessionData `json:"webauthnSession,omitempty"`
	UserWrappedKeyEpoch int64                    `json:"userWrappedKeyEpoch,omitempty"`
}

type v2AuthAddCredentialBeginRequest struct {
	CredentialName string `json:"credentialName"`
}

type v2AuthAddCredentialFinishRequest struct {
	ChallengeID       string          `json:"challengeId"`
	Credential        json.RawMessage `json:"credential"`
	CredentialName    string          `json:"credentialName"`
	WrappedPrimaryKey string          `json:"wrappedPrimaryKey,omitempty"`

	// New credentials must carry a hybrid attestation signed by the user's anchor
	WrappedAnchorKey            string `json:"wrappedAnchorKey"`
	AttestationPayload          string `json:"attestationPayload"`
	AttestationSignatureEs384   string `json:"attestationSignatureEs384"`
	AttestationSignatureMldsa87 string `json:"attestationSignatureMldsa87"`
}

type v2AuthRenameCredentialRequest struct {
	ID          string `json:"id"`
	DisplayName string `json:"displayName"`
}

type v2AuthDeleteCredentialRequest struct {
	ID     string             `json:"id"`
	Reauth *v2ReauthAssertion `json:"reauth"`
}

//nolint:errname
var noSessionResponseError = NewResponseError(http.StatusUnauthorized, "No session")

// attestationCreatedAtSkew bounds how far the signed attestation `createdAt` may drift from server now
// Pinning to ±2 minutes blocks replay of a captured attestation that lingered before submission while still tolerating modest client clock skew
const attestationCreatedAtSkew = 2 * time.Minute

//nolint:errname
var signupDisabledResponseError = NewResponseError(http.StatusForbidden, "Account creation is disabled")

// isSignupAllowed reports whether new accounts can be created
// If disableSignup isn't set, only the first account can be created
func (s *Server) isSignupAllowed(ctx context.Context) (bool, error) {
	disableSignup := config.Get().DisableSignup
	if disableSignup != nil {
		return !*disableSignup, nil
	}

	hasUsers, err := s.db.AuthStore().HasUsers(ctx, "")
	if err != nil {
		return false, err
	}

	return !hasUsers, nil
}

// checkSignupAllowed returns an error if new accounts can't be created
func (s *Server) checkSignupAllowed(ctx context.Context) error {
	allowed, err := s.isSignupAllowed(ctx)
	if err != nil {
		return err
	}
	if !allowed {
		return signupDisabledResponseError
	}

	return nil
}

// validateUserDisplayName enforces length and single-line printable-character limits on a trimmed display name
func validateUserDisplayName(name string) error {
	if !utf8.ValidString(name) {
		return NewResponseError(http.StatusBadRequest, "Display name is not valid UTF-8")
	} else if len(name) > db.MaxDisplayNameLength {
		return NewResponseErrorf(http.StatusBadRequest, "Display name must be at most %d bytes", db.MaxDisplayNameLength)
	}

	invalid := strings.ContainsFunc(name, func(r rune) bool {
		return !unicode.IsPrint(r)
	})
	if invalid {
		return NewResponseError(http.StatusBadRequest, "Display name can't contain line breaks or other non-printable characters")
	}

	return nil
}

// RouteV2AuthRegisterBegin is the handler for POST /v2/auth/register/begin
func (s *Server) RouteV2AuthRegisterBegin(c *gin.Context) {
	cfg := config.Get()

	// Stop if account creation is disabled
	err := s.checkSignupAllowed(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Parse the request body
	var req v2AuthRegisterBeginRequest
	err = c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	req.DisplayName = strings.TrimSpace(req.DisplayName)
	err = validateUserDisplayName(req.DisplayName)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Create the user object for registration
	userID := uuid.NewV4().String()
	user, err := newV2WebAuthnUserForRegistration(userID, req.DisplayName)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Begin the WebAuthn registration session
	creation, session, err := s.beginWebAuthnSession(user)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	sessionJSON, err := json.Marshal(session)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	expiresAt := challengeExpiry(session)

	// Store the signup in its revaulter.signup actor, which holds it until it's finalized
	// The actor is keyed by the WebAuthn user handle, which the browser sends back as the challenge ID, and which identifies the user at sign-in before the signup is finalized
	signupID := base64.RawURLEncoding.EncodeToString(user.id)
	err = s.actors.Signup(signupID).Begin(c.Request.Context(), actors.Signup{
		UserID:         userID,
		DisplayName:    req.DisplayName,
		WebAuthnUserID: signupID,
		Session:        sessionJSON,
		ExpiresAt:      expiresAt,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthRegisterBeginResponse{
		ChallengeID: signupID,
		Challenge:   session.Challenge,
		ExpiresAt:   expiresAt.Unix(),
		Mode:        "webauthn",
		Options:     creation,
		BasePrfSalt: cfg.GetPRFSalt(),
	})
}

// challengeExpiry returns when a WebAuthn ceremony expires
func challengeExpiry(session *webauthnlib.SessionData) time.Time {
	if session == nil || session.Expires.IsZero() {
		return time.Now().Add(5 * time.Minute)
	}
	return session.Expires
}

func (s *Server) beginWebAuthnSession(user *v2WebAuthnUser) (creation *protocol.CredentialCreation, session *webauthnlib.SessionData, err error) {
	// Begin the WebAuthn registration session
	return s.webAuthn.BeginRegistration(user,
		// We require discoverable credentials aka Passkeys
		webauthnlib.WithResidentKeyRequirement(protocol.ResidentKeyRequirementRequired),
		// Add PRF extension
		webauthnlib.WithExtensions(webauthnlib.WithExtensionPRFSupport()),
		// Offer post-quantum credential algorithms alongside the classical ones
		webauthnlib.WithCredentialParameters(credentialParameters()),
	)
}

// credentialParameters returns the credential algorithms offered during registration, in order of preference
// It is the library's default list with the ML-DSA parameter sets in front, so an authenticator that implements a post-quantum algorithm produces a post-quantum credential while every classical algorithm stays available for the ones that don't
func credentialParameters() []protocol.CredentialParameter {
	defaults := webauthnlib.CredentialParametersDefault()
	params := make([]protocol.CredentialParameter, 0, len(defaults)+3)

	// FIPS 204 parameter sets registered for WebAuthn credentials
	params = append(params,
		protocol.CredentialParameter{
			Type:      protocol.PublicKeyCredentialType,
			Algorithm: webauthncose.AlgMLDSA44,
		},
		protocol.CredentialParameter{
			Type:      protocol.PublicKeyCredentialType,
			Algorithm: webauthncose.AlgMLDSA65,
		},
		protocol.CredentialParameter{
			Type:      protocol.PublicKeyCredentialType,
			Algorithm: webauthncose.AlgMLDSA87,
		},
	)

	// Add the defaults at the end
	return append(params, defaults...)
}

// RouteV2AuthRegisterFinish is the handler for POST /v2/auth/register/finish
func (s *Server) RouteV2AuthRegisterFinish(c *gin.Context) {
	// Stop if account creation is disabled
	err := s.checkSignupAllowed(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Parse and validate the request body
	var req v2AuthRegisterFinishRequest
	err = c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ChallengeID == "" || len(req.Credential) == 0 {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Missing required registration fields"))
		return
	}

	// Complete the registration
	// The user stays in the revaulter.signup actor until the signup is finalized, and it's removed if that doesn't happen in time
	res, err := s.registerFinish(c, req)
	if err != nil {
		logging.
			LogFromContext(c.Request.Context()).
			WarnContext(c.Request.Context(), "User registration failed",
				slog.String("clientIp", c.ClientIP()),
			)

		// The success row is written only when the registration is stored, so record the failure separately
		s.auditEvent(c, auditFields{
			EventType:  db.AuditAuthRegisterFinish,
			Outcome:    db.AuditOutcomeFailure,
			AuthMethod: db.AuditAuthMethodNone,
		})

		AbortWithErrorJSON(c, err)
		return
	}

	// Set the session cookie
	err = s.setSessionCookie(c, res.sess)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	logging.
		LogFromContext(c.Request.Context()).
		InfoContext(c.Request.Context(), "User registered",
			slog.String("userId", res.signup.UserID),
			slog.String("clientIp", c.ClientIP()),
		)

	// Respond
	c.JSON(http.StatusOK, v2AuthRegisterFinishResponse{
		Registered: true,
		Session:    sessionInfoFromSignup(res.signup, int(max(time.Until(res.sess.ExpiresAt), 0).Seconds())),
	})
}

// RouteV2AuthLoginBegin is the handler for POST /v2/auth/login/begin
func (s *Server) RouteV2AuthLoginBegin(c *gin.Context) {
	// Get an assertion and store it in the database
	assertion, session, err := s.webAuthn.BeginDiscoverableLogin(
		webauthnlib.WithAssertionExtensions(webauthnlib.WithExtensionPRFSupport()),
	)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	payload, err := json.Marshal(v2LoginChallengePayload{
		Challenge:       session.Challenge,
		WebAuthnSession: session,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Store the challenge in its revaulter.challenge actor, which deletes it once it expires
	expiresAt := challengeExpiry(session)
	challengeID, err := s.actors.BeginChallenge(c.Request.Context(), actors.ChallengeKindLogin, "", expiresAt, payload)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Respond
	c.JSON(http.StatusOK, v2AuthLoginBeginResponse{
		ChallengeID: challengeID,
		Challenge:   session.Challenge,
		ExpiresAt:   expiresAt.Unix(),
		Mode:        "webauthn",
		Options:     assertion,
		BasePrfSalt: config.Get().GetPRFSalt(),
	})
}

// RouteV2AuthLoginFinish is the handler for POST /v2/auth/login/finish
func (s *Server) RouteV2AuthLoginFinish(c *gin.Context) {
	// Parse the request body
	var req v2AuthLoginFinishRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ChallengeID == "" || len(req.Credential) == 0 {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Missing required login fields"))
		return
	}

	// Finish the login
	var attempt loginAttempt
	res, err := s.loginFinish(c, req, &attempt)
	if err != nil {
		logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(), "Login failed",
			slog.String("clientIp", c.ClientIP()),
		)

		// The success row is written only when the login is recorded, so record the failure separately
		failure := auditFields{
			EventType:  db.AuditAuthLoginFinish,
			Outcome:    db.AuditOutcomeFailure,
			AuthMethod: db.AuditAuthMethodNone,
		}
		if attempt.userID != "" {
			failure.TargetUserID = attempt.userID
			failure.CredentialID = attempt.credentialID
			failure.Metadata, _ = json.Marshal(map[string]any{"passkeyVerified": attempt.passkeyVerified})
		}
		s.auditEvent(c, failure)

		AbortWithErrorJSON(c, err)
		return
	}

	// Create the response object
	ttl := int(max(time.Until(res.sess.ExpiresAt), 0).Seconds())
	resp := v2AuthLoginFinishResponse{
		Authenticated: true,
	}
	if res.user != nil {
		resp.Session = sessionInfoFromUser(res.user, ttl)
		if res.cred != nil {
			resp.Session.CredentialWrappedKeyEpoch = res.cred.WrappedKeyEpoch
		}
	} else {
		resp.Session = sessionInfoFromSignup(res.signup, ttl)
	}

	// Throttle wrapped primary key delivery
	// The wrapped primary key is the user's encrypted root-key material:
	// an attacker that controls a passkey could otherwise call /v2/auth/login/finish in a tight loop and harvest the blob for offline password cracking
	// We refuse the login so the client cannot abuse this endpoint
	logMsg := "User logged in"
	if res.cred != nil && res.cred.WrappedPrimaryKey != "" {
		resp.CredentialWrappedKeyEpoch = res.cred.WrappedKeyEpoch
		resp.WrappedKeyStale = res.cred.WrappedKeyEpoch > 0 && res.cred.WrappedKeyEpoch < res.user.WrappedKeyEpoch
		allowed, retryAfter := s.wrappedKeyLimiter.Allow(c.Request.Context(), res.user.ID)
		if !allowed {
			// A WebAuthn-authenticated client that exceeds the budget has a 429 returned
			logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(),
				"Refused wrapped-key delivery: per-user rate limit exceeded",
				slog.String("userId", res.user.ID),
				slog.String("clientIp", c.ClientIP()),
			)

			setRetryAfter(c, retryAfter)
			AbortWithErrorJSON(c, NewResponseError(http.StatusTooManyRequests, "Too many login attempts - please retry later"))
			return
		}

		resp.WrappedPrimaryKey = res.cred.WrappedPrimaryKey
		resp.WrappedAnchorKey = res.cred.WrappedAnchorKey
		logMsg = "User logged in and delivered wrapped primary key"
	}

	// Set the session cookie only after the rate-limit gate has passed
	err = s.setSessionCookie(c, res.sess)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), logMsg,
		slog.String("userId", res.sess.UserID),
		slog.String("clientIp", c.ClientIP()),
	)

	// Send the response
	c.JSON(http.StatusOK, resp)
}

// RouteV2AuthFinalizeSignup is the handler for POST /v2/auth/finalize-signup
func (s *Server) RouteV2AuthFinalizeSignup(c *gin.Context) {
	// Reject when signup is explicitly disabled
	// First-user-only mode (disableSignup == nil) is enforced atomically in finalizeSetup
	disableSignup := config.Get().DisableSignup
	if disableSignup != nil && *disableSignup {
		AbortWithErrorJSON(c, signupDisabledResponseError)
		return
	}

	// Get the user from the context
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse and validate the request body
	var req v2AuthFinalizeSignupRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	err = validateV2AuthFinalizeSignupRequest(&req)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Validate and verify the anchor material
	// We require both halves of the hybrid (ES384 + ML-DSA-87) to verify over both the pubkey bundle (so the CLI can pin the anchor at first contact) and the first credential's attestation (so the credential is provably bound to the user's identity root, not just to the server's DB)

	// To start, parse the ECDSA and ML-DSA anchor public keys
	anchorEs384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(req.AnchorEs384PublicKey, req.AnchorMldsa87PublicKey)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid anchor public key: %v", err))
		return
	}

	// Parse the bundle signature
	bundleSigEs, bundleSigMl, err := parseHybridSignatures(req.PubkeyBundleSignatureEs384, req.PubkeyBundleSignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid pubkeyBundleSignature: %v", err))
		return
	}

	// Parse the attestation signature
	attestSigEs, attestSigMl, err := parseHybridSignatures(req.AttestationSignatureEs384, req.AttestationSignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid attestationSignature: %v", err))
		return
	}

	// Extract the attestation payload
	attestPayload, err := parsePasskeyAttestationPayload(req.AttestationPayload)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid attestationPayload: %v", err))
		return
	}

	// Sessions of users that finalized their signup carry no signup ID
	signupID := c.GetString(contextKeySignupID)
	if signupID == "" {
		AbortWithErrorJSON(c, alreadyFinalizedResponseError)
		return
	}

	// Verify the material and create the user
	res, err := s.finalizeSetup(c, finalizeSetupVals{
		userID:          userID,
		signupID:        signupID,
		req:             &req,
		anchorEs384Pub:  anchorEs384Pub,
		mldsa87PubBytes: mldsa87PubBytes,
		bundleSigEs:     bundleSigEs,
		bundleSigMl:     bundleSigMl,
		attestSigEs:     attestSigEs,
		attestSigMl:     attestSigMl,
		attestPayload:   attestPayload,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Create the new session token, where the user is ready
	sess, err := newAuthSessionToken(res.user, res.credentialID, protocolv2.CredentialTypePasskey, config.Get().SessionTimeout)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Set the updated session cookie
	err = s.setSessionCookie(c, sess)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send the response
	c.JSON(http.StatusOK, v2AuthFinalizeSignupResponse{
		OK:      true,
		Session: sessionInfoFromUser(res.user, int(max(time.Until(sess.ExpiresAt), 0).Seconds())),
	})
}

func validateV2AuthFinalizeSignupRequest(req *v2AuthFinalizeSignupRequest) error {
	if req.RequestEncAlg != protocolv2.TransportAlg {
		return NewResponseError(http.StatusBadRequest, "unsupported requestEncAlg")
	}

	err := validateRequestEncPubkey(req.RequestEncPubkey)
	if err != nil {
		return err
	}

	err = validateWrappedPrimaryKeyEnvelope(req.WrappedPrimaryKey)
	if err != nil {
		return NewResponseErrorf(http.StatusBadRequest, "invalid wrappedPrimaryKey: %v", err)
	}

	err = validateWrappedAnchorEnvelope(req.WrappedAnchorKey)
	if err != nil {
		return NewResponseErrorf(http.StatusBadRequest, "invalid wrappedAnchorKey: %v", err)
	}

	return nil
}

// RouteV2AuthAllowedIPs is the handler for POST /v2/auth/allowed-ips
func (s *Server) RouteV2AuthAllowedIPs(c *gin.Context) {
	// Get the user ID
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthAllowedIPsRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	// Require re-auth
	reauth, err := s.verifyReauth(c, userID, reauthActionAllowedIPs, req.Reauth)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Update the IPs and write the audit row atomically
	allowedIPs, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) ([]string, error) {
		rErr := reauth.record(ctx, tx)
		if rErr != nil {
			return nil, rErr
		}

		ips, rErr := tx.AuthStore().UpdateAllowedIPs(ctx, userID, req.AllowedIPs)
		if rErr != nil {
			return nil, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthAllowedIPsChange,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			TargetUserID: userID,
			Metadata: reauth.auditMetadata(map[string]any{
				"newCount": len(ips),
				"oldCount": len(reauth.user.AllowedIPs),
			}),
		})
		if rErr != nil {
			return nil, rErr
		}

		return ips, nil
	})
	if errors.Is(err, db.ErrInvalidIP) || errors.Is(err, db.ErrInvalidCIDR) || errors.Is(err, db.ErrTooManyAllowedIPs) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, err.Error()))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthAllowedIPsResponse{
		OK:         true,
		AllowedIPs: allowedIPs,
	})
}

// RouteV2AuthRequestKeyRegenerate is the handler for POST /v2/auth/regenerate-request-key
func (s *Server) RouteV2AuthRequestKeyRegenerate(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthRequestKeyRegenerateRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	reauth, err := s.verifyReauth(c, userID, reauthActionRegenerateRequestKey, req.Reauth)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Rotate the request key and write the audit row atomically
	requestKey, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (string, error) {
		rErr := reauth.record(ctx, tx)
		if rErr != nil {
			return "", rErr
		}

		key, rErr := tx.AuthStore().RegenerateRequestKey(ctx, userID)
		if rErr != nil {
			return "", rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthRequestKeyRegen,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			TargetUserID: userID,
			Metadata:     reauth.auditMetadata(nil),
		})
		if rErr != nil {
			return "", rErr
		}

		return key, nil
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthRequestKeyResponse{
		OK:         true,
		RequestKey: requestKey,
	})
}

// RouteV2AuthSession is the handler for /v2/auth/session
func (s *Server) RouteV2AuthSession(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Get the TTL
	ttl := c.GetInt(contextKeySessionTTL)

	// Users that haven't finalized their signup aren't in the database yet
	signupID := c.GetString(contextKeySignupID)
	if signupID != "" {
		signup, err := s.actors.Signup(signupID).Get(c.Request.Context())
		if err != nil {
			AbortWithErrorJSON(c, err)
			return
		}

		if signup == nil || signup.Phase != actors.SignupPhaseRegistered || signup.UserID != userID {
			AbortWithErrorJSON(c, noSessionResponseError)
			return
		}

		// The session must be for the passkey registered with the signup
		if signup.Credential == nil || signup.Credential.ID != c.GetString(contextKeyCredentialID) || c.GetString(contextKeyCredentialType) != protocolv2.CredentialTypePasskey {
			AbortWithErrorJSON(c, noSessionResponseError)
			return
		}

		c.JSON(http.StatusOK, v2AuthSessionResponse{
			Authenticated:     true,
			v2AuthSessionInfo: *sessionInfoFromSignup(signup, ttl),
		})
		return
	}

	// Load the user, making sure it's in active status
	user, err := s.db.AuthStore().GetUserByID(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if user == nil || user.Status != "active" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	info := sessionInfoFromUser(user, ttl)

	// The credential the user signed in with must still be registered, with the same type
	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	cred, err := s.db.AuthStore().GetCredentialByCredentialID(c.Request.Context(), sessionCredentialID, userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	if cred == nil || cred.CredentialType != c.GetString(contextKeyCredentialType) {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	info.CredentialWrappedKeyEpoch = cred.WrappedKeyEpoch

	// Send response
	c.JSON(http.StatusOK, v2AuthSessionResponse{
		Authenticated:     true,
		v2AuthSessionInfo: *info,
	})
}

// RouteV2AuthPubkeyBundle is the handler for GET /v2/auth/pubkey-bundle
// It returns the same anchor-signed public key bundle that the CLI fetches from /v2/request/pubkey, so the web client can check it against the keys it derives from the user's passkey
func (s *Server) RouteV2AuthPubkeyBundle(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Load the user, making sure it's in active status
	user, err := s.db.AuthStore().GetUserByID(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if user == nil || user.Status != "active" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	sendPubkeyBundle(c, user)
}

// RouteV2AuthSetPubkeyBundle is the handler for POST /v2/auth/pubkey-bundle
// Stores an anchor-signed v3 request key bundle once for upgraded pre-v3 accounts
func (s *Server) RouteV2AuthSetPubkeyBundle(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse and validate the request body
	var req v2AuthSetPubkeyBundleRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	if req.RequestEncAlg != protocolv2.TransportAlg {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "unsupported requestEncAlg"))
		return
	}

	err = validateRequestEncPubkey(req.RequestEncPubkey)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	if req.PubkeyBundleVersion != protocolv2.PubkeyBundleVersion {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "unsupported pubkeyBundleVersion %d", req.PubkeyBundleVersion))
		return
	}

	sigEs, sigMl, err := parseHybridSignatures(req.PubkeyBundleSignatureEs384, req.PubkeyBundleSignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid pubkeyBundleSignature: %v", err))
		return
	}

	_, err = db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		user, rErr := tx.AuthStore().GetUserByIDForUpdate(ctx, userID)
		if rErr != nil {
			return struct{}{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return struct{}{}, noSessionResponseError
		}

		if user.RequestEncPubkey != "" && user.RequestEncPubkey != req.RequestEncPubkey {
			return struct{}{}, db.ErrPubkeyBundleAlreadySet
		}

		// Verify the anchor signature before treating a repeated key as idempotent
		anchorEs384Pub, mldsa87PubBytes, rErr := parseAnchorPubkeys(user.AnchorEs384PublicKey, user.AnchorMldsa87PublicKey)
		if rErr != nil {
			return struct{}{}, fmt.Errorf("invalid stored anchor public key: %w", rErr)
		}

		es384JWK, rErr := protocolv2.ParseECP384PublicJWKCanonicalBody(user.AnchorEs384PublicKey)
		if rErr != nil {
			return struct{}{}, fmt.Errorf("invalid stored anchor public key: %w", rErr)
		}

		rErr = protocolv2.VerifyHybridBundle(anchorEs384Pub, mldsa87PubBytes, &protocolv2.PubkeyBundlePayload{
			UserID:                 user.ID,
			RequestEncAlg:          req.RequestEncAlg,
			RequestEncPubkey:       req.RequestEncPubkey,
			AnchorEs384Crv:         es384JWK.Crv,
			AnchorEs384Kty:         es384JWK.Kty,
			AnchorEs384X:           es384JWK.X,
			AnchorEs384Y:           es384JWK.Y,
			AnchorMldsa87PublicKey: user.AnchorMldsa87PublicKey,
			V:                      protocolv2.PubkeyBundleVersion,
		}, sigEs, sigMl)
		if rErr != nil {
			return struct{}{}, NewResponseErrorf(http.StatusBadRequest, "pubkey bundle signature verification failed: %v", rErr)
		}

		// Treat retries with the same verified key as idempotent
		if user.RequestEncPubkey != "" {
			return struct{}{}, nil
		}

		_, rErr = tx.AuthStore().SetPubkeyBundle(ctx, db.SetPubkeyBundleInput{
			UserID:                       user.ID,
			RequestEncPubkey:             req.RequestEncPubkey,
			PubkeyBundleSignatureEs384:   req.PubkeyBundleSignatureEs384,
			PubkeyBundleSignatureMldsa87: req.PubkeyBundleSignatureMldsa87,
			PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
		})
		if rErr != nil {
			return struct{}{}, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthPubkeyBundleSet,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  user.ID,
			TargetUserID: user.ID,
		})
		if rErr != nil {
			return struct{}{}, rErr
		}

		return struct{}{}, nil
	})
	switch {
	case errors.Is(err, db.ErrPubkeyBundleAlreadySet):
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "The user already has a different request encryption key"))
		return
	case errors.Is(err, db.ErrUserNotFound):
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	case err != nil:
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, gin.H{"ok": true})
}

// validateRequestEncPubkey checks that pubkey is an unpadded canonical base64url MLKEM1024-P384 public key
// Canonical encoding is required because anchor signatures cover the raw string
func validateRequestEncPubkey(pubkey string) error {
	if pubkey == "" {
		return NewResponseError(http.StatusBadRequest, "requestEncPubkey is required")
	}

	b, err := utils.DecodeBase64URLCanonical(pubkey)
	if err != nil {
		return NewResponseError(http.StatusBadRequest, "requestEncPubkey must be encoded as canonical base64url without padding")
	}

	_, err = mlkem1024p384.NewPublicKey(b)
	if err != nil {
		return NewResponseErrorf(http.StatusBadRequest, "invalid requestEncPubkey: %v", err)
	}

	return nil
}

// RouteV2AuthLogout is the handler for POST /v2/auth/logout
// Note that the logout sends cookies to clear existing sessions, but doesn't invalidate issued session tokens
// This is acceptable since most session tokens have a very short lifetime anyways
func (s *Server) RouteV2AuthLogout(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "User logged out",
		slog.String("userId", userID),
		slog.String("clientIp", c.ClientIP()),
	)

	// Save the event in the audit log
	s.auditEvent(c, auditFields{
		EventType:    db.AuditAuthLogout,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
	})

	// Clear both possible cookie names so a scheme change between login and logout (e.g. a proxy switching https→http) cannot leave a stray session cookie behind
	// __Host- is only legal on Secure cookies, so we must emit each with the secure flag that matches its prefix
	isSecure := s.secureCookie(c)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(sessionCookieNameSecure, "", -1, "/", "", true, true)
	c.SetCookie(sessionCookieNameInsecure, "", -1, "/v2", "", isSecure, true)

	// Send response
	c.JSON(http.StatusOK, v2AuthLogoutResponse{
		LoggedOut: true,
	})
}

// RouteV2AuthUpdateDisplayName is the handler for /v2/auth/update-display-name
func (s *Server) RouteV2AuthUpdateDisplayName(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthUpdateDisplayNameRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	req.DisplayName = strings.TrimSpace(req.DisplayName)
	err = validateUserDisplayName(req.DisplayName)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Update the name and write the audit row atomically
	_, err = db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		rErr := tx.AuthStore().UpdateDisplayName(ctx, userID, req.DisplayName)
		if rErr != nil {
			return struct{}{}, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthDisplayNameChange,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			TargetUserID: userID,
		})
		if rErr != nil {
			return struct{}{}, rErr
		}

		return struct{}{}, nil
	})
	switch {
	case errors.Is(err, db.ErrDisplayNameTooLong):
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Display name is too long"))
		return
	case errors.Is(err, db.ErrUserNotFound):
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "User not found"))
		return
	case err != nil:
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthDisplayNameResponse{
		OK:          true,
		DisplayName: req.DisplayName,
	})
}

// RouteV2AuthUpdateWrappedKey is the handler for POST /v2/auth/update-wrapped-key
func (s *Server) RouteV2AuthUpdateWrappedKey(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthUpdateWrappedKeyRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.CredentialID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "credentialId is required"))
		return
	}

	// Clients re-wrap only for the credential they signed in with (the passkey's PRF output or the app's device keys), so only its wrappers can be replaced
	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}
	if req.CredentialID != sessionCredentialID {
		AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Only the wrapped keys of the credential you signed in with can be updated"))
		return
	}
	sessionCred, err := s.db.AuthStore().GetCredentialForUser(c.Request.Context(), userID, sessionCredentialID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if sessionCred == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "The credential you signed in with is no longer registered"))
		return
	}

	// Structurally validate both envelopes before persistence, so the update can't leave the credential with wrappers it can't unwrap
	// Device sessions need a device envelope, and passkey sessions a passkey envelope
	var primaryPasswordRequired bool
	if sessionCred.CredentialType == protocolv2.CredentialTypeDevice {
		var pEnv *protocolv2.WrappedPrimaryKeyEnvelope
		pEnv, err = parseDeviceWrappedPrimaryKey(req.WrappedPrimaryKey)
		if err == nil {
			primaryPasswordRequired = pEnv.PasswordRequired
		}
	} else {
		var pEnv *protocolv2.WrappedPrimaryKeyEnvelope
		pEnv, err = protocolv2.ParseWrappedPrimaryKeyEnvelope(req.WrappedPrimaryKey)
		if err == nil && pEnv.IsDevice() {
			err = errors.New("not a passkey envelope")
		}
		if err == nil {
			primaryPasswordRequired = pEnv.PasswordRequired
		}
	}
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedPrimaryKey: %v", err))
		return
	}
	err = validateWrappedAnchorEnvelope(req.WrappedAnchorKey)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedAnchorKey: %v", err))
		return
	}

	sigEs, sigMl, err := parseHybridSignatures(req.SignatureEs384, req.SignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid signature: %v", err))
		return
	}

	deviceSigs, err := parseDeviceWrappedKeyUpdates(&req, primaryPasswordRequired)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	expectedDeviceSet, err := parseExpectedDeviceCredentialIDs(req.ExpectedDeviceCredentialIDs)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Require a fresh confirmation from the credential the session signed in with
	reauth, err := s.verifyReauth(c, userID, reauthActionUpdateWrappedKey, req.Reauth)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if reauth.credentialID != req.CredentialID {
		if reauth.device {
			AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Confirm with the device you signed in with"))
		} else {
			AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Confirm with the passkey you signed in with"))
		}
		return
	}

	// Verify the anchor signature over the new wrappers
	// Only a browser that unwrapped the anchor can produce it, which a stolen session or a passkey without the password can't
	err = verifyWrappedKeyUpdateSignature(reauth, req.CredentialID, req.WrappedPrimaryKey, req.WrappedAnchorKey, sigEs, sigMl)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	for i, d := range req.Devices {
		err = verifyWrappedKeyUpdateSignature(reauth, d.CredentialID, d.WrappedPrimaryKey, d.WrappedAnchorKey, deviceSigs[i].es384, deviceSigs[i].mldsa87)
		if err != nil {
			AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: %v", i, err))
			return
		}
	}

	// Check the actors before the transaction, so it doesn't hold the database lock while they run
	err = s.checkNoCredentialCeremonies(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Rest of the method must run in a transaction
	updatedEpoch, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (int64, error) {
		return s.updateWrappedKey(c, tx, reauth, &req, expectedDeviceSet)
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthUpdateWrappedKeyResponse{
		OK:              true,
		WrappedKeyEpoch: updatedEpoch,
	})
}

type hybridSignatures struct {
	es384   []byte
	mldsa87 []byte
}

// parseDeviceWrappedKeyUpdates validates a request's device updates and returns their decoded signatures in order
func parseDeviceWrappedKeyUpdates(req *v2AuthUpdateWrappedKeyRequest, primaryPasswordRequired bool) ([]hybridSignatures, error) {
	if len(req.Devices) > maxDeviceWrappedKeyUpdates {
		return nil, NewResponseErrorf(http.StatusBadRequest, "at most %d devices can be updated at once", maxDeviceWrappedKeyUpdates)
	}

	sigs := make([]hybridSignatures, len(req.Devices))
	seen := make(map[string]struct{}, len(req.Devices))
	for i, d := range req.Devices {
		if d.CredentialID == "" {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: credentialId is required", i)
		}

		err := protocolv2.ValidateCanonicalText("credentialId", d.CredentialID, 256)
		if err != nil {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: invalid credentialId", i)
		}

		_, dup := seen[d.CredentialID]
		if dup || d.CredentialID == req.CredentialID {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: duplicate credentialId", i)
		}
		seen[d.CredentialID] = struct{}{}

		// Devices unwrap with their device keys, so they need a device envelope with matching password protection
		dEnv, err := parseDeviceWrappedPrimaryKey(d.WrappedPrimaryKey)
		if err != nil {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: invalid wrappedPrimaryKey: %v", i, err)
		}
		if dEnv.PasswordRequired != primaryPasswordRequired {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: passwordRequired must match wrappedPrimaryKey", i)
		}

		err = validateWrappedAnchorEnvelope(d.WrappedAnchorKey)
		if err != nil {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: invalid wrappedAnchorKey: %v", i, err)
		}

		sigs[i].es384, sigs[i].mldsa87, err = parseHybridSignatures(d.SignatureEs384, d.SignatureMldsa87)
		if err != nil {
			return nil, NewResponseErrorf(http.StatusBadRequest, "devices[%d]: invalid signature: %v", i, err)
		}
	}

	return sigs, nil
}

func parseExpectedDeviceCredentialIDs(raw *[]string) (map[string]struct{}, error) {
	if raw == nil {
		return nil, nil
	}

	ids := *raw
	if len(ids) > maxExpectedDeviceCredentialIDs {
		return nil, NewResponseErrorf(http.StatusBadRequest, "expectedDeviceCredentialIds cannot exceed %d entries", maxExpectedDeviceCredentialIDs)
	}

	set := make(map[string]struct{}, len(ids))
	for i, id := range ids {
		if id == "" {
			return nil, NewResponseErrorf(http.StatusBadRequest, "expectedDeviceCredentialIds[%d]: credentialId is required", i)
		}

		err := protocolv2.ValidateCanonicalText("credentialId", id, 256)
		if err != nil {
			return nil, NewResponseErrorf(http.StatusBadRequest, "expectedDeviceCredentialIds[%d]: invalid credentialId", i)
		}

		_, dup := set[id]
		if dup {
			return nil, NewResponseErrorf(http.StatusBadRequest, "expectedDeviceCredentialIds[%d]: duplicate credentialId", i)
		}
		set[id] = struct{}{}
	}

	return set, nil
}

func parseDeviceWrappedPrimaryKey(wrapped string) (*protocolv2.WrappedPrimaryKeyEnvelope, error) {
	env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrapped)
	if err != nil {
		return nil, err
	}
	if !env.IsDevice() {
		return nil, errors.New("not a device envelope")
	}

	return env, nil
}

// verifyWrappedKeyUpdateSignature checks the anchor signature that binds a credential's new wrappers to the credential and to the authorizing challenge
func verifyWrappedKeyUpdateSignature(reauth *reauthResult, credentialID string, wrappedPrimaryKey string, wrappedAnchorKey string, sigEs []byte, sigMl []byte) error {
	anchorEs384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(reauth.user.AnchorEs384PublicKey, reauth.user.AnchorMldsa87PublicKey)
	if err != nil {
		return NewResponseErrorf(http.StatusInternalServerError, "stored anchor public key is invalid: %v", err)
	}

	// Every field comes from values the server trusts, so the signature can't be replayed for another user, passkey, wrapper, or assertion
	payload := &protocolv2.WrappedKeyUpdatePayload{
		UserID:                reauth.user.ID,
		CredentialID:          credentialID,
		WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash(wrappedPrimaryKey),
		WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash(wrappedAnchorKey),
		Challenge:             reauth.challenge,
		V:                     protocolv2.WrappedKeyUpdateVersion,
	}
	err = protocolv2.VerifyHybridWrappedKeyUpdate(anchorEs384Pub, mldsa87PubBytes, payload, sigEs, sigMl)
	if err != nil {
		return NewResponseErrorf(http.StatusBadRequest, "signature verification failed: %v", err)
	}

	return nil
}

// checkNoCredentialCeremonies refuses a wrapped key update while a passkey is being added or a device is being paired
func (s *Server) checkNoCredentialCeremonies(ctx context.Context, userID string) error {
	pending, err := s.actors.HasPendingAddCredentialChallenge(ctx, userID)
	if err != nil {
		return NewResponseError(http.StatusInternalServerError, "Failed to check pending challenges")
	}
	if pending {
		return NewResponseError(http.StatusConflict, "Cannot change password while a passkey registration is in progress")
	}

	pairing, err := s.actors.Pairing(userID).IsOpen(ctx)
	if err != nil {
		return NewResponseError(http.StatusInternalServerError, "Failed to check pending pairing sessions")
	}
	if pairing {
		return NewResponseError(http.StatusConflict, "Cannot change password while a device is being paired")
	}

	return nil
}

func (s *Server) updateWrappedKey(c *gin.Context, tx *db.DbTx, reauth *reauthResult, req *v2AuthUpdateWrappedKeyRequest, expectedDevices map[string]struct{}) (int64, error) {
	ctx := c.Request.Context()
	as := tx.AuthStore()
	userID := reauth.user.ID

	// Lock the user until the transaction ends, so adding a passkey or pairing a device can't interleave with the password change
	lockedUser, err := as.GetUserByIDForUpdate(ctx, userID)
	if err != nil {
		return 0, NewResponseError(http.StatusInternalServerError, "Failed to load user")
	}
	if lockedUser == nil {
		return 0, NewResponseError(http.StatusNotFound, "User not found")
	}
	if reauth.userWrappedKeyEpoch > 0 && lockedUser.WrappedKeyEpoch != reauth.userWrappedKeyEpoch {
		return 0, NewResponseError(http.StatusConflict, "The password changed while confirming, try again")
	}
	if req.ExpectedWrappedKeyEpoch != nil && lockedUser.WrappedKeyEpoch != *req.ExpectedWrappedKeyEpoch {
		return 0, NewResponseError(http.StatusConflict, "The password changed, refresh and try again")
	}
	if expectedDevices != nil {
		currentDevices, lErr := as.ListDeviceCredentialIDs(ctx, userID)
		if lErr != nil {
			return 0, NewResponseError(http.StatusInternalServerError, "Failed to check paired devices")
		}
		if len(currentDevices) != len(expectedDevices) {
			return 0, NewResponseError(http.StatusConflict, "Paired devices changed, refresh and try again")
		}
		for _, id := range currentDevices {
			_, ok := expectedDevices[id]
			if !ok {
				return 0, NewResponseError(http.StatusConflict, "Paired devices changed, refresh and try again")
			}
		}
	}

	err = reauth.record(ctx, tx)
	if err != nil {
		return 0, err
	}

	updatedEpoch := lockedUser.WrappedKeyEpoch
	if req.AdvanceEpoch {
		updatedEpoch, err = as.AdvanceWrappedKeyEpoch(ctx, userID)
		if errors.Is(err, db.ErrUserNotFound) {
			return 0, NewResponseError(http.StatusNotFound, "User not found")
		} else if err != nil {
			return 0, NewResponseError(http.StatusInternalServerError, "Failed to update password state")
		}
	}

	err = as.UpdateCredentialWrappedKey(ctx, req.CredentialID, userID, req.WrappedPrimaryKey, req.WrappedAnchorKey)
	switch {
	case errors.Is(err, db.ErrCredentialNotFound):
		return 0, NewResponseError(http.StatusNotFound, "Credential not found")
	case errors.Is(err, db.ErrWrappedKeyTooLarge), errors.Is(err, db.ErrWrappedKeyEmpty):
		return 0, NewResponseError(http.StatusBadRequest, err.Error())
	case err != nil:
		return 0, fmt.Errorf("failed to update the wrapped key: %w", err)
	}

	// Save the audit log entry
	err = s.auditEventTx(c, tx, auditFields{
		EventType:    db.AuditAuthWrappedKeyUpdate,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		CredentialID: req.CredentialID,
		Metadata: reauth.auditMetadata(map[string]any{
			"advanceEpoch": req.AdvanceEpoch,
		}),
	})
	if err != nil {
		return 0, err
	}

	for _, d := range req.Devices {
		err = s.updateDeviceWrappedKey(c, tx, reauth, req.AdvanceEpoch, d)
		if err != nil {
			return 0, err
		}
	}

	return updatedEpoch, nil
}

// updateDeviceWrappedKey replaces one device's wrappers within the update's transaction
func (s *Server) updateDeviceWrappedKey(c *gin.Context, tx *db.DbTx, reauth *reauthResult, advanceEpoch bool, d v2AuthDeviceWrappedKeyUpdate) error {
	ctx := c.Request.Context()
	as := tx.AuthStore()
	userID := reauth.user.ID

	cred, err := as.GetCredentialForUser(ctx, userID, d.CredentialID)
	if err != nil {
		return err
	}

	if cred == nil {
		return NewResponseErrorf(http.StatusNotFound, "Credential %s not found", d.CredentialID)
	}
	if cred.CredentialType != protocolv2.CredentialTypeDevice {
		return NewResponseErrorf(http.StatusBadRequest, "Credential %s is not a device", d.CredentialID)
	}

	err = as.UpdateCredentialWrappedKey(ctx, d.CredentialID, userID, d.WrappedPrimaryKey, d.WrappedAnchorKey)
	switch {
	case errors.Is(err, db.ErrCredentialNotFound):
		return NewResponseErrorf(http.StatusNotFound, "Credential %s not found", d.CredentialID)
	case errors.Is(err, db.ErrWrappedKeyTooLarge),
		errors.Is(err, db.ErrWrappedKeyEmpty):
		return NewResponseError(http.StatusBadRequest, err.Error())
	case err != nil:
		return fmt.Errorf("failed to update the wrapped key: %w", err)
	}

	return s.auditEventTx(c, tx, auditFields{
		EventType:    db.AuditAuthWrappedKeyUpdate,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		CredentialID: d.CredentialID,
		Metadata: reauth.auditMetadata(map[string]any{
			"advanceEpoch": advanceEpoch,
		}),
	})
}

// RouteV2AuthListCredentials is the handler for GET /v2/auth/credentials
func (s *Server) RouteV2AuthListCredentials(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	as := s.db.AuthStore()

	// Get the user and ensure it's active
	// We don't need a transaction here as we're just reading data
	user, err := as.GetUserByID(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if user == nil || user.Status != "active" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// List all credentials
	records, err := as.ListCredentials(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	items := make([]v2AuthCredentialItem, len(records))
	for i, rec := range records {
		items[i] = v2AuthCredentialItem{
			ID:              rec.ID,
			CredentialID:    rec.CredentialID,
			Type:            rec.CredentialType,
			DisplayName:     rec.DisplayName,
			WrappedKeyEpoch: rec.WrappedKeyEpoch,
			WrappedKeyStale: rec.WrappedKeyEpoch > 0 && rec.WrappedKeyEpoch < user.WrappedKeyEpoch,
			CreatedAt:       rec.CreatedAt,
			LastUsedAt:      rec.LastUsedAt,
		}

		if rec.CredentialType == protocolv2.CredentialTypeDevice {
			var pub protocolv2.DevicePublicKeys
			err = json.Unmarshal([]byte(rec.PublicKey), &pub)
			if err != nil {
				AbortWithErrorJSON(c, NewResponseErrorf(http.StatusInternalServerError, "stored device public keys are invalid: %v", err))
				return
			}

			items[i].PublicKeys = &pub
			items[i].AttestationPayload = rec.AttestationPayload
			items[i].AttestationSignatureEs384 = rec.AttestationSignatureEs384
			items[i].AttestationSignatureMldsa87 = rec.AttestationSignatureMldsa87
		}
	}

	c.JSON(http.StatusOK, items)
}

// RouteV2AuthAddCredentialBegin is the handler for POST /v2/auth/credentials/add/begin
func (s *Server) RouteV2AuthAddCredentialBegin(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	if c.GetString(contextKeyCredentialType) == protocolv2.CredentialTypeDevice {
		AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Passkeys can only be registered from the web app"))
		return
	}

	// Parse request body
	var req v2AuthAddCredentialBeginRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	err = validateUserDisplayName(strings.TrimSpace(req.CredentialName))
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Begin the ceremony
	res, err := s.addCredentialBegin(c.Request.Context(), userID, &req)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthAddCredentialBeginResponse{
		ChallengeID: res.challengeID,
		Challenge:   res.session.Challenge,
		ExpiresAt:   res.expiresAt.Unix(),
		Options:     credentialCreationWithoutExclusions(res.creation),
		BasePrfSalt: config.Get().GetPRFSalt(),
	})
}

type addCredentialBeginRes struct {
	creation    *protocol.CredentialCreation
	session     *webauthnlib.SessionData
	challengeID string
	expiresAt   time.Time
}

func credentialCreationWithoutExclusions(creation *protocol.CredentialCreation) any {
	if creation == nil {
		return nil
	}

	// Copy the top-level creation options so the WebAuthn session stored in the challenge still keeps its original exclusion list
	// This is intentionally shallow because we only replace the excludeCredentials slice header on the response sent to the browser
	// Keeping excludeCredentials out of the add-passkey browser ceremony avoids browsers rejecting the request when another provider already has an existing passkey (e.g. Chromium-based ones)
	// Duplicate credential IDs are still rejected server-side when the add-passkey finish request is verified
	copy := *creation
	copy.Response.CredentialExcludeList = nil
	return &copy
}

func (s *Server) addCredentialBegin(ctx context.Context, userID string, req *v2AuthAddCredentialBeginRequest) (addCredentialBeginRes, error) {
	as := s.db.AuthStore()

	// The session JWT's Ready claim is a snapshot from token mint time
	// Re-check the stored user to reject accounts disabled or un-readied after the session was issued
	// ...besides, we need to user object
	storedUser, err := as.GetUserByID(ctx, userID)
	if err != nil {
		return addCredentialBeginRes{}, err
	}
	if storedUser == nil || storedUser.Status != "active" || !storedUser.Ready {
		return addCredentialBeginRes{}, NewResponseError(http.StatusForbidden, "User account is not active")
	}

	pairingOpen, err := s.actors.Pairing(userID).IsOpen(ctx)
	if err != nil {
		return addCredentialBeginRes{}, NewResponseError(http.StatusInternalServerError, "Failed to check pending pairing sessions")
	}
	if pairingOpen {
		return addCredentialBeginRes{}, NewResponseError(http.StatusConflict, "Cannot add a passkey while a device is being paired")
	}

	// Load the existing user with their current credentials to populate excludeCredentials
	userRecord, err := loadWebAuthnUser(ctx, as, storedUser)
	if err != nil {
		return addCredentialBeginRes{}, err
	}
	if userRecord == nil {
		return addCredentialBeginRes{}, NewResponseError(http.StatusNotFound, "User not found")
	}

	// Begin the WebAuthn registration
	// Begin the WebAuthn registration session
	creation, session, err := s.beginWebAuthnSession(userRecord)
	if err != nil {
		return addCredentialBeginRes{}, err
	}

	payload, err := json.Marshal(v2AddCredentialChallengePayload{
		UserID:              userID,
		WebAuthnUserID:      base64.RawURLEncoding.EncodeToString(userRecord.id),
		DisplayName:         strings.TrimSpace(req.CredentialName),
		WebAuthnSession:     session,
		UserWrappedKeyEpoch: storedUser.WrappedKeyEpoch,
	})
	if err != nil {
		return addCredentialBeginRes{}, err
	}

	// Store the challenge in the revaulter.challenge actor of the user, replacing any previous one
	expiresAt := challengeExpiry(session)
	challengeID, err := s.actors.BeginChallenge(ctx, actors.ChallengeKindAddCredential, userID, expiresAt, payload)
	if err != nil {
		return addCredentialBeginRes{}, err
	}

	return addCredentialBeginRes{
		creation:    creation,
		session:     session,
		challengeID: challengeID,
		expiresAt:   expiresAt,
	}, nil
}

func (s *Server) RouteV2AuthAddCredentialFinish(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	if c.GetString(contextKeyCredentialType) == protocolv2.CredentialTypeDevice {
		AbortWithErrorJSON(c, NewResponseError(http.StatusForbidden, "Passkeys can only be registered from the web app"))
		return
	}

	// Parse and validate the request body
	var req v2AuthAddCredentialFinishRequest
	if c.ShouldBindJSON(&req) != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ChallengeID == "" || len(req.Credential) == 0 {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Missing required fields"))
		return
	}
	req.CredentialName = strings.TrimSpace(req.CredentialName)

	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the bundle signature
	attestSigEs, attestSigMl, err := parseHybridSignatures(req.AttestationSignatureEs384, req.AttestationSignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid attestationSignature: %v", err))
		return
	}

	// Extract the attestation payload
	attestPayload, err := parsePasskeyAttestationPayload(req.AttestationPayload)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid attestationPayload: %v", err))
		return
	}

	err = validateUserDisplayName(strings.TrimSpace(req.CredentialName))
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Require the wrapped primary key on every add-credential
	err = validateWrappedPrimaryKeyEnvelope(req.WrappedPrimaryKey)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedPrimaryKey: %v", err))
		return
	}

	// Structurally validate the wrapped-anchor envelope
	err = validateWrappedAnchorEnvelope(req.WrappedAnchorKey)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedAnchorKey: %v", err))
		return
	}

	// Consume the challenge, which is bound to the authenticated user, so an attacker who learned a different user's challenge ID cannot consume it
	// The challenge can be used once only, even if adding the credential fails
	payloadJSON, err := s.actors.ConsumeChallenge(c.Request.Context(), actors.ChallengeKindAddCredential, req.ChallengeID, userID)
	if errors.Is(err, actors.ErrInvalidChallenge) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "Challenge is invalid or expired"))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	var payload v2AddCredentialChallengePayload
	err = json.Unmarshal(payloadJSON, &payload)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "Challenge is missing WebAuthn session data"))
		return
	}

	// Complete adding the credential
	// This must be executed in a transaction
	_, err = db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (addCredentialFinishRes, error) {
		return s.addCredentialFinish(c, tx, addCredentialFinishVals{
			userID:              userID,
			sessionCredentialID: sessionCredentialID,
			req:                 &req,
			payload:             &payload,
			attestSigEs:         attestSigEs,
			attestSigMl:         attestSigMl,
			attestPayload:       attestPayload,
		})
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Credential added to user",
		slog.String("userId", userID),
		slog.String("clientIp", c.ClientIP()),
	)

	// Send response
	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

type addCredentialFinishVals struct {
	userID              string
	sessionCredentialID string
	req                 *v2AuthAddCredentialFinishRequest
	payload             *v2AddCredentialChallengePayload
	attestSigEs         []byte
	attestSigMl         []byte
	attestPayload       parsedPasskeyAttestation
}
type addCredentialFinishRes struct{}

func (s *Server) addCredentialFinish(c *gin.Context, tx *db.DbTx, vals addCredentialFinishVals) (addCredentialFinishRes, error) {
	as := tx.AuthStore()

	// The challenge is bound to the authenticated user already, so this check is defense in depth
	payload := vals.payload
	if payload.UserID != vals.userID {
		return addCredentialFinishRes{}, NewResponseError(http.StatusForbidden, "Challenge does not belong to this user")
	}

	if payload.WebAuthnSession == nil {
		return addCredentialFinishRes{}, NewResponseError(http.StatusConflict, "Challenge is missing WebAuthn session data")
	}

	// Load the user, and lock it until the transaction ends
	// A password change takes the same lock, so it can't change the wrapped key epoch between the checks below and the insert
	storedUser, err := as.GetUserByIDForUpdate(c.Request.Context(), vals.userID)
	if err != nil {
		return addCredentialFinishRes{}, err
	}

	if storedUser == nil {
		return addCredentialFinishRes{}, NewResponseError(http.StatusNotFound, "User not found")
	}

	// The session JWT's Ready claim is a snapshot from token mint time
	// Re-check the stored user to reject accounts disabled or un-readied after the session was issued
	if storedUser.Status != "active" || !storedUser.Ready {
		return addCredentialFinishRes{}, NewResponseError(http.StatusForbidden, "User account is not active")
	}
	if payload.UserWrappedKeyEpoch > 0 && storedUser.WrappedKeyEpoch != payload.UserWrappedKeyEpoch {
		return addCredentialFinishRes{}, NewResponseError(http.StatusConflict, "The password changed while the passkey was being added, try again")
	}

	// Inherit the session passkey's epoch, since the browser wraps the new passkey's keys with that passkey's password
	// The user lock above prevents a concurrent password change from updating the source passkey mid-transaction
	sourceCredential, err := as.GetCredentialByCredentialID(c.Request.Context(), vals.sessionCredentialID, vals.userID)
	if err != nil {
		return addCredentialFinishRes{}, err
	}
	if sourceCredential == nil {
		return addCredentialFinishRes{}, NewResponseError(http.StatusForbidden, "The passkey you signed in with was deleted: sign in again to add a passkey")
	}
	if sourceCredential.CredentialType != protocolv2.CredentialTypePasskey {
		return addCredentialFinishRes{}, NewResponseError(http.StatusForbidden, "Passkeys can only be registered from the web app")
	}

	// Load the user record with existing credentials for the verification
	userRecord, err := loadWebAuthnUser(c.Request.Context(), as, storedUser)
	if err != nil {
		return addCredentialFinishRes{}, err
	}
	if userRecord == nil {
		return addCredentialFinishRes{}, NewResponseError(http.StatusNotFound, "User not found")
	}

	// Complete the WebAuthn registration
	cred, credJSON, err := s.finishWebAuthnRegistration(c, userRecord, vals.req.Credential, payload.WebAuthnSession)
	if err != nil {
		return addCredentialFinishRes{}, err
	}
	err = requirePRFSupport(cred)
	if err != nil {
		return addCredentialFinishRes{}, err
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)

	// Retrieve the list of existing credentials to make sure that the same one isn't already registered
	existingCredential, err := as.GetCredentialByCredentialID(c.Request.Context(), credID, vals.userID)
	if err != nil {
		return addCredentialFinishRes{}, err
	}
	if existingCredential != nil {
		return addCredentialFinishRes{}, NewResponseError(http.StatusConflict, "Credential is already registered")
	}

	// Verify the attestation against the stored anchor pubkeys
	// This is what binds the new credential to the user's identity root
	anchorEs384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(storedUser.AnchorEs384PublicKey, storedUser.AnchorMldsa87PublicKey)
	if err != nil {
		return addCredentialFinishRes{}, NewResponseErrorf(http.StatusInternalServerError, "stored anchor public key is invalid: %v", err)
	}

	// Derive the expected credentialPublicKeyHash from the COSE bytes that the WebAuthn library produced
	expectedCredentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHash(cred.PublicKey)
	if err != nil {
		return addCredentialFinishRes{}, NewResponseErrorf(http.StatusBadRequest, "failed to derive credential public key hash: %v", err)
	}

	// Verify the hybrid attestation signature first, then compare every signed field against server-derived expected values
	// Only persist after both checks pass
	err = vals.attestPayload.verifyAndCheck(
		anchorEs384Pub,
		mldsa87PubBytes,
		vals.attestSigEs,
		vals.attestSigMl,
		time.Now(),
		vals.userID,
		credID,
		expectedCredentialPublicKeyHash,
		sourceCredential.WrappedKeyEpoch,
		"attestationPayload wrappedKeyEpoch does not match the epoch of the passkey you signed in with",
	)
	if err != nil {
		return addCredentialFinishRes{}, err
	}

	// Use the credential name from the finish request, falling back to the begin request
	credName := vals.req.CredentialName
	if credName == "" {
		credName = payload.DisplayName
	}

	err = as.AddCredential(c.Request.Context(), db.AddCredentialInput{
		UserID:                      vals.userID,
		CredentialID:                credID,
		DisplayName:                 credName,
		PublicKey:                   string(credJSON),
		SignCount:                   int64(cred.Authenticator.SignCount),
		WrappedPrimaryKey:           vals.req.WrappedPrimaryKey,
		WrappedAnchorKey:            vals.req.WrappedAnchorKey,
		AttestationPayload:          vals.req.AttestationPayload,
		AttestationSignatureEs384:   vals.req.AttestationSignatureEs384,
		AttestationSignatureMldsa87: vals.req.AttestationSignatureMldsa87,
		WrappedKeyEpoch:             sourceCredential.WrappedKeyEpoch,
	})
	switch {
	case errors.Is(err, db.ErrCredentialAlreadyExists):
		return addCredentialFinishRes{}, NewResponseError(http.StatusConflict, "Credential is already registered")
	case errors.Is(err, db.ErrWrappedKeyEpochChanged):
		return addCredentialFinishRes{}, NewResponseError(http.StatusConflict, "The password changed while the passkey was being added, try again")
	case err != nil:
		return addCredentialFinishRes{}, err
	}

	// Save the audit log entry
	err = s.auditEventTx(c, tx, auditFields{
		EventType:    db.AuditAuthCredentialAdd,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  vals.userID,
		TargetUserID: vals.userID,
		CredentialID: credID,
	})
	if err != nil {
		return addCredentialFinishRes{}, err
	}

	return addCredentialFinishRes{}, nil
}

// RouteV2AuthRenameCredential is the handler for /v2/auth/credentials/rename
func (s *Server) RouteV2AuthRenameCredential(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthRenameCredentialRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "id is required"))
		return
	}

	err = validateUserDisplayName(strings.TrimSpace(req.DisplayName))
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Rename and write the audit row atomically
	_, err = db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		rErr := tx.AuthStore().RenameCredential(ctx, req.ID, userID, req.DisplayName)
		if rErr != nil {
			return struct{}{}, rErr
		}
		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthCredentialRename,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			TargetUserID: userID,
			CredentialID: req.ID,
		})
		return struct{}{}, rErr
	})
	switch {
	case errors.Is(err, db.ErrDisplayNameTooLong):
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Display name is too long"))
		return
	case errors.Is(err, db.ErrCredentialNotFound):
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Credential not found"))
		return
	case err != nil:
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

// RouteV2AuthDeleteCredential is the handler for /v2/auth/credentials/delete
func (s *Server) RouteV2AuthDeleteCredential(c *gin.Context) {
	// Get the user
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse the request body
	var req v2AuthDeleteCredentialRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "id is required"))
		return
	}

	// Require re-auth
	reauth, err := s.verifyReauth(c, userID, reauthActionDeleteCredential, req.Reauth)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Delete and write the audit row atomically
	_, err = db.ExecuteInTransaction(c.Request.Context(), s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		rErr := reauth.record(ctx, tx)
		if rErr != nil {
			return struct{}{}, rErr
		}

		rErr = tx.AuthStore().DeleteCredential(ctx, req.ID, userID)
		if rErr != nil {
			return struct{}{}, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthCredentialDelete,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			TargetUserID: userID,
			CredentialID: req.ID,
			Metadata:     reauth.auditMetadata(nil),
		})
		if rErr != nil {
			return struct{}{}, rErr
		}

		return struct{}{}, nil
	})
	switch {
	case errors.Is(err, db.ErrLastCredential):
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "Cannot delete the last credential"))
		return
	case errors.Is(err, db.ErrLastPasskey):
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "An account must keep at least one passkey"))
		return
	case errors.Is(err, db.ErrCredentialNotFound):
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Credential not found"))
		return
	case err != nil:
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Credential deleted",
		slog.String("userId", userID),
		slog.String("credentialId", req.ID),
		slog.String("clientIp", c.ClientIP()),
	)

	// Send response
	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

// secureCookie reports whether cookies set for this request must have the Secure flag
// When every configured WebAuthn origin uses HTTPS, browsers can only reach the web client over HTTPS, so cookies are always Secure whatever a proxy reports
// Otherwise an http:// origin is configured, which browsers only allow on localhost, so this falls back to the scheme of the request
func (s *Server) secureCookie(c *gin.Context) bool {
	if s.cookiesAlwaysSecure {
		return true
	}

	reqURL := location.Get(c)
	return reqURL != nil && reqURL.Scheme == "https"
}

type registerFinishRes struct {
	signup *actors.Signup
	sess   *authSessionToken
}

//nolint:errname
var invalidRegistrationChallengeResponseError = NewResponseError(http.StatusConflict, "Registration challenge is invalid or expired")

func (s *Server) registerFinish(c *gin.Context, req v2AuthRegisterFinishRequest) (registerFinishRes, error) {
	ctx := c.Request.Context()

	// Load the signup, whose ID is the challenge ID returned by register/begin
	signupClient := s.actors.Signup(req.ChallengeID)
	signup, err := signupClient.Get(ctx)
	if err != nil {
		return registerFinishRes{}, err
	}
	if signup == nil || signup.Phase != actors.SignupPhaseBegun {
		return registerFinishRes{}, invalidRegistrationChallengeResponseError
	}

	var session webauthnlib.SessionData
	err = json.Unmarshal(signup.Session, &session)
	if err != nil {
		return registerFinishRes{}, NewResponseError(http.StatusConflict, "Registration challenge is missing WebAuthn session data")
	}

	// Create the WebAuthnUser object
	displayName := signup.DisplayName
	if displayName == "" {
		displayName = signup.UserID
	}
	waUser := &v2WebAuthnUser{
		id:          session.UserID,
		userID:      signup.UserID,
		displayName: displayName,
	}

	// Complete the WebAuthn registration
	cred, credJSON, err := s.finishWebAuthnRegistration(c, waUser, req.Credential, &session)
	if err != nil {
		return registerFinishRes{}, err
	}
	err = requirePRFSupport(cred)
	if err != nil {
		return registerFinishRes{}, err
	}

	// Store the passkey in the signup, together with the audit log entry
	// The actor accepts it only while the signup is begun, so a registration challenge can be used once only
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthRegisterFinish,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  signup.UserID,
		TargetUserID: signup.UserID,
	})
	credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
	signup, err = signupClient.Register(ctx, actors.SignupCredential{
		ID:        credentialID,
		PublicKey: string(credJSON),
		SignCount: int64(cred.Authenticator.SignCount),
	}, &audit)
	if errors.Is(err, actors.ErrSignupNotFound) {
		return registerFinishRes{}, invalidRegistrationChallengeResponseError
	} else if err != nil {
		return registerFinishRes{}, err
	}

	return registerFinishRes{
		signup: signup,
		sess:   newSignupSessionToken(signup, credentialID, config.Get().SessionTimeout),
	}, nil
}

type loginFinishRes struct {
	// User that signed in, or nil if the user hasn't finalized their signup yet
	user *db.User
	// Signup of the user that signed in, if the user hasn't finalized it yet
	signup *actors.Signup
	sess   *authSessionToken
	cred   *db.AuthCredentialRecord
}

//nolint:errname
var invalidLoginResponseError = NewResponseError(http.StatusUnauthorized, "Invalid login")

// loginAttempt tracks matched credential info so failed logins can be attributed in the user's audit log
type loginAttempt struct {
	// Set only when the assertion ID matches one of the user's stored credentials
	userID       string
	credentialID string
	// True once WebAuthn assertion verification succeeds (before sign-count checks)
	passkeyVerified bool
}

func (s *Server) loginFinish(c *gin.Context, req v2AuthLoginFinishRequest, attempt *loginAttempt) (loginFinishRes, error) {
	as := s.db.AuthStore()
	ctx := c.Request.Context()

	// Consume the challenge and retrieve the payload, so the challenge can be used once only
	// Login has no authenticated user yet (the credential assertion is what authenticates), so the challenge isn't bound to a user
	payloadJSON, err := s.actors.ConsumeChallenge(ctx, actors.ChallengeKindLogin, req.ChallengeID, "")
	if errors.Is(err, actors.ErrInvalidChallenge) {
		return loginFinishRes{}, NewResponseError(http.StatusConflict, "Login challenge is invalid or expired")
	} else if err != nil {
		return loginFinishRes{}, err
	}

	var payload v2LoginChallengePayload
	err = json.Unmarshal(payloadJSON, &payload)
	if err != nil || payload.WebAuthnSession == nil {
		return loginFinishRes{}, NewResponseError(http.StatusConflict, "Login challenge is missing WebAuthn session data")
	}

	// Handler for the WebAuthn call
	// Note this is executed synchronously
	var (
		discoveredUser   *v2WebAuthnUser
		discoveredDBUser *db.User
		discoveredSignup *actors.Signup
	)
	handler := func(rawID []byte, userHandle []byte) (webauthnlib.User, error) {
		webAuthnUserID := base64.RawURLEncoding.EncodeToString(userHandle)
		user, hErr := as.GetUserByWebAuthnUserID(ctx, webAuthnUserID)
		if hErr != nil {
			return nil, hErr
		}

		// Users that haven't finalized their signup are in the revaulter.signup actor, which is keyed by the user handle
		if user == nil {
			signup, hErr := s.actors.Signup(webAuthnUserID).Get(ctx)
			if hErr != nil {
				return nil, hErr
			}

			userRecord := webAuthnUserFromSignup(ctx, signup)
			if userRecord == nil {
				return nil, invalidLoginResponseError
			}

			discoveredSignup = signup
			discoveredUser = userRecord

			return userRecord, nil
		}

		if user.Status != "active" {
			return nil, invalidLoginResponseError
		}

		userRecord, hErr := loadWebAuthnUser(ctx, as, user)
		if hErr != nil {
			return nil, hErr
		}
		if userRecord == nil {
			return nil, invalidLoginResponseError
		}

		discoveredDBUser = user
		discoveredUser = userRecord

		for _, cred := range userRecord.credentials {
			if bytes.Equal(cred.ID, rawID) {
				attempt.userID = user.ID
				attempt.credentialID = base64.RawURLEncoding.EncodeToString(rawID)
				break
			}
		}

		return userRecord, nil
	}

	// Discard the PRF output that older clients may still send, so it never reaches the WebAuthn library
	credential, err := stripWebAuthnPRFResults(req.Credential)
	if err != nil {
		return loginFinishRes{}, NewResponseError(http.StatusBadRequest, "Invalid WebAuthn credential")
	}

	// The WebAuthn requires a *http.Request object formatted with a very specific body
	waReq, err := newJSONHTTPRequest(c, credential)
	if err != nil {
		return loginFinishRes{}, err
	}

	// Complete the WebAuthn login
	// The library's error says why verification failed, which would help an attacker probing with a stolen assertion, so it's only logged
	cred, err := s.webAuthn.FinishDiscoverableLogin(handler, *payload.WebAuthnSession, waReq)
	if err != nil {
		logWebAuthnError(ctx, "login", err)
		return loginFinishRes{}, NewResponseError(http.StatusUnauthorized, "Passkey verification failed")
	}

	attempt.passkeyVerified = true

	if discoveredUser == nil || (discoveredDBUser == nil && discoveredSignup == nil) {
		return loginFinishRes{}, invalidLoginResponseError
	}

	// Reject counter anomalies early, before the database or signup actor checks the current counter atomically
	err = s.validateAuthenticatorSignCount(c, discoveredUser, cred)
	if err != nil {
		return loginFinishRes{}, err
	}

	credentialID := base64.RawURLEncoding.EncodeToString(cred.ID)
	signCount := int64(cred.Authenticator.SignCount)

	if discoveredSignup != nil {
		return s.loginFinishSignup(c, discoveredSignup, credentialID, signCount)
	}

	// Update the sign count and write the audit log entry atomically
	return db.ExecuteInTransaction(ctx, s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (loginFinishRes, error) {
		txAs := tx.AuthStore()
		rErr := txAs.Login(ctx, db.LoginInput{
			UserID:       discoveredDBUser.ID,
			CredentialID: credentialID,
			SignCount:    signCount,
			SessionTTL:   config.Get().SessionTimeout,
		})
		if errors.Is(rErr, db.ErrInvalidLogin) {
			return loginFinishRes{}, invalidLoginResponseError
		} else if rErr != nil {
			return loginFinishRes{}, rErr
		}

		// Retrieve the credential (which was just updated)
		credRec, rErr := txAs.GetCredentialForUser(ctx, discoveredDBUser.ID, credentialID)
		if rErr != nil {
			return loginFinishRes{}, rErr
		}

		// Return the session token object
		sess, rErr := newAuthSessionToken(discoveredDBUser, credentialID, protocolv2.CredentialTypePasskey, config.Get().SessionTimeout)
		if rErr != nil {
			return loginFinishRes{}, rErr
		}

		// Save the audit log entry
		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthLoginFinish,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  discoveredDBUser.ID,
			TargetUserID: discoveredDBUser.ID,
			CredentialID: credentialID,
		})
		if rErr != nil {
			return loginFinishRes{}, rErr
		}

		return loginFinishRes{
			user: discoveredDBUser,
			sess: sess,
			cred: credRec,
		}, nil
	})
}

// loginFinishSignup records a sign-in of a user that hasn't finalized their signup yet
func (s *Server) loginFinishSignup(c *gin.Context, signup *actors.Signup, credentialID string, signCount int64) (loginFinishRes, error) {
	// Update the sign count in the signup, together with the audit log entry
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthLoginFinish,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  signup.UserID,
		TargetUserID: signup.UserID,
		CredentialID: credentialID,
	})
	signup, err := s.actors.Signup(signup.WebAuthnUserID).Login(c.Request.Context(), credentialID, signCount, &audit)
	if errors.Is(err, actors.ErrSignupNotFound) || errors.Is(err, db.ErrInvalidLogin) {
		return loginFinishRes{}, invalidLoginResponseError
	} else if err != nil {
		return loginFinishRes{}, err
	}

	return loginFinishRes{
		signup: signup,
		sess:   newSignupSessionToken(signup, credentialID, config.Get().SessionTimeout),
	}, nil
}

func (s *Server) finishWebAuthnRegistration(c *gin.Context, user *v2WebAuthnUser, msg json.RawMessage, sess *webauthnlib.SessionData) (*webauthnlib.Credential, []byte, error) {
	// Registration does not evaluate the PRF, but discard any PRF output defensively, as on login
	credential, err := stripWebAuthnPRFResults(msg)
	if err != nil {
		return nil, nil, NewResponseError(http.StatusBadRequest, "Invalid WebAuthn credential")
	}

	// The WebAuthn library needs a specially-requested HTTP request, so we create one with the credential in the body
	waReq, err := newJSONHTTPRequest(c, credential)
	if err != nil {
		return nil, nil, err
	}

	// Finish the registration
	// As with login, the library's error is only logged
	cred, err := s.webAuthn.FinishRegistration(user, *sess, waReq)
	if err != nil {
		logWebAuthnError(c.Request.Context(), "registration", err)
		return nil, nil, NewResponseError(http.StatusUnauthorized, "Passkey registration failed")
	}

	// Encode to JSON
	credJSON, err := json.Marshal(cred)
	if err != nil {
		return nil, nil, err
	}

	return cred, credJSON, nil
}

func requirePRFSupport(cred *webauthnlib.Credential) error {
	if cred == nil || cred.Extensions.PRFEnabled == nil || !*cred.Extensions.PRFEnabled {
		return NewResponseError(http.StatusBadRequest, "Passkey does not support the required PRF extension")
	}
	return nil
}

type parsedPasskeyAttestation struct {
	v1 *protocolv2.AttestationPayload
	v2 *protocolv2.AttestationPayloadV2
}

func parsePasskeyAttestationPayload(raw string) (parsedPasskeyAttestation, error) {
	v, err := protocolv2.AttestationPayloadVersion(raw)
	if err != nil {
		return parsedPasskeyAttestation{}, err
	}

	switch v {
	case protocolv2.AttestationVersion1:
		p, err := protocolv2.ParseAttestationPayload(raw)
		if err != nil {
			return parsedPasskeyAttestation{}, err
		}
		return parsedPasskeyAttestation{v1: &p}, nil
	case protocolv2.AttestationVersion2:
		p, err := protocolv2.ParseAttestationPayloadV2(raw)
		if err != nil {
			return parsedPasskeyAttestation{}, err
		}
		if p.CredentialType != protocolv2.CredentialTypePasskey {
			return parsedPasskeyAttestation{}, errors.New("credentialType must be passkey")
		}
		return parsedPasskeyAttestation{v2: &p}, nil
	default:
		return parsedPasskeyAttestation{}, fmt.Errorf("unsupported attestation version %d", v)
	}
}

func (a parsedPasskeyAttestation) verifyAndCheck(
	anchorEs384Pub *ecdsa.PublicKey,
	mldsa87PubBytes []byte,
	sigEs []byte,
	sigMl []byte,
	now time.Time,
	expectedUserID string,
	expectedCredentialID string,
	expectedPubKeyHash string,
	expectedEpoch int64,
	epochErrMsg string,
) error {
	var (
		userID       string
		credentialID string
		pubKeyHash   string
		epoch        int64
		err          error
	)

	if a.v2 != nil {
		err = protocolv2.VerifyHybridAttestationV2(anchorEs384Pub, mldsa87PubBytes, a.v2, sigEs, sigMl)
		if err != nil {
			return NewResponseErrorf(http.StatusBadRequest, "attestation signature verification failed: %v", err)
		}

		err = a.v2.ValidateCreatedAt(now, attestationCreatedAtSkew)
		if err != nil {
			return NewResponseErrorf(http.StatusBadRequest, "attestationPayload %v", err)
		}

		userID = a.v2.UserID
		credentialID = a.v2.CredentialID
		pubKeyHash = a.v2.CredentialPublicKeyHash
		epoch = a.v2.WrappedKeyEpoch
	} else {
		err = protocolv2.VerifyHybridAttestation(anchorEs384Pub, mldsa87PubBytes, a.v1, sigEs, sigMl)
		if err != nil {
			return NewResponseErrorf(http.StatusBadRequest, "attestation signature verification failed: %v", err)
		}

		err = a.v1.ValidateCreatedAt(now, attestationCreatedAtSkew)
		if err != nil {
			return NewResponseErrorf(http.StatusBadRequest, "attestationPayload %v", err)
		}

		userID = a.v1.UserID
		credentialID = a.v1.CredentialID
		pubKeyHash = a.v1.CredentialPublicKeyHash
		epoch = a.v1.WrappedKeyEpoch
	}

	if userID != expectedUserID {
		return NewResponseError(http.StatusBadRequest, "attestationPayload userId does not match session")
	}
	if credentialID != expectedCredentialID {
		return NewResponseError(http.StatusBadRequest, "attestationPayload credentialId does not match registered credential")
	}
	if pubKeyHash != expectedPubKeyHash {
		return NewResponseError(http.StatusBadRequest, "attestationPayload credentialPublicKeyHash does not match registered credential")
	}
	if epoch != expectedEpoch {
		return NewResponseError(http.StatusBadRequest, epochErrMsg)
	}

	return nil
}

type finalizeSetupVals struct {
	userID          string
	signupID        string
	req             *v2AuthFinalizeSignupRequest
	anchorEs384Pub  *ecdsa.PublicKey
	mldsa87PubBytes []byte
	bundleSigEs     []byte
	bundleSigMl     []byte
	attestSigEs     []byte
	attestSigMl     []byte
	attestPayload   parsedPasskeyAttestation
}

type finalizeSetupRes struct {
	user *db.User
	// ID of the user's only passkey, which is the one registered with the signup
	credentialID string
}

//nolint:errname
var alreadyFinalizedResponseError = NewResponseError(http.StatusConflict, "Account is already finalized")

func (s *Server) finalizeSetup(c *gin.Context, vals finalizeSetupVals) (finalizeSetupRes, error) {
	ctx := c.Request.Context()

	// Load the signup, which holds the passkey created by /register/finish
	// Everything the attestation signs must be derivable from that passkey
	signupClient := s.actors.Signup(vals.signupID)
	signup, err := signupClient.Get(ctx)
	if err != nil {
		return finalizeSetupRes{}, err
	}
	if signup == nil || signup.Phase != actors.SignupPhaseRegistered || signup.Credential == nil || signup.UserID != vals.userID {
		// The signup may have been finalized by a previous call
		user, gErr := s.db.AuthStore().GetUserByID(ctx, vals.userID)
		if gErr != nil {
			return finalizeSetupRes{}, gErr
		}
		if user != nil {
			return finalizeSetupRes{}, alreadyFinalizedResponseError
		}
		return finalizeSetupRes{}, NewResponseError(http.StatusNotFound, "User not found")
	}

	// Get the expected pub key hash
	expectedCredentialID := signup.Credential.ID
	expectedCredentialPublicKeyHash, err := protocolv2.CredentialPublicKeyHashFromStoredCredJSON(signup.Credential.PublicKey)
	if err != nil {
		return finalizeSetupRes{}, NewResponseErrorf(http.StatusInternalServerError, "failed to derive credential public key hash: %v", err)
	}

	// Bundle self-signature: the anchor signs its own wire-format representation
	// This is what the CLI verifies on every request
	bundleVersion, err := verifySignupPubkeyBundle(vals)
	if err != nil {
		return finalizeSetupRes{}, err
	}

	// Verify the hybrid attestation signature first, then compare every signed field against server-derived expected values
	// Only persist after both checks pass
	err = vals.attestPayload.verifyAndCheck(
		vals.anchorEs384Pub,
		vals.mldsa87PubBytes,
		vals.attestSigEs,
		vals.attestSigMl,
		time.Now(),
		vals.userID,
		expectedCredentialID,
		expectedCredentialPublicKeyHash,
		1,
		"attestationPayload wrappedKeyEpoch must be 1 at signup",
	)
	if err != nil {
		return finalizeSetupRes{}, err
	}

	// Create the user in the database, with all the material generated at signup and the audit log entry
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthFinalizeSignup,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  vals.userID,
		TargetUserID: vals.userID,
	})
	_, err = signupClient.Finalize(ctx, db.FinalizeSignupInput{
		UserID:                       vals.userID,
		WrappedPrimaryKey:            vals.req.WrappedPrimaryKey,
		WrappedAnchorKey:             vals.req.WrappedAnchorKey,
		RequestEncPubkey:             vals.req.RequestEncPubkey,
		AnchorEs384PublicKey:         vals.req.AnchorEs384PublicKey,
		AnchorMldsa87PublicKey:       vals.req.AnchorMldsa87PublicKey,
		PubkeyBundleSignatureEs384:   vals.req.PubkeyBundleSignatureEs384,
		PubkeyBundleSignatureMldsa87: vals.req.PubkeyBundleSignatureMldsa87,
		PubkeyBundleVersion:          bundleVersion,
		AttestationPayload:           vals.req.AttestationPayload,
		AttestationSignatureEs384:    vals.req.AttestationSignatureEs384,
		AttestationSignatureMldsa87:  vals.req.AttestationSignatureMldsa87,
	}, &audit, config.Get().DisableSignup == nil)
	switch {
	case errors.Is(err, actors.ErrSignupAlreadyFinalized):
		return finalizeSetupRes{}, alreadyFinalizedResponseError
	case errors.Is(err, actors.ErrSignupClosed):
		return finalizeSetupRes{}, signupDisabledResponseError
	case errors.Is(err, actors.ErrSignupNotFound):
		return finalizeSetupRes{}, NewResponseError(http.StatusNotFound, "User not found")
	case err != nil:
		return finalizeSetupRes{}, err
	}

	// Load the new user
	user, err := s.db.AuthStore().GetUserByID(ctx, vals.userID)
	if err != nil {
		return finalizeSetupRes{}, err
	}
	if user == nil || user.Status != "active" || !user.Ready {
		return finalizeSetupRes{}, noSessionResponseError
	}

	return finalizeSetupRes{
		user:         user,
		credentialID: expectedCredentialID,
	}, nil
}

// verifySignupPubkeyBundle reconstructs the canonical pubkey-bundle payload submitted at signup and verifies both hybrid signature legs
// Returns the version, which is stored alongside the signatures so verifiers can later rebuild the exact signed bytes
func verifySignupPubkeyBundle(vals finalizeSetupVals) (int64, error) {
	es384JWK, err := protocolv2.ParseECP384PublicJWKCanonicalBody(vals.req.AnchorEs384PublicKey)
	if err != nil {
		return 0, NewResponseErrorf(http.StatusBadRequest, "invalid anchorEs384PublicKey: %v", err)
	}

	if vals.req.PubkeyBundleVersion != protocolv2.PubkeyBundleVersion {
		return 0, NewResponseErrorf(http.StatusBadRequest, "unsupported pubkeyBundleVersion %d", vals.req.PubkeyBundleVersion)
	}

	bundlePayload := &protocolv2.PubkeyBundlePayload{
		UserID:                 vals.userID,
		RequestEncAlg:          vals.req.RequestEncAlg,
		RequestEncPubkey:       vals.req.RequestEncPubkey,
		AnchorEs384Crv:         es384JWK.Crv,
		AnchorEs384Kty:         es384JWK.Kty,
		AnchorEs384X:           es384JWK.X,
		AnchorEs384Y:           es384JWK.Y,
		AnchorMldsa87PublicKey: vals.req.AnchorMldsa87PublicKey,
		V:                      protocolv2.PubkeyBundleVersion,
	}
	err = protocolv2.VerifyHybridBundle(vals.anchorEs384Pub, vals.mldsa87PubBytes, bundlePayload, vals.bundleSigEs, vals.bundleSigMl)
	if err != nil {
		return 0, NewResponseErrorf(http.StatusBadRequest, "pubkey bundle signature verification failed: %v", err)
	}

	return protocolv2.PubkeyBundleVersion, nil
}

func (s *Server) validateAuthenticatorSignCount(c *gin.Context, userRecord *v2WebAuthnUser, cred *webauthnlib.Credential) error {
	// Detect possible cloned authenticator by comparing the returned sign count with the stored value
	// If the stored count was non-zero but the new count is not strictly greater, the credential may have been cloned
	// Note: Some authenticators do not report a counter, which is always 0
	newCount := cred.Authenticator.SignCount

	credIDEncoded := base64.RawURLEncoding.EncodeToString(cred.ID)
	for _, stored := range userRecord.credentials {
		if base64.RawURLEncoding.EncodeToString(stored.ID) != credIDEncoded {
			continue
		}

		// Authenticators that don't implement a sign counter always report 0
		// In that case we cannot detect cloning, but we still need to match the credential in the user's stored list.
		if newCount == 0 {
			return nil
		}

		storedCount := stored.Authenticator.SignCount
		if storedCount > 0 && newCount <= storedCount {
			logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(),
				"Possible cloned authenticator: sign count did not increase",
				slog.String("userId", userRecord.userID),
				slog.String("credentialId", credIDEncoded),
				slog.Uint64("storedSignCount", uint64(storedCount)),
				slog.Uint64("newSignCount", uint64(newCount)),
				slog.String("clientIp", c.ClientIP()),
			)
			return NewResponseError(http.StatusForbidden, "Authenticator sign count anomaly detected — possible credential cloning")
		}
		return nil
	}

	// Fail-closed: if the credential that signed the assertion isn't in the user's stored credential list, refuse the login
	// This should be unreachable because FinishDiscoverableLogin already matched a stored credential
	logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(),
		"Authenticator credential not found in user's stored credentials",
		slog.String("userId", userRecord.userID),
		slog.String("credentialId", credIDEncoded),
		slog.String("clientIp", c.ClientIP()),
	)
	return NewResponseError(http.StatusForbidden, "Authenticator credential not recognized")
}

// logWebAuthnError logs concise structured details for a failed WebAuthn ceremony
func logWebAuthnError(ctx context.Context, ceremony string, err error) {
	attrs := []any{
		slog.String("ceremony", ceremony),
		slog.String("error", err.Error()),
	}

	pErr, ok := errors.AsType[*protocol.Error](err)
	if ok {
		attrs = append(attrs,
			slog.String("webauthnErrorType", pErr.Type),
			slog.String("webauthnErrorDetails", pErr.Details),
		)
	}

	logging.LogFromContext(ctx).WarnContext(ctx, "WebAuthn ceremony failed", attrs...)
}

// stripWebAuthnPRFResults removes clientExtensionResults.prf.results from a browser credential
// The PRF output is the secret that wraps the user's primary key, so the server must not process it even when an older client still sends it
// go-webauthn only reads prf.enabled from the extension outputs, so removing the results does not affect verification
// Members that are not removed are passed through unchanged
func stripWebAuthnPRFResults(credential json.RawMessage) (json.RawMessage, error) {
	var root map[string]json.RawMessage
	err := json.Unmarshal(credential, &root)
	if err != nil {
		return nil, fmt.Errorf("credential must be a JSON object: %w", err)
	}

	// A missing member at any level means there is no PRF output to remove
	// A JSON null decodes to a nil map, which behaves the same as a missing member
	rawExtensions, ok := root["clientExtensionResults"]
	if !ok {
		return credential, nil
	}

	var extensions map[string]json.RawMessage
	err = json.Unmarshal(rawExtensions, &extensions)
	if err != nil {
		return nil, fmt.Errorf("clientExtensionResults must be an object: %w", err)
	}

	rawPRF, ok := extensions["prf"]
	if !ok {
		return credential, nil
	}

	var prf map[string]json.RawMessage
	err = json.Unmarshal(rawPRF, &prf)
	if err != nil {
		return nil, fmt.Errorf("clientExtensionResults.prf must be an object: %w", err)
	}

	_, ok = prf["results"]
	if !ok {
		return credential, nil
	}

	delete(prf, "results")

	extensions["prf"], err = json.Marshal(prf)
	if err != nil {
		return nil, err
	}
	root["clientExtensionResults"], err = json.Marshal(extensions)
	if err != nil {
		return nil, err
	}

	return json.Marshal(root)
}

// newJSONHTTPRequest returns a new http.Request with a JSON body
// This is used by the WebAuthn library as input in many instances
func newJSONHTTPRequest(c *gin.Context, raw json.RawMessage) (*http.Request, error) {
	if len(raw) == 0 || !json.Valid(raw) {
		return nil, NewResponseError(http.StatusBadRequest, "credential payload must be valid JSON")
	}

	req, err := http.NewRequestWithContext(c.Request.Context(), http.MethodPost, c.Request.URL.String(), bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}

	req.Header = make(http.Header)
	req.Header.Set("Content-Type", "application/json")
	return req, nil
}

type v2WebAuthnUser struct {
	id          []byte
	userID      string
	displayName string
	credentials []webauthnlib.Credential
}

func newV2WebAuthnUserForRegistration(userID string, displayName string) (*v2WebAuthnUser, error) {
	id := make([]byte, 32)
	_, err := rand.Read(id)
	if err != nil {
		return nil, err
	}

	if displayName == "" {
		displayName = userID
	}
	return &v2WebAuthnUser{
		id:          id,
		userID:      userID,
		displayName: displayName,
	}, nil
}

func (u *v2WebAuthnUser) WebAuthnID() []byte                            { return u.id }
func (u *v2WebAuthnUser) WebAuthnName() string                          { return u.userID }
func (u *v2WebAuthnUser) WebAuthnDisplayName() string                   { return u.displayName }
func (u *v2WebAuthnUser) WebAuthnCredentials() []webauthnlib.Credential { return u.credentials }

func loadWebAuthnUser(ctx context.Context, as *db.AuthStore, user *db.User) (*v2WebAuthnUser, error) {
	if user == nil || user.Status != "active" {
		return nil, nil
	}

	records, err := as.ListCredentials(ctx, user.ID)
	if err != nil {
		return nil, err
	}

	creds := make([]webauthnlib.Credential, 0, len(records))
	for _, rec := range records {
		// Skip devices
		if rec.CredentialType != protocolv2.CredentialTypePasskey {
			continue
		}

		cred, ok := decodeStoredCredential(ctx, user.ID, rec.CredentialID, rec.PublicKey, rec.SignCount)
		if ok {
			creds = append(creds, cred)
		}
	}
	if len(creds) == 0 {
		return nil, nil
	}

	decodedUserID := []byte(user.ID)
	if user.WebAuthnUserID != "" {
		decoded, err := base64.RawURLEncoding.DecodeString(user.WebAuthnUserID)
		if err == nil {
			decodedUserID = decoded
		}
	}

	displayName := user.DisplayName
	if displayName == "" {
		displayName = user.ID
	}

	return &v2WebAuthnUser{
		id:          decodedUserID,
		userID:      user.ID,
		displayName: displayName,
		credentials: creds,
	}, nil
}

// webAuthnUserFromSignup returns the WebAuthn user for a signup whose passkey is registered, or nil if the signup can't be used to sign in
func webAuthnUserFromSignup(ctx context.Context, signup *actors.Signup) *v2WebAuthnUser {
	if signup == nil || signup.Phase != actors.SignupPhaseRegistered || signup.Credential == nil {
		return nil
	}

	cred, ok := decodeStoredCredential(ctx, signup.UserID, signup.Credential.ID, signup.Credential.PublicKey, signup.Credential.SignCount)
	if !ok {
		return nil
	}

	id, err := base64.RawURLEncoding.DecodeString(signup.WebAuthnUserID)
	if err != nil {
		return nil
	}

	displayName := signup.DisplayName
	if displayName == "" {
		displayName = signup.UserID
	}

	return &v2WebAuthnUser{
		id:          id,
		userID:      signup.UserID,
		displayName: displayName,
		credentials: []webauthnlib.Credential{cred},
	}
}

// decodeStoredCredential decodes a WebAuthn credential stored as JSON, with its sign count
// It returns false if the credential can't be used
func decodeStoredCredential(ctx context.Context, userID string, credentialID string, publicKey string, signCount int64) (webauthnlib.Credential, bool) {
	var cred webauthnlib.Credential
	err := json.Unmarshal([]byte(publicKey), &cred)
	if err != nil {
		return cred, false
	}

	// The DB stores sign_count as int64 to accommodate any authenticator, but the webauthn library exposes it as uint32
	// Guard against silent wrap-around: a wrap to 0 (or any smaller value) would look like a replay and either lock out the user or conceal a real clone
	// Reject the credential and log it instead of narrowing
	if signCount < 0 || signCount > math.MaxUint32 {
		logging.LogFromContext(ctx).WarnContext(ctx,
			"Credential sign count out of uint32 range - skipping credential",
			slog.String("userId", userID),
			slog.String("credentialId", credentialID),
			slog.Int64("signCount", signCount),
		)
		return cred, false
	}

	cred.Authenticator.SignCount = uint32(signCount)
	return cred, true
}

// parseAnchorPubkeys decodes the wire-format hybrid anchor public keys: a canonical-body JWK for the ES384 leg and raw base64url bytes for the ML-DSA-87 leg.
func parseAnchorPubkeys(es384JWK string, mldsa87PubBase64 string) (*ecdsa.PublicKey, []byte, error) {
	if es384JWK == "" {
		return nil, nil, errors.New("anchorEs384PublicKey is required")
	}
	if mldsa87PubBase64 == "" {
		return nil, nil, errors.New("anchorMldsa87PublicKey is required")
	}

	jwk, err := protocolv2.ParseECP384PublicJWKCanonicalBody(es384JWK)
	if err != nil {
		return nil, nil, fmt.Errorf("anchorEs384PublicKey: %w", err)
	}

	es384Pub, err := jwk.ToECDSAPublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("anchorEs384PublicKey: %w", err)
	}

	mldsa87PubBytes, err := utils.DecodeBase64URLCanonical(mldsa87PubBase64)
	if err != nil {
		return nil, nil, fmt.Errorf("anchorMldsa87PublicKey: %w", err)
	}

	if len(mldsa87PubBytes) != protocolv2.MLDSA87PublicKeySize {
		return nil, nil, fmt.Errorf("anchorMldsa87PublicKey: expected %d bytes, got %d", protocolv2.MLDSA87PublicKeySize, len(mldsa87PubBytes))
	}

	return es384Pub, mldsa87PubBytes, nil
}

// parseHybridSignatures decodes a pair of base64url-encoded anchor signatures
// (ES384 + ML-DSA-87) and validates their lengths.
func parseHybridSignatures(es384B64, mldsa87B64 string) (sigEs, sigMl []byte, err error) {
	sigEs, err = protocolv2.DecodeBase64Signature(es384B64, protocolv2.ES384SignatureSize)
	if err != nil {
		return nil, nil, fmt.Errorf("ES384: %w", err)
	}
	sigMl, err = protocolv2.DecodeBase64Signature(mldsa87B64, protocolv2.MLDSA87SignatureSize)
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87: %w", err)
	}
	return sigEs, sigMl, nil
}
