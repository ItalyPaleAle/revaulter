package server

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const (
	sessionClaimUserID      = "userId"
	sessionClaimDisplayName = "displayName"
	sessionClaimReady       = "ready"
	sessionClaimSignupID    = "signupId"
	// #nosec G101 -- This is the name of a claim, not a credential
	sessionClaimCredentialID = "credentialId"

	// sessionClockSkew is the tolerance applied when validating session tokens' timestamps
	sessionClockSkew = 2 * time.Minute
)

type authSessionToken struct {
	UserID      string
	DisplayName string
	Ready       bool
	ExpiresAt   time.Time
	// ID of the signup, for users that haven't finalized their signup yet
	// These users aren't in the database until then, and the revaulter.signup actor with this ID holds their registration
	SignupID string
	// ID of the passkey the user signed in with
	// Sessions issued by older versions don't have it
	CredentialID string
}

// newAuthSessionToken returns a session token for a user, who signed in with the passkey with the given ID
func newAuthSessionToken(user *db.User, credentialID string, ttl time.Duration) (*authSessionToken, error) {
	if ttl <= 0 {
		ttl = time.Minute
	}

	return &authSessionToken{
		UserID:       user.ID,
		DisplayName:  user.DisplayName,
		Ready:        user.Ready,
		CredentialID: credentialID,
		ExpiresAt:    time.Now().UTC().Add(ttl),
	}, nil
}

// newSignupSessionToken returns a session token for a user that hasn't finalized their signup yet, who signed in with the passkey with the given ID
func newSignupSessionToken(signup *actors.Signup, credentialID string, ttl time.Duration) *authSessionToken {
	if ttl <= 0 {
		ttl = time.Minute
	}

	return &authSessionToken{
		UserID:       signup.UserID,
		DisplayName:  signup.DisplayName,
		Ready:        false,
		SignupID:     signup.WebAuthnUserID,
		CredentialID: credentialID,
		ExpiresAt:    time.Now().UTC().Add(ttl),
	}
}

func signAuthSessionToken(sess *authSessionToken) (string, error) {
	builder := jwt.NewBuilder().
		Subject(sess.UserID).
		IssuedAt(time.Now().UTC()).
		Expiration(sess.ExpiresAt).
		Claim(sessionClaimUserID, sess.UserID).
		Claim(sessionClaimDisplayName, sess.DisplayName).
		Claim(sessionClaimReady, sess.Ready)
	if sess.SignupID != "" {
		builder = builder.Claim(sessionClaimSignupID, sess.SignupID)
	}
	if sess.CredentialID != "" {
		builder = builder.Claim(sessionClaimCredentialID, sess.CredentialID)
	}
	tok, err := builder.Build()
	if err != nil {
		return "", err
	}

	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.HS256(), config.Get().TokenSigningKey()))
	if err != nil {
		return "", err
	}

	return string(signed), nil
}

func parseAuthSessionToken(token string) (*authSessionToken, error) {
	parsed, err := jwt.ParseString(token,
		jwt.WithKey(jwa.HS256(), config.Get().TokenSigningKey()),
		jwt.WithValidate(true),
		jwt.WithAcceptableSkew(sessionClockSkew),
	)
	if err != nil {
		return nil, err
	}

	userID, err := jwt.Get[string](parsed, sessionClaimUserID)
	if err != nil {
		return nil, err
	}

	displayName, err := jwt.Get[string](parsed, sessionClaimDisplayName)
	if err != nil {
		return nil, err
	}

	ready, err := jwt.Get[bool](parsed, sessionClaimReady)
	if err != nil {
		return nil, err
	}

	// The signup ID is set only for users that haven't finalized their signup yet
	var signupID string
	if parsed.Has(sessionClaimSignupID) {
		signupID, err = jwt.Get[string](parsed, sessionClaimSignupID)
		if err != nil {
			return nil, err
		}
	}

	// Sessions issued by older versions don't have the credential ID
	var credentialID string
	if parsed.Has(sessionClaimCredentialID) {
		credentialID, err = jwt.Get[string](parsed, sessionClaimCredentialID)
		if err != nil {
			return nil, err
		}
	}

	expiresAt, ok := parsed.Expiration()
	if !ok {
		return nil, errors.New("session token missing expiration")
	}

	return &authSessionToken{
		UserID:       userID,
		DisplayName:  displayName,
		Ready:        ready,
		SignupID:     signupID,
		CredentialID: credentialID,
		ExpiresAt:    expiresAt,
	}, nil
}

func (s *Server) setSessionCookie(c *gin.Context, sess *authSessionToken) error {
	if sess == nil {
		return errors.New("session is nil")
	}

	ttl := max(time.Until(sess.ExpiresAt), time.Second)
	token, err := signAuthSessionToken(sess)
	if err != nil {
		return err
	}

	cookieName, cookiePath := s.sessionCookieFor(c)
	c.SetSameSite(http.SameSiteLaxMode)
	c.SetCookie(cookieName, token, int(ttl.Seconds()), cookiePath, "", s.secureCookie(c), true)

	return nil
}

// sessionInfoFromUser returns the session info for a user that finalized their signup
// The epoch of the session's passkey defaults to the user's, which is right for the passkey just created at signup
// Callers that load the session's passkey set CredentialWrappedKeyEpoch from it; the server checks it when a passkey is added, so a value left at the default can only make that fail
func sessionInfoFromUser(user *db.User, ttl int) *v2AuthSessionInfo {
	allowedIPs := user.AllowedIPs
	if allowedIPs == nil {
		allowedIPs = []string{}
	}

	requestOIDC := user.RequestOIDC
	if requestOIDC == nil {
		requestOIDC = []db.RequestOIDCIssuer{}
	}

	info := &v2AuthSessionInfo{
		UserID:             user.ID,
		DisplayName:        user.DisplayName,
		RequestKey:         user.RequestKey,
		RequestKeyEnabled:  user.RequestAuthMethods.RequestKey,
		RequestOIDCEnabled: user.RequestAuthMethods.OIDC,
		RequestOIDCIssuers: requestOIDC,
		AnchorFingerprint:  computeAnchorFingerprint(user),
		WrappedKeyEpoch:    user.WrappedKeyEpoch,
		AllowedIPs:         allowedIPs,
		TTL:                max(ttl, 0),

		CredentialWrappedKeyEpoch: user.WrappedKeyEpoch,
	}
	if user.RequestEncXwingPubkey != "" {
		info.PubkeyBundleVersion = user.PubkeyBundleVersion
	}

	return info
}

// sessionInfoFromSignup returns the session info for a user that hasn't finalized their signup yet
// The user has no request key, transport keys or anchor until the signup is finalized
func sessionInfoFromSignup(signup *actors.Signup, ttl int) *v2AuthSessionInfo {
	return &v2AuthSessionInfo{
		UserID:                    signup.UserID,
		DisplayName:               signup.DisplayName,
		RequestKeyEnabled:         true,
		RequestOIDCIssuers:        []db.RequestOIDCIssuer{},
		WrappedKeyEpoch:           1,
		AllowedIPs:                []string{},
		TTL:                       max(ttl, 0),
		CredentialWrappedKeyEpoch: 1,
	}
}

// computeAnchorFingerprint derives the TOFU anchor fingerprint from a user's stored anchor pubkeys
// Returns an empty string when the user hasn't set up anchor keys yet
func computeAnchorFingerprint(user *db.User) string {
	if user.AnchorEs384PublicKey == "" || user.AnchorMldsa87PublicKey == "" {
		return ""
	}

	jwk, err := protocolv2.ParseECP384PublicJWKCanonicalBody(user.AnchorEs384PublicKey)
	if err != nil {
		slog.Warn("Failed to parse anchor ES384 JWK for fingerprint",
			slog.String("user_id", user.ID),
			slog.Any("error", err),
		)
		return ""
	}

	ecdsaPub, err := jwk.ToECDSAPublicKey()
	if err != nil {
		return ""
	}

	mldsa87PubBytes, err := base64.RawURLEncoding.DecodeString(user.AnchorMldsa87PublicKey)
	if err != nil || len(mldsa87PubBytes) != protocolv2.MLDSA87PublicKeySize {
		return ""
	}

	fp, err := protocolv2.AnchorFingerprint(ecdsaPub, mldsa87PubBytes)
	if err != nil {
		return ""
	}

	return fp
}
