package server

import (
	"encoding/base64"
	"errors"
	"fmt"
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
	// #nosec G101 -- not a credential
	sessionClaimCredentialID = "credentialId"
	// #nosec G101 -- not a credential
	sessionClaimCredentialType = "credentialType"
	sessionClaimTransport      = "transport"

	sessionTransportCookie = "cookie"
	sessionTransportBearer = "bearer"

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
	// ID of the passkey or device the user signed in with
	CredentialID string
	// Type of the credential the user signed in with, a protocolv2.CredentialType* constant
	CredentialType string
	// How the client sends the session token, sessionTransportCookie or sessionTransportBearer
	Transport string
}

// newAuthSessionToken returns a session token for a user, who signed in with the credential with the given ID and type
// The caller sets the transport before signing the token
func newAuthSessionToken(user *db.User, credentialID string, credentialType string, ttl time.Duration) (*authSessionToken, error) {
	if ttl <= 0 {
		ttl = time.Minute
	}

	return &authSessionToken{
		UserID:         user.ID,
		DisplayName:    user.DisplayName,
		Ready:          user.Ready,
		CredentialID:   credentialID,
		CredentialType: credentialType,
		ExpiresAt:      time.Now().UTC().Add(ttl),
	}, nil
}

// newSignupSessionToken returns a session token for a user that hasn't finalized their signup yet, who signed in with the passkey with the given ID
// The caller sets the transport before signing the token
func newSignupSessionToken(signup *actors.Signup, credentialID string, ttl time.Duration) *authSessionToken {
	if ttl <= 0 {
		ttl = time.Minute
	}

	return &authSessionToken{
		UserID:         signup.UserID,
		DisplayName:    signup.DisplayName,
		Ready:          false,
		SignupID:       signup.WebAuthnUserID,
		CredentialID:   credentialID,
		CredentialType: protocolv2.CredentialTypePasskey,
		ExpiresAt:      time.Now().UTC().Add(ttl),
	}
}

func signAuthSessionToken(sess *authSessionToken) (string, error) {
	err := sess.validateCredential()
	if err != nil {
		return "", err
	}

	builder := jwt.NewBuilder().
		Subject(sess.UserID).
		IssuedAt(time.Now().UTC()).
		Expiration(sess.ExpiresAt).
		Claim(sessionClaimUserID, sess.UserID).
		Claim(sessionClaimDisplayName, sess.DisplayName).
		Claim(sessionClaimReady, sess.Ready).
		Claim(sessionClaimCredentialID, sess.CredentialID).
		Claim(sessionClaimCredentialType, sess.CredentialType).
		Claim(sessionClaimTransport, sess.Transport)
	if sess.SignupID != "" {
		builder = builder.Claim(sessionClaimSignupID, sess.SignupID)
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

	credentialID, err := jwt.Get[string](parsed, sessionClaimCredentialID)
	if err != nil {
		return nil, err
	}

	credentialType, err := jwt.Get[string](parsed, sessionClaimCredentialType)
	if err != nil {
		return nil, err
	}

	transport, err := jwt.Get[string](parsed, sessionClaimTransport)
	if err != nil {
		return nil, err
	}

	expiresAt, ok := parsed.Expiration()
	if !ok {
		return nil, errors.New("session token missing expiration")
	}

	sess := &authSessionToken{
		UserID:         userID,
		DisplayName:    displayName,
		Ready:          ready,
		SignupID:       signupID,
		CredentialID:   credentialID,
		CredentialType: credentialType,
		Transport:      transport,
		ExpiresAt:      expiresAt,
	}
	err = sess.validateCredential()
	if err != nil {
		return nil, err
	}

	return sess, nil
}

// validateCredential checks that the session records the credential the user signed in with, and how the token is sent
func (sess *authSessionToken) validateCredential() error {
	if sess.CredentialID == "" {
		return errors.New("session token missing credential ID")
	}

	switch sess.CredentialType {
	case protocolv2.CredentialTypePasskey, protocolv2.CredentialTypeDevice:
		// All good
	default:
		return fmt.Errorf("session token has invalid credential type %q", sess.CredentialType)
	}

	switch sess.Transport {
	case sessionTransportCookie, sessionTransportBearer:
		// All good
	default:
		return fmt.Errorf("session token has invalid transport %q", sess.Transport)
	}

	return nil
}

func (s *Server) setSessionCookie(c *gin.Context, sess *authSessionToken) error {
	if sess == nil {
		return errors.New("session is nil")
	}

	sess.Transport = sessionTransportCookie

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

// sessionInfoFromUser builds v2AuthSessionInfo for a finalized user
// CredentialWrappedKeyEpoch defaults to user.WrappedKeyEpoch unless overridden from the session's credential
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
		Ready:              user.Ready,
		TTL:                max(ttl, 0),

		CredentialWrappedKeyEpoch: user.WrappedKeyEpoch,
	}
	if user.RequestEncPubkey != "" {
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
		Ready:                     false,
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
			slog.String("userId", user.ID),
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
