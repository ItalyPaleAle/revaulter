package server

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

const (
	// deviceLoginChallengeTTL is how long a device has to sign the login challenge
	deviceLoginChallengeTTL = 60 * time.Second
	// deviceLoginChallengeSize is the number of random bytes in a device login challenge
	deviceLoginChallengeSize = 32
	// maxDeviceLoginUserIDLength caps user IDs on the unauthenticated begin route
	maxDeviceLoginUserIDLength = 128
	// maxDeviceLoginBodySize caps unauthenticated device login request bodies
	maxDeviceLoginBodySize = 16 << 10
)

var getDummyDevicePublicKeys = sync.OnceValues(func() (*protocolv2.ParsedDevicePublicKeys, error) {
	signEs384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	kaPriv, err := ecdh.P384().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	signMldsa, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, err
	}
	kemPriv, err := mlkem.GenerateKey1024()
	if err != nil {
		return nil, err
	}

	return &protocolv2.ParsedDevicePublicKeys{
		SignEs384:    &signEs384.PublicKey,
		KaP384:       kaPriv.PublicKey(),
		SignMldsa87:  signMldsa.PublicKey(),
		KemMlkem1024: kemPriv.EncapsulationKey(),
	}, nil
})

func verifyDummyDeviceLogin(userID string, credentialID string, challenge string, sigEs384 []byte, sigMldsa87 []byte) {
	dummyKeys, err := getDummyDevicePublicKeys()
	if err != nil {
		return
	}

	_ = protocolv2.VerifyDeviceLogin(dummyKeys, &protocolv2.DeviceLoginPayload{
		Challenge:    challenge,
		CredentialID: credentialID,
		UserID:       userID,
		V:            protocolv2.DeviceLoginVersion,
	}, sigEs384, sigMldsa87)
}

type v2DeviceLoginChallengePayload struct {
	UserID       string `json:"userId"`
	CredentialID string `json:"credentialId"`
	Challenge    string `json:"challenge"`
}

// RouteV2AuthDeviceLoginBegin is the handler for POST /v2/auth/device/login/begin
// It responds identically whether or not the user and credential exist
func (s *Server) RouteV2AuthDeviceLoginBegin(c *gin.Context) {
	var req protocolv2.DeviceLoginBeginRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.UserID == "" || len(req.UserID) > maxDeviceLoginUserIDLength {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid userId"))
		return
	}
	if !isDeviceCredentialID(req.CredentialID) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid credentialId"))
		return
	}

	challengeBytes := make([]byte, deviceLoginChallengeSize)
	_, err = rand.Read(challengeBytes)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)

	payload, err := json.Marshal(v2DeviceLoginChallengePayload{
		UserID:       req.UserID,
		CredentialID: req.CredentialID,
		Challenge:    challenge,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Store the challenge in its revaulter.challenge actor, which deletes it once it expires
	expiresAt := time.Now().Add(deviceLoginChallengeTTL)
	challengeID, err := s.actors.BeginChallenge(c.Request.Context(), actors.ChallengeKindDeviceLogin, "", expiresAt, payload)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, protocolv2.DeviceLoginBeginResponse{
		ChallengeID: challengeID,
		Challenge:   challenge,
		ExpiresAt:   expiresAt.Unix(),
	})
}

// RouteV2AuthDeviceLoginFinish is the handler for POST /v2/auth/device/login/finish
// It returns the session token in the body for use as a bearer token, and sets no cookie
func (s *Server) RouteV2AuthDeviceLoginFinish(c *gin.Context) {
	var req protocolv2.DeviceLoginFinishRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.ChallengeID == "" || req.CredentialID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Missing required login fields"))
		return
	}

	sigEs384, err := protocolv2.DecodeBase64Signature(req.SignatureEs384, protocolv2.ES384SignatureSize)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid signatureEs384: %v", err))
		return
	}
	sigMldsa87, err := protocolv2.DecodeBase64Signature(req.SignatureMldsa87, protocolv2.MLDSA87SignatureSize)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid signatureMldsa87: %v", err))
		return
	}

	// Finish the login
	var attempt deviceLoginAttempt
	res, err := s.deviceLoginFinish(c, &req, sigEs384, sigMldsa87, &attempt)
	if err != nil {
		logging.LogFromContext(c.Request.Context()).WarnContext(c.Request.Context(), "Device login failed",
			slog.String("clientIp", c.ClientIP()),
		)

		// The success row is written only when the login is recorded, so record the failure separately
		failure := auditFields{
			EventType:  db.AuditAuthDeviceLoginFinish,
			Outcome:    db.AuditOutcomeFailure,
			AuthMethod: db.AuditAuthMethodNone,
		}
		if attempt.userID != "" {
			failure.TargetUserID = attempt.userID
			failure.CredentialID = attempt.credentialID
			failure.Metadata = jsonMetadata(map[string]any{"deviceVerified": attempt.deviceVerified})
		}
		s.auditEvent(c, failure)

		AbortWithErrorJSON(c, err)
		return
	}

	token, err := signAuthSessionToken(res.sess)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Device logged in and delivered wrapped primary key",
		slog.String("userId", res.user.ID),
		slog.String("clientIp", c.ClientIP()),
	)

	c.JSON(http.StatusOK, protocolv2.DeviceLoginFinishResponse{
		Authenticated:             true,
		SessionToken:              token,
		SessionExpiresAt:          res.sess.ExpiresAt.Unix(),
		UserID:                    res.user.ID,
		WrappedPrimaryKey:         res.cred.WrappedPrimaryKey,
		WrappedAnchorKey:          res.cred.WrappedAnchorKey,
		CredentialWrappedKeyEpoch: res.cred.WrappedKeyEpoch,
		WrappedKeyStale:           res.cred.WrappedKeyEpoch > 0 && res.cred.WrappedKeyEpoch < res.user.WrappedKeyEpoch,
	})
}

// deviceLoginAttempt tracks the matched user and device so failed logins can be attributed in the user's audit log
type deviceLoginAttempt struct {
	// Set only when the challenge names one of the user's stored devices
	userID       string
	credentialID string
	// True once both device signatures verify
	deviceVerified bool
}

func (s *Server) deviceLoginFinish(c *gin.Context, req *protocolv2.DeviceLoginFinishRequest, sigEs384 []byte, sigMldsa87 []byte, attempt *deviceLoginAttempt) (loginFinishRes, error) {
	ctx := c.Request.Context()

	// Consume the single-use challenge and retrieve its payload
	// It isn't bound to a user, since the signatures are what authenticate
	payloadJSON, err := s.actors.ConsumeChallenge(ctx, actors.ChallengeKindDeviceLogin, req.ChallengeID, "")
	if errors.Is(err, actors.ErrInvalidChallenge) {
		return loginFinishRes{}, NewResponseError(http.StatusConflict, "Login challenge is invalid or expired")
	} else if err != nil {
		return loginFinishRes{}, err
	}

	var payload v2DeviceLoginChallengePayload
	err = json.Unmarshal(payloadJSON, &payload)
	if err != nil {
		return loginFinishRes{}, NewResponseError(http.StatusConflict, "Login challenge is invalid or expired")
	}

	// The challenge was issued for one credential
	if payload.UserID == "" || payload.Challenge == "" || payload.CredentialID != req.CredentialID {
		verifyDummyDeviceLogin("invalid-user", req.CredentialID, "invalid-challenge", sigEs384, sigMldsa87)
		return loginFinishRes{}, invalidLoginResponseError
	}

	// Load the user and the device, and verify the signatures, in one transaction
	type deviceLoginState struct {
		user *db.User
		cred *db.AuthCredentialRecord
	}
	state, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (deviceLoginState, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, payload.UserID)
		if rErr != nil {
			return deviceLoginState{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			verifyDummyDeviceLogin(payload.UserID, payload.CredentialID, payload.Challenge, sigEs384, sigMldsa87)
			return deviceLoginState{}, invalidLoginResponseError
		}

		cred, rErr := as.GetCredentialForUser(ctx, user.ID, payload.CredentialID)
		if rErr != nil {
			return deviceLoginState{}, rErr
		}
		if cred == nil || cred.CredentialType != protocolv2.CredentialTypeDevice {
			verifyDummyDeviceLogin(user.ID, payload.CredentialID, payload.Challenge, sigEs384, sigMldsa87)
			return deviceLoginState{}, invalidLoginResponseError
		}
		attempt.userID = user.ID
		attempt.credentialID = cred.CredentialID

		keys, rErr := parseStoredDevicePublicKeys(cred.PublicKey)
		if rErr != nil {
			return deviceLoginState{}, NewResponseErrorf(http.StatusInternalServerError, "stored device public keys are invalid: %v", rErr)
		}

		// Build the signed message from server-side state only
		rErr = protocolv2.VerifyDeviceLogin(keys, &protocolv2.DeviceLoginPayload{
			Challenge:    payload.Challenge,
			CredentialID: cred.CredentialID,
			UserID:       user.ID,
			V:            protocolv2.DeviceLoginVersion,
		}, sigEs384, sigMldsa87)
		if rErr != nil {
			logging.LogFromContext(ctx).WarnContext(ctx, "Device login signature verification failed",
				slog.String("userId", user.ID),
				slog.Any("error", rErr),
			)
			return deviceLoginState{}, invalidLoginResponseError
		}
		attempt.deviceVerified = true

		return deviceLoginState{user: user, cred: cred}, nil
	})
	if err != nil {
		return loginFinishRes{}, err
	}

	user := state.user
	cred := state.cred

	// Throttle wrapped primary key delivery before committing a successful login audit event
	allowed, retryAfter := s.wrappedKeyLimiter.Allow(ctx, user.ID)
	if !allowed {
		logging.LogFromContext(ctx).WarnContext(ctx,
			"Refused wrapped-key delivery: per-user rate limit exceeded",
			slog.String("userId", user.ID),
			slog.String("clientIp", c.ClientIP()),
		)
		setRetryAfter(c, retryAfter)
		return loginFinishRes{}, NewResponseError(http.StatusTooManyRequests, "Too many login attempts; please retry later")
	}

	sess, err := newAuthSessionToken(user, cred.CredentialID, protocolv2.CredentialTypeDevice, config.Get().SessionTimeout)
	if err != nil {
		return loginFinishRes{}, err
	}

	sess.Transport = sessionTransportBearer

	// Update last_used_at and write the audit log entry atomically
	return db.ExecuteInTransaction(ctx, s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (loginFinishRes, error) {
		// Pass SignCount 0 so device logins only update last_used_at and cannot trip monotonic WebAuthn sign_count checks
		rErr := tx.AuthStore().Login(ctx, db.LoginInput{
			UserID:       user.ID,
			CredentialID: cred.CredentialID,
			SignCount:    0,
			SessionTTL:   config.Get().SessionTimeout,
		})
		if errors.Is(rErr, db.ErrInvalidLogin) {
			return loginFinishRes{}, invalidLoginResponseError
		} else if rErr != nil {
			return loginFinishRes{}, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditAuthDeviceLoginFinish,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  user.ID,
			TargetUserID: user.ID,
			CredentialID: cred.CredentialID,
		})
		if rErr != nil {
			return loginFinishRes{}, rErr
		}

		return loginFinishRes{
			user: user,
			sess: sess,
			cred: cred,
		}, nil
	})
}

// parseStoredDevicePublicKeys decodes the public_key column of a device credential
func parseStoredDevicePublicKeys(stored string) (*protocolv2.ParsedDevicePublicKeys, error) {
	var pub protocolv2.DevicePublicKeys
	err := json.Unmarshal([]byte(stored), &pub)
	if err != nil {
		return nil, err
	}

	return pub.Parse()
}

// isDeviceCredentialID reports whether id has the format of a device credential ID
func isDeviceCredentialID(id string) bool {
	return isBase64URLOfSize(id, protocolv2.DeviceCredentialIDSize)
}
