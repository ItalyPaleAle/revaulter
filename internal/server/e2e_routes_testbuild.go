//go:build e2e

// This file includes routes for the e2e tests, and it's only built with the "e2e" tag

package server

import (
	"context"
	"crypto/ecdh"
	"crypto/mlkem"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strings"
	"time"
	"uuid"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

const e2eHeaderToken = "x-revaulter-e2e-token" // #nosec G101 -- Header name

type e2eOKResponse struct {
	OK bool `json:"ok"`
}

type e2eSeedUserResponse struct {
	OK          bool   `json:"ok"`
	UserID      string `json:"userId"`
	DisplayName string `json:"displayName"`
	RequestKey  string `json:"requestKey"`
	Ready       bool   `json:"ready"`
}

type e2eSeedSessionResponse struct {
	OK          bool   `json:"ok"`
	SessionID   string `json:"sessionId"`
	CookieName  string `json:"cookieName"`
	CookiePath  string `json:"cookiePath"`
	CookieValue string `json:"cookieValue"`
}

type e2eSeedRequestResponse struct {
	OK     bool   `json:"ok"`
	State  string `json:"state"`
	Status string `json:"status"`
}

type e2eGetRequestResponse struct {
	State     string `json:"state"`
	Status    string `json:"status"`
	Operation string `json:"operation"`
	UserID    string `json:"userId"`
	KeyLabel  string `json:"keyLabel"`
	Algorithm string `json:"algorithm"`
	Requestor string `json:"requestor"`
	Note      string `json:"note"`
}

type e2eGetRequestResultResponse struct {
	State            string          `json:"state"`
	Status           string          `json:"status"`
	Operation        string          `json:"operation"`
	UserID           string          `json:"userId"`
	KeyLabel         string          `json:"keyLabel"`
	Algorithm        string          `json:"algorithm"`
	Requestor        string          `json:"requestor"`
	Note             string          `json:"note"`
	EncryptedRequest json.RawMessage `json:"encryptedRequest"`
	ResponseEnvelope any             `json:"responseEnvelope"`
}

type e2eSeedCredentialResponse struct {
	OK           bool   `json:"ok"`
	CredentialID string `json:"credentialId"`
}

type e2eSeedUserRequest struct {
	UserID      string `json:"userId"`
	DisplayName string `json:"displayName"`
	State       string `json:"state"`
	Password    string `json:"password,omitempty"`
}

type e2eSeedSessionRequest struct {
	UserID string `json:"userId"`
}

type e2eSeedRequestRequest struct {
	UserID        string `json:"userId"`
	Operation     string `json:"operation"`
	KeyLabel      string `json:"keyLabel"`
	Algorithm     string `json:"algorithm"`
	Requestor     string `json:"requestor"`
	RequestorAuth string `json:"requestorAuth,omitempty"`
	OIDCIssuer    string `json:"oidcIssuer,omitempty"`
	OIDCSubject   string `json:"oidcSubject,omitempty"`
	Note          string `json:"note,omitempty"`
	TimeoutSec    int    `json:"timeoutSec,omitempty"`
	State         string `json:"state,omitempty"`
	Status        string `json:"status,omitempty"`
	// When set, the request carries a payload encrypted to the user's request keys, as a client sends it
	// Otherwise, it carries a dummy payload that the browser can't decrypt
	Payload *e2eSeedRequestPayload `json:"payload,omitempty"`
}

type e2eSeedRequestPayload struct {
	// Value of the operation, base64url-encoded
	Value string `json:"value"`
	// Verification code inside the payload
	// It isn't validated, so tests can send invalid codes
	VerificationCode string `json:"verificationCode,omitempty"`
}

func AddE2ETestRoutes(token string) func(s *Server, r gin.IRouter) {
	return func(s *Server, r gin.IRouter) {
		group := r.Group("/__e2e__")

		group.Use(func(c *gin.Context) {
			if token == "" || c.GetHeader(e2eHeaderToken) != token {
				AbortWithErrorJSON(c, NewResponseError(http.StatusUnauthorized, "invalid e2e token"))
				return
			}
		})

		group.POST("/reset", s.RouteE2EReset)
		group.POST("/seed-user", s.RouteE2ESeedUser)
		group.POST("/seed-session", s.RouteE2ESeedSession)
		group.POST("/seed-request", s.RouteE2ESeedRequest)
		group.POST("/seed-credential", s.RouteE2ESeedCredential)
		group.GET("/request/:state", s.RouteE2EGetRequest)
		group.GET("/request/:state/result", s.RouteE2EGetRequestResult)
	}
}

func init() {
	authRateLimitRPM = 10_000

	token := strings.TrimSpace(os.Getenv("REVAULTER_E2E_TOKEN"))
	if token == "" {
		return
	}

	testRoutes = append(testRoutes, AddE2ETestRoutes(token))
}

// RouteE2EReset is the handler for POST /__e2e__/reset
func (s *Server) RouteE2EReset(c *gin.Context) {
	// Remove the requests of every user, and all challenges and signups, from Francis
	err := s.actors.TestResetAll(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Reset the database
	err = s.db.ResetAllForTests(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, e2eOKResponse{
		OK: true,
	})
}

// RouteE2ESeedUser is the handler for POST /__e2e__/seed-user
func (s *Server) RouteE2ESeedUser(c *gin.Context) {
	// Parse the request body and validate
	var req e2eSeedUserRequest
	bindErr := c.ShouldBindJSON(&req)
	if bindErr != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.UserID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "userId is required"))
		return
	}
	if req.State == "" {
		req.State = "ready-no-password"
	}

	// Users that haven't finalized their signup are in the revaulter.signup actor, and not in the database
	if req.State == "registered-nonready" {
		s.e2eSeedSignup(c, req)
		return
	}

	// Execute the rest in a transaction
	user, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Minute, func(ctx context.Context, tx *db.DbTx) (*db.User, error) {
		as := tx.AuthStore()

		_, err := as.RegisterUser(c.Request.Context(), db.RegisterUserInput{
			UserID:         req.UserID,
			DisplayName:    req.DisplayName,
			WebAuthnUserID: base64.RawURLEncoding.EncodeToString([]byte("e2e-webauthn-" + req.UserID)),
			CredentialID:   "e2e-cred-" + req.UserID,
			PublicKey:      `{}`,
			SignCount:      1,
			SessionTTL:     config.Get().SessionTimeout,
		})
		if err != nil && !errors.Is(err, db.ErrUserAlreadyExists) {
			return nil, err
		}

		switch req.State {
		case "ready-no-password", "ready-with-password":
			user, getUserErr := as.GetUserByID(c.Request.Context(), req.UserID)
			if getUserErr != nil {
				return nil, getUserErr
			}
			if user == nil {
				return nil, NewResponseError(http.StatusNotFound, "User not found")
			}

			if !user.Ready {
				requestEncPriv, err := ecdh.P256().GenerateKey(rand.Reader)
				if err != nil {
					return nil, err
				}
				requestEncJWK, err := protocolv2.ECP256PublicJWKFromECDH(requestEncPriv.PublicKey())
				if err != nil {
					return nil, err
				}
				requestEncJWKJSON, err := json.Marshal(requestEncJWK)
				if err != nil {
					return nil, err
				}

				wrappedKey := ""
				if req.State == "ready-with-password" {
					if req.Password == "" {
						return nil, NewResponseError(http.StatusBadRequest, "password is required for ready-with-password state")
					}
					// Store a placeholder wrapped key so the login flow returns it
					wrappedKey = "e2e-wrapped-key-" + req.UserID
				}

				_, err = as.FinalizeSignup(
					c.Request.Context(),
					db.FinalizeSignupInput{
						UserID:                req.UserID,
						WrappedPrimaryKey:     wrappedKey,
						RequestEncEcdhPubkey:  string(requestEncJWKJSON),
						RequestEncMlkemPubkey: base64.RawURLEncoding.EncodeToString([]byte("test-mlkem-pubkey-" + req.UserID)),
						PubkeyBundleVersion:   2,
					},
				)
				if err != nil && !errors.Is(err, db.ErrAlreadyFinalized) {
					return nil, err
				}
			}
		default:
			return nil, NewResponseError(http.StatusBadRequest, "unsupported seed user state")
		}

		user, err := as.GetUserByID(c.Request.Context(), req.UserID)
		if err != nil {
			return nil, err
		}
		if user == nil {
			return nil, NewResponseError(http.StatusNotFound, "User not found")
		}
		return user, nil
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, e2eSeedUserResponse{
		OK:          true,
		UserID:      user.ID,
		DisplayName: user.DisplayName,
		RequestKey:  user.RequestKey,
		Ready:       user.Ready,
	})
}

// e2eSignupID returns the ID of the signup of a seeded user that hasn't finalized their signup
func e2eSignupID(userID string) string {
	return base64.RawURLEncoding.EncodeToString([]byte("e2e-webauthn-" + userID))
}

// e2eSeedSignup seeds a user that has registered a passkey, but hasn't finalized their signup
func (s *Server) e2eSeedSignup(c *gin.Context, req e2eSeedUserRequest) {
	ctx := c.Request.Context()
	signupClient := s.actors.Signup(e2eSignupID(req.UserID))
	err := signupClient.Begin(ctx, actors.Signup{
		UserID:         req.UserID,
		DisplayName:    req.DisplayName,
		WebAuthnUserID: e2eSignupID(req.UserID),
		ExpiresAt:      time.Now().Add(5 * time.Minute),
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	signup, err := signupClient.Register(ctx, actors.SignupCredential{
		ID:        "e2e-cred-" + req.UserID,
		PublicKey: `{}`,
		SignCount: 1,
	}, nil)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, e2eSeedUserResponse{
		OK:          true,
		UserID:      signup.UserID,
		DisplayName: signup.DisplayName,
		Ready:       false,
	})
}

// RouteE2ESeedSession is the handler for /__e2e__/seed-session
func (s *Server) RouteE2ESeedSession(c *gin.Context) {
	// Parse the request body
	var req e2eSeedSessionRequest
	bindErr := c.ShouldBindJSON(&req)
	if bindErr != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.UserID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "userId is required"))
		return
	}

	// Users that haven't finalized their signup get a session for their signup
	signup, err := s.actors.Signup(e2eSignupID(req.UserID)).Get(c.Request.Context())
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if signup != nil && signup.Phase == actors.SignupPhaseRegistered {
		var credentialID string
		if signup.Credential != nil {
			credentialID = signup.Credential.ID
		}

		s.e2eSendSession(c, newSignupSessionToken(signup, credentialID, config.Get().SessionTimeout))
		return
	}

	user, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Minute, func(ctx context.Context, tx *db.DbTx) (*db.User, error) {
		as := tx.AuthStore()

		user, err := as.GetUserByID(c.Request.Context(), req.UserID)
		if err != nil {
			return nil, err
		}

		err = as.Login(c.Request.Context(), db.LoginInput{
			UserID:       req.UserID,
			CredentialID: "e2e-cred-" + req.UserID,
			SignCount:    2,
			SessionTTL:   config.Get().SessionTimeout,
		})
		if err != nil {
			return nil, err
		}

		return user, nil
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Create a new session token
	sess, err := newAuthSessionToken(user, "e2e-cred-"+req.UserID, config.Get().SessionTimeout)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	s.e2eSendSession(c, sess)
}

// e2eSendSession signs a session token and sends it in the response of /__e2e__/seed-session
func (s *Server) e2eSendSession(c *gin.Context, sess *authSessionToken) {
	// Sign the session token
	token, err := signAuthSessionToken(sess)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	cookieName := sessionCookieNameInsecure
	cookiePath := "/"
	if s.cookiesAlwaysSecure {
		cookieName = sessionCookieNameSecure
		cookiePath = "/"
	}

	// Send response
	c.JSON(http.StatusOK, e2eSeedSessionResponse{
		OK:          true,
		SessionID:   token,
		CookieName:  cookieName,
		CookiePath:  cookiePath,
		CookieValue: token,
	})
}

// e2eEncryptRequestPayload encrypts a request payload to the user's request keys, like a client does, and returns the envelope as JSON
func (s *Server) e2eEncryptRequestPayload(ctx context.Context, req e2eSeedRequestRequest) (string, error) {
	user, err := s.db.AuthStore().GetUserByID(ctx, req.UserID)
	if err != nil {
		return "", err
	}
	if user == nil || user.RequestEncEcdhPubkey == "" || user.RequestEncMlkemPubkey == "" {
		return "", NewResponseError(http.StatusBadRequest, "The user has no request keys")
	}

	var ecdhJWK protocolv2.ECP256PublicJWK
	err = json.Unmarshal([]byte(user.RequestEncEcdhPubkey), &ecdhJWK)
	if err != nil {
		return "", err
	}
	ecdhPub, err := ecdhJWK.ToECDHPublicKey()
	if err != nil {
		return "", err
	}
	mlkemBytes, err := utils.DecodeBase64String(user.RequestEncMlkemPubkey)
	if err != nil {
		return "", err
	}
	mlkemPub, err := mlkem.NewEncapsulationKey768(mlkemBytes)
	if err != nil {
		return "", err
	}

	kp, err := clientcore.NewTransportKeyPair()
	if err != nil {
		return "", err
	}
	inner := protocolv2.RequestPayloadInner{
		Value:                   req.Payload.Value,
		ClientTransportEcdhKey:  kp.EcdhPublic,
		ClientTransportMlkemKey: kp.MlkemPublic,
		VerificationCode:        protocolv2.VerificationCode(req.Payload.VerificationCode),
	}
	aad := clientcore.BuildRequestEncAAD(req.Algorithm, req.KeyLabel, req.Operation)
	cliEphPub, mlkemCiphertext, nonce, ciphertext, err := clientcore.EncryptRequestPayload(ecdhPub, mlkemPub, inner, aad)
	if err != nil {
		return "", err
	}

	env, err := json.Marshal(protocolv2.RequestEncEnvelope{
		CliEphemeralPublicKey: cliEphPub,
		MlkemCiphertext:       mlkemCiphertext,
		Nonce:                 nonce,
		Ciphertext:            ciphertext,
	})
	if err != nil {
		return "", err
	}

	return string(env), nil
}

// RouteE2ESeedRequest is the handler for /__e2e__/seed-request
func (s *Server) RouteE2ESeedRequest(c *gin.Context) {
	// Read the request body and populate default values if unset
	var req e2eSeedRequestRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.UserID == "" || req.Operation == "" || req.KeyLabel == "" || req.Algorithm == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "userId, operation, keyLabel, and algorithm are required"))
		return
	}
	if req.Requestor == "" {
		req.Requestor = "198.51.100.20"
	}
	if req.TimeoutSec <= 0 {
		req.TimeoutSec = 300
	}
	if req.State == "" {
		req.State = uuid.NewV4().String()
	}
	if req.Status == "" {
		req.Status = string(db.V2RequestStatusPending)
	}

	// Create the request in the user's actor, without an audit event
	ctx := c.Request.Context()
	now := time.Now().UTC()
	encryptedRequest := `{"cliEphemeralPublicKey":{"kty":"EC","crv":"P-256","x":"AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","y":"AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"},"mlkemCiphertext":"dGVzdC1tbGtlbS1jaXBoZXJ0ZXh0","nonce":"MTIzNDU2Nzg5MDEy","ciphertext":"dGVzdC1yZXF1ZXN0LWNpcGhlcnRleHQ"}`
	if req.Payload != nil {
		encryptedRequest, err = s.e2eEncryptRequestPayload(ctx, req)
		if err != nil {
			AbortWithErrorJSON(c, err)
			return
		}
	}
	userActor := s.actors.User(req.UserID)
	err = userActor.Create(ctx, actors.CreateRequestInput{
		State: req.State,
		Request: actors.Request{
			Operation:     req.Operation,
			KeyLabel:      req.KeyLabel,
			Algorithm:     req.Algorithm,
			RequestorIP:   req.Requestor,
			RequestorAuth: req.RequestorAuth,
			OIDCIssuer:    req.OIDCIssuer,
			OIDCSubject:   req.OIDCSubject,
			Note:          req.Note,
			CreatedAt:     now,
			ExpiresAt:     now.Add(time.Duration(req.TimeoutSec) * time.Second),
		},
		EncryptedRequest: encryptedRequest,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Update the request if needed
	switch req.Status {
	case string(db.V2RequestStatusPending):
		// Nothing to do
	case string(db.V2RequestStatusCanceled):
		_, err = userActor.Cancel(ctx, req.State, nil)
	case string(db.V2RequestStatusCompleted):
		envJSON, _ := json.Marshal(protocolv2.ResponseEnvelope{
			TransportAlg: protocolv2.TransportAlg,
			BrowserEphemeralPublicKey: protocolv2.ECP256PublicJWK{
				Kty: "EC",
				Crv: "P-256",
				X:   "AQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
				Y:   "AgAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
			},
			MlkemCiphertext: "dGVzdC1yZXNwb25zZS1tbGtlbS1jaXBoZXJ0ZXh0",
			Nonce:           "MTIzNDU2Nzg5MDEy",
			Ciphertext:      "dGVzdC1yZXNwb25zZS1jaXBoZXJ0ZXh0",
			ResultType:      "bytes",
		})
		_, err = userActor.Confirm(ctx, req.State, string(envJSON), nil)
	case string(db.V2RequestStatusExpired):
		err = userActor.TestExpire(ctx, req.State)
	default:
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "unsupported request status"))
		return
	}
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send the response
	c.JSON(http.StatusOK, e2eSeedRequestResponse{
		OK:     true,
		State:  req.State,
		Status: req.Status,
	})
}

// e2eGetRequest returns a request and its envelopes, looking up the owner from the payload row
func (s *Server) e2eGetRequest(c *gin.Context) (actors.Request, *db.RequestPayload, bool) {
	state := c.Param("state")

	userID, err := s.db.RequestPayloadStore().GetRequestPayloadOwnerForTests(c.Request.Context(), state)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return actors.Request{}, nil, false
	}
	if userID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Request not found"))
		return actors.Request{}, nil, false
	}

	rec, err := s.actors.User(userID).Get(c.Request.Context(), state)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return actors.Request{}, nil, false
	}
	if rec == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Request not found"))
		return actors.Request{}, nil, false
	}

	payload, err := s.db.RequestPayloadStore().Get(c.Request.Context(), state, userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return actors.Request{}, nil, false
	}
	if payload == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Request not found"))
		return actors.Request{}, nil, false
	}

	return *rec, payload, true
}

// RouteE2EGetRequest is the handler for /__e2e__/request/:state
func (s *Server) RouteE2EGetRequest(c *gin.Context) {
	rec, payload, ok := s.e2eGetRequest(c)
	if !ok {
		return
	}

	// Send response
	c.JSON(http.StatusOK, e2eGetRequestResponse{
		State:     payload.State,
		Status:    string(rec.Status),
		Operation: rec.Operation,
		UserID:    payload.UserID,
		KeyLabel:  rec.KeyLabel,
		Algorithm: rec.Algorithm,
		Requestor: rec.RequestorIP,
		Note:      rec.Note,
	})
}

// RouteE2EGetRequestResult is the handler for /__e2e__/request/:state/result
func (s *Server) RouteE2EGetRequestResult(c *gin.Context) {
	rec, payload, ok := s.e2eGetRequest(c)
	if !ok {
		return
	}

	var responseEnvelope *protocolv2.ResponseEnvelope
	if payload.EncryptedResult != "" {
		responseEnvelope = &protocolv2.ResponseEnvelope{}
		err := json.Unmarshal([]byte(payload.EncryptedResult), responseEnvelope)
		if err != nil {
			AbortWithErrorJSON(c, err)
			return
		}
	}

	// Send response
	c.JSON(http.StatusOK, e2eGetRequestResultResponse{
		State:            payload.State,
		Status:           string(rec.Status),
		Operation:        rec.Operation,
		UserID:           payload.UserID,
		KeyLabel:         rec.KeyLabel,
		Algorithm:        rec.Algorithm,
		Requestor:        rec.RequestorIP,
		Note:             rec.Note,
		EncryptedRequest: json.RawMessage(payload.EncryptedRequest),
		ResponseEnvelope: responseEnvelope,
	})
}

type e2eSeedCredentialRequest struct {
	UserID      string `json:"userId"`
	DisplayName string `json:"displayName"`
}

// RouteE2ESeedCredential is the handler for /__e2e__/seed-credential
func (s *Server) RouteE2ESeedCredential(c *gin.Context) {
	// Parse and validate the request body
	var req e2eSeedCredentialRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if req.UserID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "userId is required"))
		return
	}

	// Store the credential in the database, at the user's current epoch
	user, err := s.db.AuthStore().GetUserByID(c.Request.Context(), req.UserID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if user == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "User not found"))
		return
	}

	credID := "e2e-cred-extra-" + uuid.NewV4().String()[:8]
	err = s.db.AuthStore().AddCredential(c.Request.Context(), db.AddCredentialInput{
		UserID:          req.UserID,
		CredentialID:    credID,
		DisplayName:     req.DisplayName,
		PublicKey:       `{}`,
		SignCount:       0,
		WrappedKeyEpoch: user.WrappedKeyEpoch,
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Send response
	c.JSON(http.StatusOK, e2eSeedCredentialResponse{
		OK:           true,
		CredentialID: credID,
	})
}
