package server

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

const (
	maxPairingHelloBodySize        = 32 << 10 // 32KB
	maxPairingDeviceStatusBodySize = 4 << 10  // 4KB
	maxPairingUserIDLength         = 128
)

// RouteV2PairingCreate is the handler for POST /v2/auth/pairing/create
func (s *Server) RouteV2PairingCreate(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse request
	var req protocolv2.PairingCreateRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	err = protocolv2.ValidatePairingServer(req.Server)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid server: %v", err))
		return
	}

	// Create the pairing
	p, err := s.pairingCreate(c, userID, req.Server)
	if err != nil {
		s.auditPairingFailure(c, db.AuditAuthPairingCreate, userID, db.AuditAuthMethodSession, "", "")
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Pairing session created",
		slog.String("userId", userID),
		slog.String("clientIp", c.ClientIP()),
	)

	c.JSON(http.StatusOK, protocolv2.PairingCreateResponse{
		SessionID: p.SessionID,
		ExpiresAt: p.ExpiresAt.Unix(),
	})
}

func (s *Server) pairingCreate(c *gin.Context, userID string, server string) (*actors.PairingSession, error) {
	ctx := c.Request.Context()

	// The session JWT's Ready claim is a snapshot from token mint time, so re-check the stored user
	user, err := s.db.AuthStore().GetUserByID(ctx, userID)
	if err != nil {
		return nil, err
	}
	if user == nil || user.Status != "active" || !user.Ready {
		return nil, NewResponseError(http.StatusForbidden, "User account is not active")
	}

	if computeAnchorFingerprint(user) == "" {
		return nil, NewResponseError(http.StatusConflict, "Account has no anchor key")
	}

	pending, err := s.actors.HasPendingAddCredentialChallenge(ctx, userID)
	if err != nil {
		return nil, NewResponseError(http.StatusInternalServerError, "Failed to check pending challenges")
	}
	if pending {
		return nil, NewResponseError(http.StatusConflict, "Cannot pair a device while a passkey registration is in progress")
	}

	sessionID, err := actors.NewPairingSessionID()
	if err != nil {
		return nil, err
	}

	// Replace any session the user still has open
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthPairingCreate,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		Metadata: jsonMetadata(map[string]any{
			"pairingSessionId": sessionID,
		}),
	})

	return s.actors.Pairing(userID).CreateAtEpoch(ctx, sessionID, server, user.WrappedKeyEpoch, protocolv2.PairingTTL, &audit)
}

// RouteV2PairingHello is the handler for POST /v2/auth/pairing/hello
// The new device calls it without a session
func (s *Server) RouteV2PairingHello(c *gin.Context) {
	var req protocolv2.PairingHelloRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if !isPairingUserID(req.UserID) || !isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid userId or sessionId"))
		return
	}

	// Check sizes and key encodings before loading the session
	keys, err := req.Hello.Validate()
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid hello: %v", err))
		return
	}

	pairing := s.actors.Pairing(req.UserID)
	p, err := pairing.Get(c.Request.Context(), req.SessionID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if p == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Pairing session not found"))
		return
	}

	// Attribute failures to the session's owner from here on
	err = s.pairingHello(c, pairing, p, &req.Hello, keys)
	if err != nil {
		s.auditPairingFailure(c, db.AuditAuthPairingHello, p.UserID, db.AuditAuthMethodNone, p.SessionID, req.Hello.CredentialID)
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Pairing hello received",
		slog.String("userId", p.UserID),
		slog.String("clientIp", c.ClientIP()),
	)

	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

func (s *Server) pairingHello(c *gin.Context, pairing actors.PairingClient, p *actors.PairingSession, hello *protocolv2.PairingHello, keys *protocolv2.ParsedDevicePublicKeys) error {
	ctx := c.Request.Context()

	if !p.IsOpen(time.Now()) || p.Status != protocolv2.PairingStatusCreated {
		return NewResponseError(http.StatusConflict, "Pairing session is not waiting for a device")
	}

	// Load the user, verify the hello, and check for a credential ID collision in one transaction
	_, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (struct{}, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, p.UserID)
		if rErr != nil {
			return struct{}{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return struct{}{}, NewResponseError(http.StatusConflict, "Pairing session is not waiting for a device")
		}

		// Rebuild the transcript from the server's own state, so the device's signatures prove it answered this session's payload
		anchorFingerprint := computeAnchorFingerprint(user)
		if anchorFingerprint == "" {
			return struct{}{}, NewResponseError(http.StatusConflict, "Account has no anchor key")
		}
		transcript := protocolv2.NewPairingTranscript(p.Server, p.UserID, p.SessionID, anchorFingerprint, hello)

		// Validate already checked the signature sizes
		// The signatures are checked before the collision, so only the device that answered the session learns whether its credential ID is taken
		sigEs384, _ := base64.RawURLEncoding.DecodeString(hello.SignatureEs384)
		sigMldsa87, _ := base64.RawURLEncoding.DecodeString(hello.SignatureMldsa87)
		rErr = protocolv2.VerifyPairingHelloSignatures(keys, &transcript, sigEs384, sigMldsa87)
		if rErr != nil {
			return struct{}{}, NewResponseErrorf(http.StatusBadRequest, "hello signature verification failed: %v", rErr)
		}

		// Catch a credential ID collision now rather than at completion
		existing, rErr := as.GetCredentialForUser(ctx, p.UserID, hello.CredentialID)
		if rErr != nil {
			return struct{}{}, rErr
		}
		if existing != nil {
			return struct{}{}, NewResponseError(http.StatusConflict, "Credential is already registered")
		}

		return struct{}{}, nil
	})
	if err != nil {
		return err
	}

	// The actor re-checks that the session awaits a hello in the same turn that stores it
	// Leave ActorUserID empty since the joining device is not authenticated yet
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthPairingHello,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodNone,
		TargetUserID: p.UserID,
		CredentialID: hello.CredentialID,
		Metadata: jsonMetadata(map[string]any{
			"pairingSessionId": p.SessionID,
		}),
	})

	_, err = pairing.Hello(ctx, p.SessionID, *hello, &audit)
	return pairingResponseError(err, "Pairing session is not waiting for a device")
}

// RouteV2PairingGet is the handler for GET /v2/auth/pairing/:id
// The existing client long-polls it with knownStatus=created until the device's hello arrives, then with knownStatus=nonce until the pairing completes
func (s *Server) RouteV2PairingGet(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	knownStatus, err := pairingKnownStatus(c.Query(protocolv2.PairingKnownStatusParam))
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	p, err := s.getOwnPairingSession(c, userID, c.Param("id"))
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	if knownStatus != "" {
		ttl := c.GetInt(contextKeySessionTTL)
		if ttl <= 0 {
			AbortWithErrorJSON(c, noSessionResponseError)
			return
		}
		waitCtx, waitCancel := context.WithTimeout(c.Request.Context(), time.Duration(ttl)*time.Second)
		p, err = s.actors.Pairing(userID).WaitForChangeSide(waitCtx, p.SessionID, knownStatus, actors.PairingPollInitiator)
		waitCancel()
		if errors.Is(err, actors.ErrPairingPollSuperseded) {
			AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "Pairing status poll superseded by a newer connection"))
			return
		} else if err != nil {
			AbortWithErrorJSON(c, err)
			return
		}
		if p == nil {
			AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Pairing session not found"))
			return
		}
	}

	c.JSON(http.StatusOK, protocolv2.PairingSessionResponse{
		SessionID:         p.SessionID,
		Status:            p.ReportedStatus(time.Now()),
		ExpiresAt:         p.ExpiresAt.Unix(),
		Hello:             p.Hello,
		CompletedRecordID: p.CompletedRecordID,
	})
}

// RouteV2PairingNonce is the handler for POST /v2/auth/pairing/nonce
// Only the new device, which has the payload secret, can verify the nonce MAC
// The server checks the anchor signatures over the nonce, and relays them to the device with the user's anchor public keys
func (s *Server) RouteV2PairingNonce(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	var req protocolv2.PairingNonceRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if !isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid sessionId"))
		return
	}
	if !isBase64URLOfSize(req.Nonce, protocolv2.PairingNonceSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid nonce"))
		return
	}
	if !isBase64URLOfSize(req.NonceMAC, protocolv2.PairingMACSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid nonceMac"))
		return
	}
	sigEs, sigMl, err := parseHybridSignatures(req.SignatureEs384, req.SignatureMldsa87)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseErrorf(http.StatusBadRequest, "invalid signature: %v", err))
		return
	}

	nonce, err := s.verifyPairingNonce(c, userID, &req, sigEs, sigMl)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	_, err = s.actors.Pairing(userID).Nonce(c.Request.Context(), req.SessionID, nonce)
	err = pairingResponseError(err, "Pairing session is not waiting for a nonce")
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

// verifyPairingNonce checks the anchor signatures over the nonce of the hello the session stores, and returns what the actor stores
// The device verifies the same signatures against the anchor it pinned, so this check only rejects a broken client early
func (s *Server) verifyPairingNonce(c *gin.Context, userID string, req *protocolv2.PairingNonceRequest, sigEs []byte, sigMl []byte) (actors.PairingNonce, error) {
	p, err := s.getOwnPairingSession(c, userID, req.SessionID)
	if err != nil {
		return actors.PairingNonce{}, err
	}

	// The actor re-checks the status, but the signatures can only be verified once there's a hello
	if p.Hello == nil {
		return actors.PairingNonce{}, NewResponseError(http.StatusConflict, "Pairing session is not waiting for a nonce")
	}

	user, err := s.db.AuthStore().GetUserByID(c.Request.Context(), userID)
	if err != nil {
		return actors.PairingNonce{}, err
	}
	if user == nil {
		return actors.PairingNonce{}, NewResponseError(http.StatusNotFound, "User not found")
	}

	anchorEs384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(user.AnchorEs384PublicKey, user.AnchorMldsa87PublicKey)
	if err != nil {
		return actors.PairingNonce{}, NewResponseErrorf(http.StatusInternalServerError, "stored anchor public key is invalid: %v", err)
	}

	payload := protocolv2.NewPairingNonceSignaturePayload(userID, req.SessionID, &protocolv2.PairingNoncePayload{
		HelloMAC: p.Hello.MAC,
		Nonce:    req.Nonce,
		V:        protocolv2.PairingVersion,
	})

	err = protocolv2.VerifyHybridPairingNonce(anchorEs384Pub, mldsa87PubBytes, &payload, sigEs, sigMl)
	if err != nil {
		return actors.PairingNonce{}, NewResponseErrorf(http.StatusBadRequest, "nonce signature verification failed: %v", err)
	}

	return actors.PairingNonce{
		Nonce:                  req.Nonce,
		NonceMAC:               req.NonceMAC,
		SignatureEs384:         req.SignatureEs384,
		SignatureMldsa87:       req.SignatureMldsa87,
		AnchorEs384PublicKey:   user.AnchorEs384PublicKey,
		AnchorMldsa87PublicKey: user.AnchorMldsa87PublicKey,
	}, nil
}

// RouteV2PairingDeviceStatus is the handler for POST /v2/auth/pairing/device-status
// The new device long-polls it, without a session, with knownStatus=hello until the nonce arrives, then with knownStatus=nonce until the pairing completes
func (s *Server) RouteV2PairingDeviceStatus(c *gin.Context) {
	var req protocolv2.PairingDeviceStatusRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if !isPairingUserID(req.UserID) || !isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid userId or sessionId"))
		return
	}
	knownStatus, err := pairingKnownStatus(req.KnownStatus)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	pairing := s.actors.Pairing(req.UserID)
	var p *actors.PairingSession
	if knownStatus != "" {
		p, err = pairing.WaitForChangeSide(c.Request.Context(), req.SessionID, knownStatus, actors.PairingPollDevice)
	} else {
		p, err = pairing.Get(c.Request.Context(), req.SessionID)
	}
	if errors.Is(err, actors.ErrPairingPollSuperseded) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusConflict, "Pairing status poll superseded by a newer connection"))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if p == nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "Pairing session not found"))
		return
	}

	c.JSON(http.StatusOK, protocolv2.PairingDeviceStatusResponse{
		Status:                 p.ReportedStatus(time.Now()),
		ExpiresAt:              p.ExpiresAt.Unix(),
		Nonce:                  p.Nonce,
		NonceMAC:               p.NonceMAC,
		NonceSignatureEs384:    p.NonceSignatureEs384,
		NonceSignatureMldsa87:  p.NonceSignatureMldsa87,
		AnchorEs384PublicKey:   p.AnchorEs384PublicKey,
		AnchorMldsa87PublicKey: p.AnchorMldsa87PublicKey,
	})
}

// RouteV2PairingComplete is the handler for POST /v2/auth/pairing/complete
func (s *Server) RouteV2PairingComplete(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	var req protocolv2.PairingCompleteRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	// Inherit the session credential's epoch, since the device's wrapper uses that credential's password
	sessionCredentialID := c.GetString(contextKeyCredentialID)
	if sessionCredentialID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	vals, err := parsePairingCompleteRequest(&req)
	if err != nil {
		var failSessionID string
		if isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
			failSessionID = req.SessionID
		}
		s.auditPairingFailure(c, db.AuditAuthPairingComplete, userID, db.AuditAuthMethodSession, failSessionID, "")
		AbortWithErrorJSON(c, err)
		return
	}
	vals.userID = userID
	vals.sessionCredentialID = sessionCredentialID

	res, err := s.pairingComplete(c, vals)
	if err != nil {
		var failCredID string
		if isDeviceCredentialID(vals.attestPayload.CredentialID) {
			failCredID = vals.attestPayload.CredentialID
		}
		s.auditPairingFailure(c, db.AuditAuthPairingComplete, userID, db.AuditAuthMethodSession, vals.req.SessionID, failCredID)
		AbortWithErrorJSON(c, err)
		return
	}

	logging.LogFromContext(c.Request.Context()).InfoContext(c.Request.Context(), "Device paired",
		slog.String("userId", userID),
		slog.String("clientIp", c.ClientIP()),
	)

	c.JSON(http.StatusOK, res)
}

type pairingCompleteVals struct {
	userID              string
	sessionCredentialID string
	req                 *protocolv2.PairingCompleteRequest
	displayName         string
	attestPayload       protocolv2.AttestationPayloadV2
	attestSigEs         []byte
	attestSigMl         []byte
}

// parsePairingCompleteRequest validates the parts of the request that don't need the database or the session
func parsePairingCompleteRequest(req *protocolv2.PairingCompleteRequest) (pairingCompleteVals, error) {
	if !isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
		return pairingCompleteVals{}, NewResponseError(http.StatusBadRequest, "Invalid sessionId")
	}

	displayName := strings.TrimSpace(req.DisplayName)
	if len(displayName) > protocolv2.MaxDeviceNameLength {
		return pairingCompleteVals{}, NewResponseError(http.StatusBadRequest, "displayName is too long")
	}
	err := validateUserDisplayName(displayName)
	if err != nil {
		return pairingCompleteVals{}, err
	}

	// The device unwraps the primary key with its device keys, so the wrapper must be a device envelope
	_, err = parseDeviceWrappedPrimaryKey(req.WrappedPrimaryKey)
	if err != nil {
		return pairingCompleteVals{}, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedPrimaryKey: %v", err)
	}

	err = validateWrappedAnchorEnvelope(req.WrappedAnchorKey)
	if err != nil {
		return pairingCompleteVals{}, NewResponseErrorf(http.StatusBadRequest, "invalid wrappedAnchorKey: %v", err)
	}

	attestPayload, err := protocolv2.ParseAttestationPayloadV2(req.AttestationPayload)
	if err != nil {
		return pairingCompleteVals{}, NewResponseErrorf(http.StatusBadRequest, "invalid attestationPayload: %v", err)
	}
	attestSigEs, attestSigMl, err := parseHybridSignatures(req.AttestationSignatureEs384, req.AttestationSignatureMldsa87)
	if err != nil {
		return pairingCompleteVals{}, NewResponseErrorf(http.StatusBadRequest, "invalid attestationSignature: %v", err)
	}

	return pairingCompleteVals{
		req:           req,
		displayName:   displayName,
		attestPayload: attestPayload,
		attestSigEs:   attestSigEs,
		attestSigMl:   attestSigMl,
	}, nil
}

func (s *Server) pairingComplete(c *gin.Context, vals pairingCompleteVals) (protocolv2.PairingCompleteResponse, error) {
	ctx := c.Request.Context()
	now := time.Now()

	p, err := s.getOwnPairingSession(c, vals.userID, vals.req.SessionID)
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, err
	}
	if !p.IsOpen(now) || p.Status != protocolv2.PairingStatusNonce || p.Hello == nil {
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusConflict, "Pairing session is not ready to complete")
	}
	hello := p.Hello

	// The session JWT's Ready claim is a snapshot from token mint time, so re-check the stored user
	type pairingCompleteState struct {
		user             *db.User
		sourceCredential *db.AuthCredentialRecord
	}
	state, err := db.ExecuteInTransaction(ctx, s.db, 20*time.Second, func(ctx context.Context, tx *db.DbTx) (pairingCompleteState, error) {
		as := tx.AuthStore()

		user, rErr := as.GetUserByID(ctx, vals.userID)
		if rErr != nil {
			return pairingCompleteState{}, rErr
		}
		if user == nil || user.Status != "active" || !user.Ready {
			return pairingCompleteState{}, NewResponseError(http.StatusForbidden, "User account is not active")
		}

		sourceCredential, rErr := as.GetCredentialByCredentialID(ctx, vals.sessionCredentialID, vals.userID)
		if rErr != nil {
			return pairingCompleteState{}, rErr
		}
		if sourceCredential == nil {
			return pairingCompleteState{}, NewResponseError(http.StatusForbidden, "The credential you signed in with was deleted: sign in again to pair a device")
		}

		return pairingCompleteState{user: user, sourceCredential: sourceCredential}, nil
	})
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, err
	}

	user := state.user
	sourceCredential := state.sourceCredential

	// The anchor signature is what binds the device to the user's identity root
	anchorEs384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(user.AnchorEs384PublicKey, user.AnchorMldsa87PublicKey)
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, NewResponseErrorf(http.StatusInternalServerError, "stored anchor public key is invalid: %v", err)
	}
	err = protocolv2.VerifyHybridAttestationV2(anchorEs384Pub, mldsa87PubBytes, &vals.attestPayload, vals.attestSigEs, vals.attestSigMl)
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, NewResponseErrorf(http.StatusBadRequest, "attestation signature verification failed: %v", err)
	}

	// Compare every signed field against server-side values
	err = vals.attestPayload.ValidateCreatedAt(now, attestationCreatedAtSkew)
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, NewResponseErrorf(http.StatusBadRequest, "attestationPayload %v", err)
	}
	switch {
	case vals.attestPayload.UserID != vals.userID:
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusBadRequest, "attestationPayload userId does not match session")
	case vals.attestPayload.CredentialType != protocolv2.CredentialTypeDevice:
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusBadRequest, "attestationPayload credentialType must be device")
	case vals.attestPayload.CredentialID != hello.CredentialID:
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusBadRequest, "attestationPayload credentialId does not match the device")
	case vals.attestPayload.CredentialPublicKeyHash != hello.PublicKeys.Hash():
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusBadRequest, "attestationPayload credentialPublicKeyHash does not match the device")
	case vals.attestPayload.WrappedKeyEpoch != sourceCredential.WrappedKeyEpoch:
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusBadRequest, "attestationPayload wrappedKeyEpoch does not match the epoch of the credential you signed in with")
	}

	displayName := vals.displayName
	if displayName == "" {
		displayName = hello.DeviceName
	}
	publicKeyJSON, err := json.Marshal(hello.PublicKeys)
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, err
	}

	// The actor adds the credential and closes the session in one turn
	// The insert fails if the epoch is newer than the user's, and password changes are refused while the session is open
	// Derive a deterministic UUID from the random 128-bit session ID so retries after an actor-state failure finalize idempotently
	recordID := pairingCredentialRecordID(p.SessionID)
	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthPairingComplete,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  vals.userID,
		TargetUserID: vals.userID,
		CredentialID: hello.CredentialID,
		Metadata: jsonMetadata(map[string]any{
			"pairingSessionId": p.SessionID,
		}),
	})
	completed, err := s.actors.Pairing(vals.userID).CompleteFromCredential(ctx, p.SessionID, vals.sessionCredentialID, db.AddCredentialInput{
		ID:                          recordID,
		UserID:                      vals.userID,
		CredentialID:                hello.CredentialID,
		DisplayName:                 displayName,
		CredentialType:              protocolv2.CredentialTypeDevice,
		PublicKey:                   string(publicKeyJSON),
		WrappedPrimaryKey:           vals.req.WrappedPrimaryKey,
		WrappedAnchorKey:            vals.req.WrappedAnchorKey,
		AttestationPayload:          vals.req.AttestationPayload,
		AttestationSignatureEs384:   vals.req.AttestationSignatureEs384,
		AttestationSignatureMldsa87: vals.req.AttestationSignatureMldsa87,
		WrappedKeyEpoch:             sourceCredential.WrappedKeyEpoch,
	}, &audit)
	switch {
	case errors.Is(err, actors.ErrPairingSourceCredentialDeleted):
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusForbidden, "The credential you signed in with was deleted: sign in again to pair a device")
	case errors.Is(err, db.ErrCredentialAlreadyExists):
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusConflict, "Credential is already registered")
	case errors.Is(err, db.ErrWrappedKeyEpochChanged):
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusConflict, "The password changed while the device was being paired")
	case errors.Is(err, db.ErrUserNotFound):
		return protocolv2.PairingCompleteResponse{}, NewResponseError(http.StatusForbidden, "User account is not active")
	}
	err = pairingResponseError(err, "Pairing session is not ready to complete")
	if err != nil {
		return protocolv2.PairingCompleteResponse{}, err
	}
	if completed != nil && completed.CompletedRecordID != "" {
		recordID = completed.CompletedRecordID
	}

	return protocolv2.PairingCompleteResponse{
		ID:           recordID,
		CredentialID: hello.CredentialID,
	}, nil
}

// RouteV2PairingCancel is the handler for POST /v2/auth/pairing/cancel
func (s *Server) RouteV2PairingCancel(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	var req protocolv2.PairingCancelRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}
	if !isBase64URLOfSize(req.SessionID, protocolv2.PairingSessionIDSize) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid sessionId"))
		return
	}

	audit := s.auditInputFromContext(c, auditFields{
		EventType:    db.AuditAuthPairingCancel,
		Outcome:      db.AuditOutcomeSuccess,
		AuthMethod:   db.AuditAuthMethodSession,
		ActorUserID:  userID,
		TargetUserID: userID,
		Metadata: jsonMetadata(map[string]any{
			"pairingSessionId": req.SessionID,
		}),
	})
	_, err = s.actors.Pairing(userID).Cancel(c.Request.Context(), req.SessionID, &audit)
	err = pairingResponseError(err, "Pairing session has already ended")
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, v2AuthOKResponse{
		OK: true,
	})
}

// pairingKnownStatus validates the optional known status that turns a status request into a long-poll
func pairingKnownStatus(status string) (string, error) {
	if status != "" && !protocolv2.IsValidPairingStatus(status) {
		return "", NewResponseError(http.StatusBadRequest, "Invalid knownStatus")
	}

	return status, nil
}

// getOwnPairingSession loads the signed-in user's pairing session with the given ID
// Another user's session ID is not found, since only the signed-in user's actor is queried
func (s *Server) getOwnPairingSession(c *gin.Context, userID string, sessionID string) (*actors.PairingSession, error) {
	if !isBase64URLOfSize(sessionID, protocolv2.PairingSessionIDSize) {
		return nil, NewResponseError(http.StatusBadRequest, "Invalid session ID")
	}

	p, err := s.actors.Pairing(userID).Get(c.Request.Context(), sessionID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return nil, NewResponseError(http.StatusNotFound, "Pairing session not found")
	}

	return p, nil
}

// pairingResponseError maps pairing actor errors to responses, using stateMsg for ErrPairingSessionState
func pairingResponseError(err error, stateMsg string) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, actors.ErrPairingSessionNotFound):
		return NewResponseError(http.StatusNotFound, "Pairing session not found")
	case errors.Is(err, actors.ErrPairingSessionState):
		return NewResponseError(http.StatusConflict, stateMsg)
	default:
		return err
	}
}

// auditPairingFailure records a failed pairing step
func (s *Server) auditPairingFailure(c *gin.Context, eventType db.EventType, userID string, authMethod db.AuditAuthMethod, sessionID string, credentialID string) {
	fields := auditFields{
		EventType:    eventType,
		Outcome:      db.AuditOutcomeFailure,
		AuthMethod:   authMethod,
		TargetUserID: userID,
		CredentialID: credentialID,
	}
	if authMethod != db.AuditAuthMethodNone {
		fields.ActorUserID = userID
	}
	if sessionID != "" {
		fields.Metadata = jsonMetadata(map[string]any{
			"pairingSessionId": sessionID,
		})
	}
	s.auditEvent(c, fields)
}

// isPairingUserID reports whether id can be the user ID of a pairing session
func isPairingUserID(id string) bool {
	return id != "" && len(id) <= maxPairingUserIDLength && !strings.ContainsRune(id, '/')
}

// pairingCredentialRecordID derives a v4-shaped record UUID from the 128-bit random pairing session ID
func pairingCredentialRecordID(sessionID string) string {
	sum := sha256.Sum256([]byte("revaulter/v2/pairing-record:" + sessionID))
	sum[6] = (sum[6] & 0x0f) | 0x40
	sum[8] = (sum[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[0:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

// isBase64URLOfSize reports whether value is the canonical unpadded base64url encoding of exactly size bytes
func isBase64URLOfSize(value string, size int) bool {
	b, err := utils.DecodeBase64URLCanonical(value)
	return err == nil && len(b) == size
}
