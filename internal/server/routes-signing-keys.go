package server

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// signingKeyPublicationCreatedAtSkew bounds how far a signed publication payload's `createdAt` may drift from server now
// The skew check runs at write time only, so once a row is stored as proven, later publish/unpublish toggles do not re-evaluate this window
const signingKeyPublicationCreatedAtSkew = 2 * time.Minute

// v2SigningKeyPublicationProof holds the signatures required to publish a signing key
// Anchor signatures bind the key to the user, and PossessionSignature proves control of the signing private key
type v2SigningKeyPublicationProof struct {
	PublicationPayload          string `json:"publicationPayload,omitempty"`
	PublicationSignatureEs384   string `json:"publicationSignatureEs384,omitempty"`
	PublicationSignatureMldsa87 string `json:"publicationSignatureMldsa87,omitempty"`
	PossessionSignature         string `json:"possessionSignature,omitempty"`
}

// HasProof reports whether the request carries all three anchor-signed publication proof fields
// PossessionSignature is checked in verifySigningKeyPublicationProof so omitting it fails validation rather than skipping proof checks
func (p *v2SigningKeyPublicationProof) HasProof() bool {
	return p.PublicationPayload != "" && p.PublicationSignatureEs384 != "" && p.PublicationSignatureMldsa87 != ""
}

type v2SigningKeyCreateRequest struct {
	v2SigningKeyPublicationProof

	Algorithm string          `json:"algorithm"`
	KeyLabel  string          `json:"keyLabel"`
	JWK       json.RawMessage `json:"jwk"`
	PEM       string          `json:"pem"`
	Published bool            `json:"published"`
}

func (req *v2SigningKeyCreateRequest) Validate() (validatedSigningKey, error) {
	if req.Algorithm == "" {
		return validatedSigningKey{}, errors.New("missing algorithm")
	}

	canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(req.Algorithm)
	if !ok {
		return validatedSigningKey{}, fmt.Errorf("unsupported signing algorithm %q", req.Algorithm)
	}
	req.Algorithm = canonicalAlg

	if req.KeyLabel == "" {
		return validatedSigningKey{}, errors.New("missing keyLabel")
	}

	// Normalize to the canonical (lowercase, restricted-charset) form so the row matches whatever the encrypt/decrypt/sign flow registered for the same label
	canonicalKeyLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(req.KeyLabel)
	if !ok {
		return validatedSigningKey{}, fmt.Errorf("keyLabel must be 1-%d bytes and contain only [A-Za-z0-9_.+-]", protocolv2.MaxKeyLabelLength)
	}
	req.KeyLabel = canonicalKeyLabel

	return validateSigningJWKAndPEM(req.Algorithm, req.JWK, req.PEM)
}

type v2SigningKeyItemResponse struct {
	ID                 string    `json:"id"`
	Algorithm          string    `json:"algorithm"`
	KeyLabel           string    `json:"keyLabel"`
	Published          bool      `json:"published"`
	HasProof           bool      `json:"hasProof"`
	PossessionVerified bool      `json:"possessionVerified"`
	CreatedAt          time.Time `json:"createdAt"`
	UpdatedAt          time.Time `json:"updatedAt"`
}

func newSigningKeyItemResponse(rec *db.PublishedSigningKey) v2SigningKeyItemResponse {
	return v2SigningKeyItemResponse{
		ID:                 rec.ID,
		Algorithm:          rec.Algorithm,
		KeyLabel:           rec.KeyLabel,
		Published:          rec.Published,
		HasProof:           rec.HasPublicationProof(),
		PossessionVerified: rec.HasVerifiedPossessionProof(),
		CreatedAt:          rec.CreatedAt,
		UpdatedAt:          rec.UpdatedAt,
	}
}

type v2SigningKeySetPublishedRequest struct {
	v2SigningKeyPublicationProof

	Published bool `json:"published"`
}

type v2SigningKeyDeleteResponse struct {
	Deleted bool `json:"deleted"`
}

type v2SigningKeyDetailResponse struct {
	ID                          string          `json:"id"`
	Algorithm                   string          `json:"algorithm"`
	KeyLabel                    string          `json:"keyLabel"`
	Published                   bool            `json:"published"`
	HasProof                    bool            `json:"hasProof"`
	PossessionVerified          bool            `json:"possessionVerified"`
	CreatedAt                   time.Time       `json:"createdAt"`
	UpdatedAt                   time.Time       `json:"updatedAt"`
	JWK                         json.RawMessage `json:"jwk"`
	PEM                         string          `json:"pem"`
	PublicationPayload          string          `json:"publicationPayload,omitempty"`
	PublicationSignatureEs384   string          `json:"publicationSignatureEs384,omitempty"`
	PublicationSignatureMldsa87 string          `json:"publicationSignatureMldsa87,omitempty"`
}

type v2SigningKeyPublicResponse struct {
	ID        string          `json:"id"`
	Algorithm string          `json:"algorithm"`
	KeyLabel  string          `json:"keyLabel"`
	CreatedAt time.Time       `json:"createdAt"`
	JWK       json.RawMessage `json:"jwk"`

	// Anchor-signed publication proof and the user's anchor public keys
	// External clients (and the Revaulter CLI) verify the binding by checking that both signatures cover CanonicalSigningKeyPublicationMessage(payload) under these pubkeys
	PublicationPayload          string `json:"publicationPayload"`
	PublicationSignatureEs384   string `json:"publicationSignatureEs384"`
	PublicationSignatureMldsa87 string `json:"publicationSignatureMldsa87"`
	AnchorEs384PublicKey        string `json:"anchorEs384PublicKey"`
	AnchorMldsa87PublicKey      string `json:"anchorMldsa87PublicKey"`
}

// RouteV2APISigningKeyList lists the current user's signing keys
// Only metadata is returned; JWK and PEM are omitted to keep the list lean
func (s *Server) RouteV2APISigningKeyList(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	sks := s.db.SigningKeyStore()
	items, err := sks.ListForUser(c.Request.Context(), userID)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	if items == nil {
		items = []db.PublishedSigningKeyListItem{}
	}

	c.JSON(http.StatusOK, items)
}

// RouteV2APISigningKeyCreate stores a new signing key for the authenticated user
// The client submits JWK and PEM — the server validates them and checks that the JWK thumbprint matches the PEM public point
// A publication proof is required when Published=true and optional otherwise; if a proof is present it is verified against the request material before the row is written
// If a row already exists for `(user, algorithm, keyLabel)`, the user already stored this key, or another user already published it, the request is rejected with 409
func (s *Server) RouteV2APISigningKeyCreate(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Parse and validate the body
	var req v2SigningKeyCreateRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	key, err := req.Validate()
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, err.Error()))
		return
	}

	// Publishing requires a proof; storing as unpublished may include one to lock the slot for later promotion without re-signing
	if req.Published && !req.HasProof() {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "publication proof is required when published is true"))
		return
	}

	// Needs a transaction
	rec, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.PublishedSigningKey, error) {
		// If a proof was supplied, verify it against the authenticated user before any database write
		// Verification covers signatures, proof of possession, payload version, time, epoch, and field bindings
		if req.HasProof() {
			rErr := s.verifySigningKeyPublicationProof(ctx, tx.AuthStore(), userID, req.Algorithm, req.KeyLabel, key.ID, key.JWK, &req.v2SigningKeyPublicationProof)
			if rErr != nil {
				return nil, NewResponseErrorf(http.StatusBadRequest, "publication proof rejected: %v", rErr)
			}
		}

		if req.Published {
			rErr := ensureSigningKeyNotPublishedByAnotherUser(ctx, tx.SigningKeyStore(), userID, key.ID)
			if rErr != nil {
				return nil, rErr
			}
		}

		rRec, rErr := tx.SigningKeyStore().Create(ctx, db.InsertSigningKeyInput{
			ID:                          key.ID,
			UserID:                      userID,
			Algorithm:                   req.Algorithm,
			KeyLabel:                    req.KeyLabel,
			JWK:                         string(key.JWK),
			PEM:                         key.PEM,
			Published:                   req.Published,
			PublicationPayload:          req.PublicationPayload,
			PublicationSignatureEs384:   req.PublicationSignatureEs384,
			PublicationSignatureMldsa87: req.PublicationSignatureMldsa87,
			PossessionVerified:          req.HasProof(),
		})
		if errors.Is(rErr, db.ErrSigningKeyAlreadyExists) {
			// Conflict on (user, algorithm, keyLabel) or on (user, id)
			return nil, NewResponseError(http.StatusConflict, rErr.Error())
		} else if rErr != nil {
			return nil, rErr
		}

		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditSigningKeyCreate,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			SigningKeyID: rRec.ID,
			Metadata: jsonMetadata(map[string]any{
				"algorithm": rRec.Algorithm,
				"keyLabel":  rRec.KeyLabel,
				"published": rRec.Published,
				"hasProof":  rRec.HasPublicationProof(),
			}),
		})
		if rErr != nil {
			return nil, rErr
		}

		return rRec, nil
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Respond
	c.JSON(http.StatusCreated, newSigningKeyItemResponse(rec))
}

// RouteV2APISigningKeyUpdate flips the published flag on an existing signing key owned by the session user
// When published=true is requested:
//   - if the row already has a stored proof with verified possession, the flag is flipped without requiring a fresh proof
//   - otherwise, a fresh proof is required in the request and verified against the row's material before publishing
//
// Returns a 404 when the id doesn't match a row belonging to the authenticated user
func (s *Server) RouteV2APISigningKeyUpdate(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Get the key ID from the URL
	id := c.Param("id")
	if id == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "missing id"))
		return
	}

	// Parse the request body
	var req v2SigningKeySetPublishedRequest
	err := c.ShouldBindJSON(&req)
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "Invalid request body"))
		return
	}

	// Run verification + update inside a single transaction
	rec, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.PublishedSigningKey, error) {
		sks := tx.SigningKeyStore()

		existing, rErr := sks.GetForUser(ctx, userID, id)
		if rErr != nil {
			return nil, rErr
		}
		if existing == nil {
			return nil, NewResponseError(http.StatusNotFound, "not found")
		}

		// Decide whether a proof needs to be applied
		// If the request carries a proof it is always verified, regardless of req.Published
		if req.HasProof() {
			rErr = s.verifySigningKeyPublicationProof(ctx, tx.AuthStore(), userID, existing.Algorithm, existing.KeyLabel, existing.ID, []byte(existing.JWK), &req.v2SigningKeyPublicationProof)
			if rErr != nil {
				return nil, NewResponseErrorf(http.StatusBadRequest, "publication proof rejected: %v", rErr)
			}

			_, rErr = sks.StorePublicationProof(ctx, userID, id, req.PublicationPayload, req.PublicationSignatureEs384, req.PublicationSignatureMldsa87)
			if rErr != nil {
				return nil, rErr
			}
		} else if req.Published && !existing.HasVerifiedPossessionProof() {
			// Publishing without a fresh proof requires a stored proof with verified possession
			return nil, NewResponseError(http.StatusBadRequest, "publication proof is required to publish this key")
		}

		if req.Published {
			rErr = ensureSigningKeyNotPublishedByAnotherUser(ctx, sks, userID, id)
			if rErr != nil {
				return nil, rErr
			}
		}

		updated, rErr := sks.SetPublished(ctx, userID, id, req.Published)
		if rErr != nil {
			return nil, rErr
		}

		auditEventType := db.AuditSigningKeyUnpublish
		if req.Published {
			auditEventType = db.AuditSigningKeyPublish
		}
		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    auditEventType,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			SigningKeyID: updated.ID,
			Metadata: jsonMetadata(map[string]any{
				"algorithm": updated.Algorithm,
				"keyLabel":  updated.KeyLabel,
				"published": updated.Published,
			}),
		})
		if rErr != nil {
			return nil, rErr
		}

		return updated, nil
	})
	if errors.Is(err, db.ErrSigningKeyNotFound) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	c.JSON(http.StatusOK, newSigningKeyItemResponse(rec))
}

// RouteV2APISigningKeyGet returns a signing key owned by the session user, including the stored JWK, PEM, and publication proof (if any)
// Returns 404 when the id doesn't match a row belonging to the authenticated user, so a guessed id can't probe another user's keys
func (s *Server) RouteV2APISigningKeyGet(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Get the key ID from the URL
	id := c.Param("id")
	if id == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "missing id"))
		return
	}

	// Query the database
	sks := s.db.SigningKeyStore()
	rec, err := sks.GetForUser(c.Request.Context(), userID, id)
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}
	if rec == nil {
		// GetForUser returns nil if the key exists but doesn't belong to the current user
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
		return
	}

	// Respond
	c.JSON(http.StatusOK, v2SigningKeyDetailResponse{
		ID:                          rec.ID,
		Algorithm:                   rec.Algorithm,
		KeyLabel:                    rec.KeyLabel,
		Published:                   rec.Published,
		HasProof:                    rec.HasPublicationProof(),
		PossessionVerified:          rec.HasVerifiedPossessionProof(),
		CreatedAt:                   rec.CreatedAt,
		UpdatedAt:                   rec.UpdatedAt,
		JWK:                         json.RawMessage(rec.JWK),
		PEM:                         rec.PEM,
		PublicationPayload:          rec.PublicationPayload,
		PublicationSignatureEs384:   rec.PublicationSignatureEs384,
		PublicationSignatureMldsa87: rec.PublicationSignatureMldsa87,
	})
}

// RouteV2APISigningKeyDelete deletes a signing key row owned by the session user
// Returns a 404 when the id doesn't match a row belonging to the authenticated user
func (s *Server) RouteV2APISigningKeyDelete(c *gin.Context) {
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, noSessionResponseError)
		return
	}

	// Get the key ID from the URL
	id := c.Param("id")
	if id == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "missing id"))
		return
	}

	// Delete the row and write the audit row in the same transaction
	_, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.PublishedSigningKey, error) {
		// Returns the deleted row
		deleted, rErr := tx.SigningKeyStore().Delete(ctx, userID, id)
		if rErr != nil {
			return nil, rErr
		}

		// Store the audit log event
		rErr = s.auditEventTx(c, tx, auditFields{
			EventType:    db.AuditSigningKeyDelete,
			Outcome:      db.AuditOutcomeSuccess,
			AuthMethod:   db.AuditAuthMethodSession,
			ActorUserID:  userID,
			SigningKeyID: deleted.ID,
			Metadata: jsonMetadata(map[string]any{
				"algorithm": deleted.Algorithm,
				"keyLabel":  deleted.KeyLabel,
				"published": deleted.Published,
			}),
		})
		if rErr != nil {
			return nil, rErr
		}

		return deleted, nil
	})
	if errors.Is(err, db.ErrSigningKeyNotFound) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Respond
	c.JSON(http.StatusOK, v2SigningKeyDeleteResponse{
		Deleted: true,
	})
}

// RouteV2SigningKeyPublic serves a published signing key in the format requested by the path extension:
// - .jwk and .json return the stored JWK plus the anchor-signed publication proof and the user's anchor public keys
// - .pem and .pub return the PEM
// The endpoint is unauthenticated and rate-limited; unknown IDs and formats return 404
// A row only surfaces here when published=true AND a publication proof is stored, so unproven candidates and auto-stored rows stay hidden
func (s *Server) RouteV2SigningKeyPublic(c *gin.Context) {
	// Add a Content Security Policy that prevents running scripts
	// Anyone can publish a key, and the response comes from the app's origin, so browsers must never run it as a page
	c.Header("Content-Security-Policy", "default-src 'none'; sandbox")

	// Get the key ID and requested format (PEM or JWK) by looking at the last path of the URL
	filename := c.Param("filename")
	dot := strings.LastIndexByte(filename, '.')
	if dot <= 0 || dot == len(filename)-1 {
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
		return
	}
	id := filename[:dot]
	ext := filename[dot+1:]

	var wantPEM bool
	switch ext {
	case "jwk", "json":
		wantPEM = false
	case "pem", "pub":
		wantPEM = true
	default:
		AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
		return
	}

	// Override the cache-control as this route is cacheable
	c.Header("Cache-Control", "public, max-age=600")

	// If we want a PEM, we can choose a shorter path
	if wantPEM {
		rec, err := s.db.SigningKeyStore().GetPublishedByID(c.Request.Context(), id)
		if err != nil {
			AbortWithErrorJSON(c, err)
			return
		}
		if rec == nil {
			// Either one of: key doesn't exist, is not published, or has no stored publication proof
			AbortWithErrorJSON(c, NewResponseError(http.StatusNotFound, "not found"))
			return
		}
		c.Header("Content-Type", "application/x-pem-file")
		c.String(http.StatusOK, rec.PEM)
		return
	}

	// We need to use a transaction to read the the key and the attestation in a consistent way
	type publicData struct {
		rec   *db.PublishedSigningKey
		owner *db.User
	}
	data, err := db.ExecuteInTransaction(c.Request.Context(), s.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (publicData, error) {
		rec, rErr := tx.SigningKeyStore().GetPublishedByID(ctx, id)
		if rErr != nil {
			return publicData{}, rErr
		}
		if rec == nil {
			// Either one of: key doesn't exist, is not published, or has no stored publication proof
			return publicData{}, NewResponseError(http.StatusNotFound, "not found")
		}

		owner, rErr := tx.AuthStore().GetUserByID(ctx, rec.UserID)
		if rErr != nil {
			return publicData{}, rErr
		}
		if owner == nil {
			// Should never happen because the row has an ON DELETE CASCADE
			return publicData{}, NewResponseError(http.StatusNotFound, "not found")
		}

		return publicData{
			rec:   rec,
			owner: owner,
		}, nil
	})
	if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Respond with JWK + proof + anchor pubkeys
	c.JSON(http.StatusOK, v2SigningKeyPublicResponse{
		ID:                          data.rec.ID,
		Algorithm:                   data.rec.Algorithm,
		KeyLabel:                    data.rec.KeyLabel,
		CreatedAt:                   data.rec.CreatedAt,
		JWK:                         json.RawMessage(data.rec.JWK),
		PublicationPayload:          data.rec.PublicationPayload,
		PublicationSignatureEs384:   data.rec.PublicationSignatureEs384,
		PublicationSignatureMldsa87: data.rec.PublicationSignatureMldsa87,
		AnchorEs384PublicKey:        data.owner.AnchorEs384PublicKey,
		AnchorMldsa87PublicKey:      data.owner.AnchorMldsa87PublicKey,
	})
}

// ensureSigningKeyNotPublishedByAnotherUser returns HTTP 409 if another user already published keyID
// Proof of possession prevents this for new keys, so this only triggers for legacy rows published without PoP
func ensureSigningKeyNotPublishedByAnotherUser(ctx context.Context, sks *db.SigningKeyStore, userID, keyID string) error {
	taken, err := sks.IsPublishedByAnotherUser(ctx, userID, keyID)
	if err != nil {
		return err
	}
	if taken {
		return NewResponseError(http.StatusConflict, "this signing key is already published by another user")
	}

	return nil
}

// verifySigningKeyPublicationProof parses the canonical body, runs the hybrid signature check and the proof of possession, and cross-checks every signed field against server-derived state
// The check is run only at write time (insert or proof-attach); once a row is stored as proven, subsequent SetPublished toggles do not re-evaluate the proof
// `as` is the AuthStore the user lookup runs against; pass `s.db.AuthStore()` outside a transaction or `tx.AuthStore()` inside one to avoid double-locking sqlite
// `jwk` is the signing key being published, whose thumbprint is keyID
func (s *Server) verifySigningKeyPublicationProof(ctx context.Context, as *db.AuthStore, userID, algorithm, keyLabel, keyID string, jwk []byte, proof *v2SigningKeyPublicationProof) error {
	if !proof.HasProof() {
		return errors.New("publicationPayload, publicationSignatureEs384, and publicationSignatureMldsa87 are all required")
	}

	if proof.PossessionSignature == "" {
		return errors.New("possessionSignature is required")
	}

	payload, err := protocolv2.ParseSigningKeyPublicationPayload(proof.PublicationPayload)
	if err != nil {
		return fmt.Errorf("invalid canonical body: %w", err)
	}

	// Bind the payload to server-derived expected values
	if payload.V != protocolv2.SigningKeyPublicationVersion {
		return fmt.Errorf("unsupported v %d", payload.V)
	}
	if payload.UserID != userID {
		return errors.New("userId does not match session")
	}
	if payload.Algorithm != algorithm {
		return errors.New("algorithm does not match")
	}
	if payload.KeyLabel != keyLabel {
		return errors.New("keyLabel does not match")
	}
	if payload.KeyID != keyID {
		return errors.New("keyId does not match")
	}

	// Pin the signed createdAt to a ±2 minute window of server now so an old captured proof cannot be replayed
	err = payload.ValidateCreatedAt(time.Now(), signingKeyPublicationCreatedAtSkew)
	if err != nil {
		return err
	}

	// Look up the user's anchor public keys + current epoch
	owner, err := as.GetUserByID(ctx, userID)
	if err != nil {
		return err
	}
	if owner == nil {
		return errors.New("user not found")
	}
	if payload.WrappedKeyEpoch != owner.WrappedKeyEpoch {
		return fmt.Errorf("wrappedKeyEpoch %d does not match current user epoch %d", payload.WrappedKeyEpoch, owner.WrappedKeyEpoch)
	}

	// Parse the anchor public keys
	es384Pub, mldsa87PubBytes, err := parseAnchorPubkeys(owner.AnchorEs384PublicKey, owner.AnchorMldsa87PublicKey)
	if err != nil {
		return fmt.Errorf("stored anchor public key is invalid: %w", err)
	}

	// Parse the signatures
	sigEs, sigMl, err := parseHybridSignatures(proof.PublicationSignatureEs384, proof.PublicationSignatureMldsa87)
	if err != nil {
		return fmt.Errorf("invalid signature: %w", err)
	}

	// Verify the signatures
	err = protocolv2.VerifyHybridSigningKeyPublication(es384Pub, mldsa87PubBytes, &payload, sigEs, sigMl)
	if err != nil {
		return fmt.Errorf("signature verification failed: %w", err)
	}

	// Verify proof of possession with the signing key
	sigSize, err := protocolv2.SigningSignatureSize(algorithm)
	if err != nil {
		return err
	}
	sigPossession, err := protocolv2.DecodeBase64Signature(proof.PossessionSignature, sigSize)
	if err != nil {
		return fmt.Errorf("invalid possessionSignature: %w", err)
	}

	err = protocolv2.VerifySigningKeyPossession(algorithm, jwk, &payload, sigPossession)
	if err != nil {
		return fmt.Errorf("proof of possession failed: %w", err)
	}

	return nil
}

// validatedSigningKey is a signing public key checked by validateSigningJWKAndPEM, with both of its encodings in canonical form
type validatedSigningKey struct {
	// ID is the RFC 7638 JWK thumbprint, used as the canonical key ID
	ID string
	// JWK is the canonical re-serialization of the JWK
	JWK []byte
	// PEM is the public key re-encoded from the parsed key, so nothing the client sent besides the key is stored or served
	PEM string
}

// validateSigningJWKAndPEM parses the JWK and PEM representations of a signing public key, checks that they refer to the same key material, and returns the key with its ID and canonical encodings
func validateSigningJWKAndPEM(algorithm string, jwkBytes json.RawMessage, pemStr string) (validatedSigningKey, error) {
	if len(jwkBytes) == 0 {
		return validatedSigningKey{}, errors.New("missing jwk")
	}
	if pemStr == "" {
		return validatedSigningKey{}, errors.New("missing pem")
	}

	var (
		thumbprint func() (string, error)
		jwkValue   any
		pub        any
	)
	switch algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512:
		jwk, err := protocolv2.ParseECSigningJWK(jwkBytes, algorithm)
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Parse the key as PEM
		pemRaw, err := protocolv2.ParseECSigningPEM([]byte(pemStr), algorithm)
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid pem: %w", err)
		}

		// Check that the JWK represents a valid on-curve ECDSA public key
		jwkPub, err := jwk.ToECDSAPublicKey()
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}
		jwkRaw, err := jwkPub.Bytes()
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Ensure the two keys are equal
		if !bytes.Equal(jwkRaw, pemRaw) {
			return validatedSigningKey{}, errors.New("jwk and pem do not match")
		}

		thumbprint = jwk.Thumbprint
		jwkValue = jwk
		pub = jwkPub

	case protocolv2.SigningAlgEd25519, protocolv2.SigningAlgEd25519ph:
		// Parse the key as JWK
		jwk, err := protocolv2.ParseEd25519SigningJWK(jwkBytes)
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Parse the key as PEM
		pemRaw, err := protocolv2.ParseEd25519SigningPEM([]byte(pemStr))
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid pem: %w", err)
		}

		// Get the public key
		// This also performs additional validations to ensure the JWK represents a valid key
		jwkPub, err := jwk.ToPublicKey()
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Ensure the two keys are equal
		if !bytes.Equal([]byte(jwkPub), pemRaw) {
			return validatedSigningKey{}, errors.New("jwk and pem do not match")
		}

		thumbprint = jwk.Thumbprint
		jwkValue = jwk
		pub = jwkPub

	case protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87:
		// Parse the key as JWK, which must be for this parameter set
		jwk, err := protocolv2.ParseAKPSigningJWK(jwkBytes, algorithm)
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Parse the key as PEM
		pemRaw, err := protocolv2.ParseMLDSASigningPEM([]byte(pemStr), algorithm)
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid pem: %w", err)
		}

		// Get the public key
		// This also checks that the JWK holds a valid key for the parameter set
		jwkPub, err := jwk.ToPublicKey()
		if err != nil {
			return validatedSigningKey{}, fmt.Errorf("invalid jwk: %w", err)
		}

		// Ensure the two keys are equal
		if !bytes.Equal(jwkPub.Bytes(), pemRaw) {
			return validatedSigningKey{}, errors.New("jwk and pem do not match")
		}

		thumbprint = jwk.Thumbprint
		jwkValue = jwk
		pub = jwkPub

	default:
		return validatedSigningKey{}, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	// Compute the key ID
	kid, err := thumbprint()
	if err != nil {
		return validatedSigningKey{}, fmt.Errorf("failed to compute thumbprint: %w", err)
	}

	// Re-encode the JWK and the PEM in a canonical format
	canonicalJWK, err := json.Marshal(jwkValue)
	if err != nil {
		return validatedSigningKey{}, fmt.Errorf("failed to canonicalize jwk: %w", err)
	}
	canonicalPEM, err := protocolv2.EncodeSigningPublicKeyPEM(pub)
	if err != nil {
		return validatedSigningKey{}, fmt.Errorf("failed to canonicalize pem: %w", err)
	}

	return validatedSigningKey{
		ID:  kid,
		JWK: canonicalJWK,
		PEM: canonicalPEM,
	}, nil
}
