package server

import (
	"encoding/json"
	"errors"
	"net/http"
	"slices"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/utils"
)

type v2AuditEventResponse struct {
	ID            string             `json:"id"`
	CreatedAt     int64              `json:"createdAt"`
	EventType     db.EventType       `json:"eventType"`
	Outcome       db.AuditOutcome    `json:"outcome"`
	AuthMethod    db.AuditAuthMethod `json:"authMethod"`
	ActorUserID   *string            `json:"actorUserId,omitempty"`
	TargetUserID  *string            `json:"targetUserId,omitempty"`
	SigningKeyID  *string            `json:"signingKeyId,omitempty"`
	CredentialID  *string            `json:"credentialId,omitempty"`
	RequestState  *string            `json:"requestState,omitempty"`
	HTTPRequestID *string            `json:"httpRequestId,omitempty"`
	ClientIP      *string            `json:"clientIp,omitempty"`
	UserAgent     *string            `json:"userAgent,omitempty"`
	Metadata      json.RawMessage    `json:"metadata"`
}

type v2AuditEventsResponse struct {
	Events     []v2AuditEventResponse `json:"events"`
	NextCursor string                 `json:"nextCursor"`
}

// RouteV2APIAuditEvents is the handler for GET /v2/api/audit-events
func (s *Server) RouteV2APIAuditEvents(c *gin.Context) {
	// The session middleware must have authenticated a user before this handler runs
	userID := c.GetString(contextKeyUserID)
	if userID == "" {
		AbortWithErrorJSON(c, NewResponseError(http.StatusUnauthorized, "Unauthenticated"))
		return
	}

	// Parse cursor from query params
	cursor := c.Query("cursor")

	// eventType can be repeated to match any of several event types (duplicates are dropped)
	eventTypes, err := parseAuditEventTypes(c.QueryArray("eventType"))
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "invalid eventType"))
		return
	}

	// since and until bound the time range, as Unix timestamps in seconds, and both are inclusive
	sinceUnix, err := utils.ParseOptionalUnixTime(c.Query("since"))
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "invalid since"))
		return
	}
	untilUnix, err := utils.ParseOptionalUnixTime(c.Query("until"))
	if err != nil {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "invalid until"))
		return
	}
	if sinceUnix > 0 && untilUnix > 0 && sinceUnix > untilUnix {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "since must not be after until"))
		return
	}

	// Query the audit store with a filter scoped to the authenticated user
	store := s.db.AuditStore()
	events, nextCursor, err := store.List(c.Request.Context(),
		db.AuditFilter{
			UserID:     userID,
			EventTypes: eventTypes,
			SinceUnix:  sinceUnix,
			UntilUnix:  untilUnix,
		},
		50, cursor,
	)
	if errors.Is(err, db.ErrAuditInvalidCursor) {
		AbortWithErrorJSON(c, NewResponseError(http.StatusBadRequest, "invalid cursor"))
		return
	} else if err != nil {
		AbortWithErrorJSON(c, err)
		return
	}

	// Map to response DTOs
	out := make([]v2AuditEventResponse, len(events))
	for i, e := range events {
		out[i] = v2AuditEventResponse{
			ID:            e.ID,
			CreatedAt:     e.CreatedAt.Unix(),
			EventType:     e.EventType,
			Outcome:       e.Outcome,
			AuthMethod:    e.AuthMethod,
			ActorUserID:   e.ActorUserID,
			TargetUserID:  e.TargetUserID,
			SigningKeyID:  e.SigningKeyID,
			CredentialID:  e.CredentialID,
			RequestState:  e.RequestState,
			HTTPRequestID: e.HTTPRequestID,
			ClientIP:      e.ClientIP,
			UserAgent:     e.UserAgent,
			Metadata:      e.Metadata,
		}
	}

	// Send the response
	c.JSON(http.StatusOK, v2AuditEventsResponse{
		Events:     out,
		NextCursor: nextCursor,
	})
}

// parseAuditEventTypes validates the eventType query values and removes duplicates
// Empty values are ignored, so an empty list means no event-type filter
func parseAuditEventTypes(values []string) ([]db.EventType, error) {
	out := make([]db.EventType, 0, len(values))
	for _, v := range values {
		if v == "" {
			continue
		}

		et := db.EventType(v)
		if !et.Valid() {
			return nil, db.ErrAuditInvalidEventType
		}
		if !slices.Contains(out, et) {
			out = append(out, et)
		}
	}

	return out, nil
}
