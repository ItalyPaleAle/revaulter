package server

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/requestjwt"
)

func auditByType(t *testing.T, srv *Server, userID string, eventType db.EventType) []db.AuditEvent {
	t.Helper()
	out, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{UserID: userID, EventTypes: []db.EventType{eventType}}, 50, "")
	require.NoError(t, err)
	return out
}

func doAuditEventsRequest(t *testing.T, client *http.Client, sessionCookie *http.Cookie, path string) (*http.Response, v2AuditEventsResponse) {
	t.Helper()

	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, fmt.Sprintf("https://localhost:%d%s", testServerPort, path), nil)
	require.NoError(t, err)
	req.AddCookie(sessionCookie)

	res, err := client.Do(req)
	require.NoError(t, err)
	defer res.Body.Close()

	var out v2AuditEventsResponse
	if res.StatusCode == http.StatusOK {
		err = json.NewDecoder(res.Body).Decode(&out)
		require.NoError(t, err)
	} else {
		_, err = io.Copy(io.Discard, res.Body)
		require.NoError(t, err)
	}

	return res, out
}

func TestAuditEventsRouteFiltersEventType(t *testing.T) {
	setTestConfig(t, "audit-route-filter.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	sessionCookie, alice := seedV2SessionCookie(t, srv, "user-audit-route-alice", "Route Alice")
	_, bob := seedV2SessionCookie(t, srv, "user-audit-route-bob", "Route Bob")

	store := srv.db.AuditStore()
	_, err := store.Insert(t.Context(), db.AuditEventInput{
		EventType:   db.AuditAuthLoginFinish,
		Outcome:     db.AuditOutcomeSuccess,
		AuthMethod:  db.AuditAuthMethodSession,
		ActorUserID: &alice.ID,
	})
	require.NoError(t, err)
	_, err = store.Insert(t.Context(), db.AuditEventInput{
		EventType:   db.AuditAuthLogout,
		Outcome:     db.AuditOutcomeSuccess,
		AuthMethod:  db.AuditAuthMethodSession,
		ActorUserID: &alice.ID,
	})
	require.NoError(t, err)
	_, err = store.Insert(t.Context(), db.AuditEventInput{
		EventType:   db.AuditAuthLoginFinish,
		Outcome:     db.AuditOutcomeSuccess,
		AuthMethod:  db.AuditAuthMethodSession,
		ActorUserID: &bob.ID,
	})
	require.NoError(t, err)

	//nolint:bodyclose
	res, out := doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?eventType=auth.login_finish")
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, out.Events, 1)
	require.Equal(t, db.AuditAuthLoginFinish, out.Events[0].EventType)
	require.NotNil(t, out.Events[0].ActorUserID)
	require.Equal(t, alice.ID, *out.Events[0].ActorUserID)

	// eventType can be repeated to match any of several event types, and duplicates are ignored
	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?eventType=auth.login_finish&eventType=auth.logout&eventType=auth.logout")
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, out.Events, 2)
	require.Equal(t, db.AuditAuthLogout, out.Events[0].EventType)
	require.Equal(t, db.AuditAuthLoginFinish, out.Events[1].EventType)

	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events")
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, out.Events, 2)

	// since and until bound the time range, and combine with the event type filter
	past := time.Now().Add(-time.Hour).Unix()
	future := time.Now().Add(time.Hour).Unix()

	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, fmt.Sprintf("/v2/api/audit-events?since=%d&until=%d", past, future))
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, out.Events, 2)

	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, fmt.Sprintf("/v2/api/audit-events?since=%d&eventType=auth.logout", past))
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Len(t, out.Events, 1)
	require.Equal(t, db.AuditAuthLogout, out.Events[0].EventType)

	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, fmt.Sprintf("/v2/api/audit-events?since=%d", future))
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Empty(t, out.Events)

	//nolint:bodyclose
	res, out = doAuditEventsRequest(t, client, sessionCookie, fmt.Sprintf("/v2/api/audit-events?until=%d", past))
	require.Equal(t, http.StatusOK, res.StatusCode)
	require.Empty(t, out.Events)
}

func TestAuditEventsRouteRejectsInvalidFilters(t *testing.T) {
	setTestConfig(t, "audit-route-invalid.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	sessionCookie, _ := seedV2SessionCookie(t, srv, "user-audit-route-invalid", "Invalid Alice")

	//nolint:bodyclose
	res, _ := doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?eventType=nope")
	require.Equal(t, http.StatusBadRequest, res.StatusCode)

	// One invalid value among valid ones rejects the request
	//nolint:bodyclose
	res, _ = doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?eventType=auth.login_finish&eventType=nope")
	require.Equal(t, http.StatusBadRequest, res.StatusCode)

	for _, query := range []string{"since=abc", "until=1.5", "since=-1", "since=200&until=100"} {
		//nolint:bodyclose
		res, _ = doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?"+query)
		require.Equal(t, http.StatusBadRequest, res.StatusCode, query)
	}

	//nolint:bodyclose
	res, _ = doAuditEventsRequest(t, client, sessionCookie, "/v2/api/audit-events?cursor=not-a-uuid")
	require.Equal(t, http.StatusBadRequest, res.StatusCode)
}

func TestAuditRequestConfirmAndCancel(t *testing.T) {
	setTestConfig(t, "audit-confirm.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	sessionCookie, alice := seedV2SessionCookie(t, srv, "user-audit-alice", "Audit Alice")

	// Create a request — audit row should land
	//nolint:bodyclose
	createRes, createOut := doRequestKeyJSON(t, client, http.MethodPost, "encrypt", alice.RequestKey, newV2CreateRequestBody("audit-label", "A256GCM"))
	require.Equal(t, http.StatusAccepted, createRes.StatusCode)
	state, _ := createOut["state"].(string)
	require.NotEmpty(t, state)

	creates := auditByType(t, srv, alice.ID, db.AuditRequestCreate)
	require.Len(t, creates, 1)
	require.Equal(t, db.AuditOutcomeSuccess, creates[0].Outcome)
	require.Equal(t, db.AuditAuthMethodRequestKey, creates[0].AuthMethod)
	require.NotNil(t, creates[0].RequestState)
	require.Equal(t, state, *creates[0].RequestState)

	// Confirm the request

	body, err := json.Marshal(map[string]any{
		"state":            state,
		"confirm":          true,
		"responseEnvelope": newV2ResponseEnvelope(),
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		fmt.Sprintf("https://localhost:%d/v2/api/confirm", testServerPort), bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie)
	res, err := client.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)

	confirms := auditByType(t, srv, alice.ID, db.AuditRequestConfirm)
	require.Len(t, confirms, 1)
	require.Equal(t, db.AuditAuthMethodSession, confirms[0].AuthMethod)
	require.NotNil(t, confirms[0].RequestState)
	require.Equal(t, state, *confirms[0].RequestState)
	cancels := auditByType(t, srv, alice.ID, db.AuditRequestCancel)
	require.Empty(t, cancels)

	// Now create a second request, then cancel it
	//nolint:bodyclose
	res2, out2 := doRequestKeyJSON(t, client, http.MethodPost, "encrypt", alice.RequestKey, newV2CreateRequestBody("audit-label-2", "A256GCM"))
	require.Equal(t, http.StatusAccepted, res2.StatusCode)
	state2, _ := out2["state"].(string)
	require.NotEmpty(t, state2)

	cancelBody, err := json.Marshal(map[string]any{"state": state2, "cancel": true})
	require.NoError(t, err)
	cancelReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		fmt.Sprintf("https://localhost:%d/v2/api/confirm", testServerPort), bytes.NewReader(cancelBody))
	require.NoError(t, err)
	cancelReq.Header.Set("Content-Type", "application/json")
	cancelReq.AddCookie(sessionCookie)
	cancelRes, err := client.Do(cancelReq)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, cancelRes.Body)
	cancelRes.Body.Close()
	require.Equal(t, http.StatusOK, cancelRes.StatusCode)

	cancels = auditByType(t, srv, alice.ID, db.AuditRequestCancel)
	require.Len(t, cancels, 1)
	require.NotNil(t, cancels[0].RequestState)
	require.Equal(t, state2, *cancels[0].RequestState)
}

func TestAuditRequestKeyRegenerate(t *testing.T) {
	setTestConfig(t, "audit-rk.db", testWebAuthnConfig())

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	passkeyUser := seedV2PasskeyUser(t, srv, "user-audit-rk", "RK Alice")
	alice := passkeyUser.user

	reauth, _ := passkeyUser.confirm(t, client, reauthActionRegenerateRequestKey)
	res := doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/regenerate-request-key", map[string]any{"reauth": reauth}, passkeyUser.cookie)
	require.Equal(t, http.StatusOK, res.StatusCode, res.Body)

	rows := auditByType(t, srv, alice.ID, db.AuditAuthRequestKeyRegen)
	require.Len(t, rows, 1)
	require.Equal(t, db.AuditOutcomeSuccess, rows[0].Outcome)
	require.NotNil(t, rows[0].ActorUserID)
	require.Equal(t, alice.ID, *rows[0].ActorUserID)
}

func TestAuditDisplayNameChange(t *testing.T) {
	setTestConfig(t, "audit-dn.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	sessionCookie, alice := seedV2SessionCookie(t, srv, "user-audit-dn", "Old Name")

	body, err := json.Marshal(map[string]any{"displayName": "New Name"})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		fmt.Sprintf("https://localhost:%d/v2/auth/update-display-name", testServerPort), bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(sessionCookie)
	res, err := client.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	require.Equal(t, http.StatusOK, res.StatusCode)

	rows := auditByType(t, srv, alice.ID, db.AuditAuthDisplayNameChange)
	require.Len(t, rows, 1)
}

func TestAuditRequestExpireFromBackground(t *testing.T) {
	setTestConfig(t, "audit-expire.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)
	startTestServer(t, srv)

	// Seed a user and a request that is already past its deadline, so the actor's cleanup alarm expires it right away
	_, alice := seedV2SessionCookie(t, srv, "user-audit-expire", "Expire Alice")

	state := "expire-state-1"
	seedTestRequest(t, srv, alice.ID, state, time.Now().Add(-10*time.Second))

	var rows []db.AuditEvent
	require.Eventually(t, func() bool {
		rows = auditByType(t, srv, alice.ID, db.AuditRequestExpire)
		return len(rows) > 0
	}, 10*time.Second, 50*time.Millisecond, "the request was not expired")
	require.Len(t, rows, 1)
	require.Equal(t, db.AuditAuthMethodSystem, rows[0].AuthMethod)
	require.NotNil(t, rows[0].RequestState)
	require.Equal(t, state, *rows[0].RequestState)
}

func TestAuditLoginFinishFailureWritesRow(t *testing.T) {
	setTestConfig(t, "audit-login-fail.db")

	srv := newTestServer(t, nil, nil, nil)
	require.NotNil(t, srv)

	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	// Bogus payload that the handler will reject
	body, err := json.Marshal(map[string]any{
		"challengeId": "non-existent-challenge",
		"credential":  json.RawMessage(`{"id":"x","rawId":"x","type":"public-key","response":{}}`),
	})
	require.NoError(t, err)
	req, err := http.NewRequestWithContext(t.Context(), http.MethodPost,
		fmt.Sprintf("https://localhost:%d/v2/auth/login/finish", testServerPort), bytes.NewReader(body))
	require.NoError(t, err)
	req.Header.Set("Content-Type", "application/json")
	res, err := client.Do(req)
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, res.Body)
	res.Body.Close()
	require.NotEqual(t, http.StatusOK, res.StatusCode)

	// Failure rows have no actor, so query by event_type only and filter for the failure outcome
	all, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{EventTypes: []db.EventType{db.AuditAuthLoginFinish}}, 10, "")
	require.NoError(t, err)
	require.NotEmpty(t, all)
	var sawFailure bool
	for _, ev := range all {
		if ev.Outcome == db.AuditOutcomeFailure {
			sawFailure = true
			break
		}
	}
	require.True(t, sawFailure, "expected at least one auth.login_finish row with outcome=failure")
}

func TestRequestCreateAuditMetadataTruncatesClaims(t *testing.T) {
	claims := &requestjwt.Claims{
		Issuer:  strings.Repeat("i", 2000),
		Subject: strings.Repeat("<", 2000),
		JwtID:   strings.Repeat("é", 2000),
	}

	// Each claim is truncated, so the payload stays under the audit metadata size limit even when every character must be escaped
	metadata := requestCreateAuditMetadata("encrypt", "A256GCM", strings.Repeat("k", 128), "note", claims)
	require.Less(t, len(metadata), 4<<10)

	var decoded map[string]string
	err := json.Unmarshal(metadata, &decoded)
	require.NoError(t, err)
	require.Equal(t, strings.Repeat("<", 200)+"…", decoded["jwtSubject"])
	require.Equal(t, strings.Repeat("é", 200)+"…", decoded["jwtId"])

	// Short claims are recorded as-is
	metadata = requestCreateAuditMetadata("encrypt", "A256GCM", "key", "", &requestjwt.Claims{Issuer: "iss", Subject: "sub"})
	require.JSONEq(t, `{"operation":"encrypt","algorithm":"A256GCM","keyLabel":"key","jwtIssuer":"iss","jwtSubject":"sub"}`, string(metadata))
}
