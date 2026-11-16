package server

import (
	"net/http"
	"testing"

	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
)

// TestServerV2FailedLoginsAreShownToTheUser checks that a failed login with one of a user's passkeys is in that user's audit log
func TestServerV2FailedLoginsAreShownToTheUser(t *testing.T) {
	setTestConfig(t, "v2-failed-login-audit.db", testWebAuthnConfig())
	srv := newTestServer(t, nil, nil, nil)
	startTestServer(t, srv)
	client := clientForListener(srv.appListener)

	alice := seedV2PasskeyUser(t, srv, "user-alice", "Alice")
	login := func(t *testing.T, pk *testPasskey) signupTestResponse {
		t.Helper()
		return doSignupTestRequest(t, client, http.MethodPost, "/v2/auth/login/finish", signupTestLogin(t, client, pk, alice.userHandle), nil)
	}
	failures := func(t *testing.T) []v2AuditEventResponse {
		t.Helper()
		//nolint:bodyclose
		res, out := doAuditEventsRequest(t, client, alice.cookie, "/v2/api/audit-events?eventType=auth.login_finish")
		require.Equal(t, http.StatusOK, res.StatusCode)

		var list []v2AuditEventResponse
		for _, e := range out.Events {
			if e.Outcome == db.AuditOutcomeFailure {
				list = append(list, e)
			}
		}
		return list
	}

	res := login(t, alice.passkey)
	require.Equal(t, http.StatusOK, res.StatusCode, res.Body)
	storedSignCount := alice.passkey.signCount
	require.Empty(t, failures(t))

	// The signature doesn't verify, because the passkey didn't verify the user
	alice.passkey.skipUserVerification = true
	res = login(t, alice.passkey)
	alice.passkey.skipUserVerification = false
	require.Equal(t, http.StatusUnauthorized, res.StatusCode, res.Body)

	list := failures(t)
	require.Len(t, list, 1)
	require.Nil(t, list[0].ActorUserID)
	require.Equal(t, alice.user.ID, *list[0].TargetUserID)
	require.Equal(t, alice.credentialID, *list[0].CredentialID)
	require.JSONEq(t, `{"passkeyVerified":false}`, string(list[0].Metadata))

	// The signature verifies, but the sign count was already used, as with a cloned passkey
	alice.passkey.signCount = storedSignCount - 1
	res = login(t, alice.passkey)
	require.NotEqual(t, http.StatusOK, res.StatusCode, res.Body)

	list = failures(t)
	require.Len(t, list, 2)
	require.JSONEq(t, `{"passkeyVerified":true}`, string(list[0].Metadata))

	// A passkey that isn't one of Alice's isn't attributed to her, even with her user handle
	other := newTestPasskey(t, webauthncose.AlgES256)
	res = login(t, other)
	require.Equal(t, http.StatusUnauthorized, res.StatusCode, res.Body)
	require.Len(t, failures(t), 2)

	all, _, err := srv.db.AuditStore().List(t.Context(), db.AuditFilter{EventType: db.AuditAuthLoginFinish}, 100, "")
	require.NoError(t, err)
	var anonymous int
	for _, e := range all {
		if e.Outcome == db.AuditOutcomeFailure && e.TargetUserID == nil {
			anonymous++
		}
	}
	require.Equal(t, 1, anonymous)
}
