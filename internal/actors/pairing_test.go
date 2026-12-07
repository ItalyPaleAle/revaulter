package actors

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func newTestPairingSessionID(t *testing.T) string {
	t.Helper()

	id, err := NewPairingSessionID()
	require.NoError(t, err)

	return id
}

func testPairingHello(credentialID string) protocolv2.PairingHello {
	return protocolv2.PairingHello{
		DeviceName:   "iPhone",
		CredentialID: credentialID,
		PublicKeys: protocolv2.DevicePublicKeys{
			SignEs384:    "sign-es384",
			KaP384:       "ka-p384",
			SignMldsa87:  "sign-mldsa87",
			KemMlkem1024: "kem-mlkem1024",
		},
	}
}

func testPairingCredential(userID string, credentialID string) db.AddCredentialInput {
	return db.AddCredentialInput{
		UserID:          userID,
		CredentialID:    credentialID,
		DisplayName:     "iPhone",
		CredentialType:  protocolv2.CredentialTypeDevice,
		PublicKey:       `{}`,
		WrappedKeyEpoch: 1,
	}
}

// openTestPairingSession opens a session and moves it to the nonce step
func openTestPairingSession(t *testing.T, pairing PairingClient, credentialID string) *PairingSession {
	t.Helper()

	p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
	require.NoError(t, err)
	_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello(credentialID), nil)
	require.NoError(t, err)
	p, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac"})
	require.NoError(t, err)

	return p
}

func TestPairingActor(t *testing.T) {
	const userID = "user-pairing"
	h := newTestHost(t, newTestDB(t, userID), ":memory:")
	pairing := h.Pairing(userID)

	t.Run("full flow", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, signupTestAudit(db.AuditAuthPairingCreate, userID))
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCreated, p.Status)
		assert.Equal(t, userID, p.UserID)
		assert.Equal(t, "https://vault.example.com", p.Server)
		assert.WithinDuration(t, time.Now().Add(protocolv2.PairingTTL), p.ExpiresAt, 5*time.Second)
		assert.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingCreate), 1)

		open, err := pairing.IsOpen(t.Context())
		require.NoError(t, err)
		assert.True(t, open)

		// The session is found only with its ID
		got, err := pairing.Get(t.Context(), p.SessionID)
		require.NoError(t, err)
		require.NotNil(t, got)
		got, err = pairing.Get(t.Context(), "other")
		require.NoError(t, err)
		assert.Nil(t, got)
		_, err = pairing.Hello(t.Context(), "other", testPairingHello("device-flow"), nil)
		require.ErrorIs(t, err, ErrPairingSessionNotFound)

		// The hello is accepted once
		got, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-flow"), signupTestAudit(db.AuditAuthPairingHello, userID))
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusHello, got.Status)
		require.NotNil(t, got.Hello)
		assert.Equal(t, "device-flow", got.Hello.CredentialID)
		assert.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingHello), 1)
		_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-other"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)

		// An exact nonce retry leaves the session and its change signal alone
		got, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac"})
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusNonce, got.Status)
		assert.Equal(t, "nonce", got.Nonce)
		assert.Equal(t, "nonce-mac", got.NonceMAC)
		retried, err := pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac"})
		require.NoError(t, err)
		assert.Equal(t, got.ChangeSignal, retried.ChangeSignal)
		_, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce-2", NonceMAC: "nonce-mac"})
		require.ErrorIs(t, err, ErrPairingSessionState)
		_, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac-2"})
		require.ErrorIs(t, err, ErrPairingSessionState)

		// Completing adds the credential and closes the session
		got, err = pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-flow"), signupTestAudit(db.AuditAuthPairingComplete, userID))
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCompleted, got.Status)
		assert.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingComplete), 1)

		cred, err := h.db.AuthStore().GetCredentialForUser(t.Context(), userID, "device-flow")
		require.NoError(t, err)
		require.NotNil(t, cred)
		assert.Equal(t, protocolv2.CredentialTypeDevice, cred.CredentialType)

		_, err = pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-flow"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)

		// The completed session can still be read, but it's no longer open
		got, err = pairing.Get(t.Context(), p.SessionID)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusCompleted, got.ReportedStatus(time.Now()))
		open, err = pairing.IsOpen(t.Context())
		require.NoError(t, err)
		assert.False(t, open)
	})

	t.Run("steps can't be skipped", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		_, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac"})
		require.ErrorIs(t, err, ErrPairingSessionState)
		_, err = pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-skip"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)

		_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-skip"), nil)
		require.NoError(t, err)
		_, err = pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-skip"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)
	})

	t.Run("a new session replaces the previous one", func(t *testing.T) {
		first, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)
		second, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)
		require.NotEqual(t, first.SessionID, second.SessionID)

		got, err := pairing.Get(t.Context(), first.SessionID)
		require.NoError(t, err)
		assert.Nil(t, got)
		_, err = pairing.Hello(t.Context(), first.SessionID, testPairingHello("device-replaced"), nil)
		require.ErrorIs(t, err, ErrPairingSessionNotFound)
	})

	t.Run("completion must add the device from the hello", func(t *testing.T) {
		p := openTestPairingSession(t, pairing, "device-mismatch")

		_, err := pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-other"), nil)
		require.Error(t, err)

		passkey := testPairingCredential(userID, "device-mismatch")
		passkey.CredentialType = protocolv2.CredentialTypePasskey
		_, err = pairing.Complete(t.Context(), p.SessionID, passkey, nil)
		require.Error(t, err)

		// The session is still waiting for a completion
		got, err := pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-mismatch"), nil)
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCompleted, got.Status)
	})

	t.Run("a failed completion leaves the session open", func(t *testing.T) {
		// The credential from the full flow is already registered
		p := openTestPairingSession(t, pairing, "device-flow")
		_, err := pairing.Complete(t.Context(), p.SessionID, testPairingCredential(userID, "device-flow"), signupTestAudit(db.AuditAuthPairingComplete, userID))
		require.ErrorIs(t, err, db.ErrCredentialAlreadyExists)

		// The epoch the device was wrapped for can't be newer than the user's
		p = openTestPairingSession(t, pairing, "device-epoch")
		future := testPairingCredential(userID, "device-epoch")
		future.WrappedKeyEpoch = 2
		_, err = pairing.Complete(t.Context(), p.SessionID, future, nil)
		require.ErrorIs(t, err, db.ErrWrappedKeyEpochChanged)

		got, err := pairing.Get(t.Context(), p.SessionID)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusNonce, got.Status)

		// Neither failure wrote a success row
		assert.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingComplete), 1)
	})

	t.Run("cancel", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		got, err := pairing.Cancel(t.Context(), p.SessionID, signupTestAudit(db.AuditAuthPairingCancel, userID))
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCanceled, got.Status)
		assert.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingCancel), 1)

		_, err = pairing.Cancel(t.Context(), p.SessionID, nil)
		require.ErrorIs(t, err, ErrPairingSessionState)
		_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-canceled"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)
	})

	t.Run("expired session", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", -time.Second, nil)
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusExpired, p.ReportedStatus(time.Now()))

		open, err := pairing.IsOpen(t.Context())
		require.NoError(t, err)
		assert.False(t, open)

		_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-expired"), nil)
		require.ErrorIs(t, err, ErrPairingSessionState)
		_, err = pairing.Cancel(t.Context(), p.SessionID, nil)
		require.ErrorIs(t, err, ErrPairingSessionState)
	})

	t.Run("session ID is required", func(t *testing.T) {
		_, err := pairing.Create(t.Context(), "", "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.Error(t, err)
	})

	t.Run("invalid user IDs", func(t *testing.T) {
		for _, id := range []string{"", "a/b"} {
			_, err := h.Pairing(id).Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
			require.Error(t, err)
			got, err := h.Pairing(id).Get(t.Context(), "session")
			require.NoError(t, err)
			assert.Nil(t, got)
			_, err = h.Pairing(id).Hello(t.Context(), "session", testPairingHello("device"), nil)
			require.ErrorIs(t, err, ErrPairingSessionNotFound)
		}
	})
}

func TestPairingActorRecoversFromStateSaveFailure(t *testing.T) {
	const userID = "user-pairing-recovery"
	const credentialID = "device-retry"
	faults := injectFaults[PairingSession](t, actorTypePairing)
	h := newTestHost(t, newTestDB(t, userID), ":memory:")
	pairing := h.Pairing(userID)
	p := openTestPairingSession(t, pairing, credentialID)
	cred := testPairingCredential(userID, credentialID)
	cred.ID = p.SessionID
	audit := signupTestAudit(db.AuditAuthPairingComplete, userID)

	faults.failSetState(1)
	_, err := pairing.Complete(t.Context(), p.SessionID, cred, audit)
	require.ErrorContains(t, err, errInjected.Error())

	stored, err := h.db.AuthStore().GetCredentialForUser(t.Context(), userID, credentialID)
	require.NoError(t, err)
	require.NotNil(t, stored)
	require.Equal(t, cred.ID, stored.ID)
	require.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingComplete), 1)

	pending, err := pairing.Get(t.Context(), p.SessionID)
	require.NoError(t, err)
	require.NotNil(t, pending)
	require.Equal(t, protocolv2.PairingStatusNonce, pending.Status)

	completed, err := pairing.Complete(t.Context(), p.SessionID, cred, audit)
	require.NoError(t, err)
	require.Equal(t, protocolv2.PairingStatusCompleted, completed.Status)
	require.Equal(t, cred.ID, completed.CompletedRecordID)
	require.Len(t, auditEvents(t, h, userID, db.AuditAuthPairingComplete), 1)
}

func TestPairingActorCleanup(t *testing.T) {
	h := newTestHost(t, newTestDB(t), ":memory:")

	// A session that expired just under the retention period ago, so the cleanup alarm fires in a second
	_, err := h.Pairing("user-pairing-cleanup").Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", -pairingRetention+time.Second, nil)
	require.NoError(t, err)
	require.Equal(t, 1, countActorStates(t, h, actorTypePairing))

	require.Eventually(t, func() bool {
		return countActorStates(t, h, actorTypePairing) == 0
	}, 15*time.Second, 100*time.Millisecond, "the expired pairing session was not deleted")
}

func TestPairingWaitForChange(t *testing.T) {
	const userID = "user-pairing-wait"
	h := newTestHost(t, newTestDB(t, userID), ":memory:")
	pairing := h.Pairing(userID)

	// waitAsync starts a long-poll and returns a channel that receives its result
	type waitResult struct {
		p   *PairingSession
		err error
	}
	waitAsync := func(sessionID string, knownStatus string) chan waitResult {
		ch := make(chan waitResult, 1)
		go func() {
			p, err := pairing.WaitForChange(t.Context(), sessionID, knownStatus)
			ch <- waitResult{p: p, err: err}
		}()
		return ch
	}
	requireBlocked := func(t *testing.T, ch chan waitResult) {
		t.Helper()
		select {
		case res := <-ch:
			t.Fatalf("long-poll returned early: %+v", res)
		case <-time.After(200 * time.Millisecond):
		}
	}
	requireResult := func(t *testing.T, ch chan waitResult) *PairingSession {
		t.Helper()
		select {
		case res := <-ch:
			require.NoError(t, res.err)
			return res.p
		case <-time.After(5 * time.Second):
			t.Fatal("long-poll didn't return")
			return nil
		}
	}

	t.Run("returns right away when the status already changed", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		got, err := pairing.WaitForChange(t.Context(), p.SessionID, protocolv2.PairingStatusHello)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusCreated, got.Status)
	})

	t.Run("wakes up at each step", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		// The existing client waits for the hello
		ch := waitAsync(p.SessionID, protocolv2.PairingStatusCreated)
		requireBlocked(t, ch)
		_, err = pairing.Hello(t.Context(), p.SessionID, testPairingHello("device-wait"), nil)
		require.NoError(t, err)
		got := requireResult(t, ch)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusHello, got.Status)
		require.NotNil(t, got.Hello)

		// The new device waits for the nonce
		ch = waitAsync(p.SessionID, protocolv2.PairingStatusHello)
		requireBlocked(t, ch)
		_, err = pairing.Nonce(t.Context(), p.SessionID, PairingNonce{Nonce: "nonce", NonceMAC: "nonce-mac"})
		require.NoError(t, err)
		got = requireResult(t, ch)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusNonce, got.Status)
		assert.Equal(t, "nonce", got.Nonce)

		// Both wait for the end, which here is a cancellation
		ch = waitAsync(p.SessionID, protocolv2.PairingStatusNonce)
		other := waitAsync(p.SessionID, protocolv2.PairingStatusNonce)
		requireBlocked(t, ch)
		_, err = pairing.Cancel(t.Context(), p.SessionID, nil)
		require.NoError(t, err)
		for _, c := range []chan waitResult{ch, other} {
			got = requireResult(t, c)
			require.NotNil(t, got)
			assert.Equal(t, protocolv2.PairingStatusCanceled, got.Status)
		}

		// A final status never changes, so there's nothing to wait for
		got, err = pairing.WaitForChange(t.Context(), p.SessionID, protocolv2.PairingStatusCanceled)
		require.NoError(t, err)
		assert.Equal(t, protocolv2.PairingStatusCanceled, got.Status)
	})

	t.Run("returns when the session expires", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", 300*time.Millisecond, nil)
		require.NoError(t, err)

		got := requireResult(t, waitAsync(p.SessionID, protocolv2.PairingStatusCreated))
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusExpired, got.ReportedStatus(time.Now()))
	})

	t.Run("returns nil when the session is replaced", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		ch := waitAsync(p.SessionID, protocolv2.PairingStatusCreated)
		requireBlocked(t, ch)
		_, err = pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)
		assert.Nil(t, requireResult(t, ch))
	})

	t.Run("returns when the caller gives up", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		got, err := pairing.WaitForChange(ctx, p.SessionID, protocolv2.PairingStatusCreated)
		require.NoError(t, err)
		require.NotNil(t, got)
		assert.Equal(t, protocolv2.PairingStatusCreated, got.Status)
	})

	// The server's long-polls run with a deadline and a side, so ending one must not look like an eviction
	t.Run("returns when the caller gives up while polling one side", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		for range 5 {
			ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
			got, err := pairing.WaitForChangeSide(ctx, p.SessionID, protocolv2.PairingStatusCreated, PairingPollInitiator)
			cancel()
			require.NoError(t, err)
			require.NotNil(t, got)
			assert.Equal(t, protocolv2.PairingStatusCreated, got.Status)
		}
	})

	t.Run("a newer poll on the same side evicts the older one", func(t *testing.T) {
		p, err := pairing.Create(t.Context(), newTestPairingSessionID(t), "https://vault.example.com", protocolv2.PairingTTL, nil)
		require.NoError(t, err)

		ch := make(chan waitResult, 1)
		go func() {
			got, err := pairing.WaitForChangeSide(t.Context(), p.SessionID, protocolv2.PairingStatusCreated, PairingPollDevice)
			ch <- waitResult{p: got, err: err}
		}()
		requireBlocked(t, ch)

		ctx, cancel := context.WithTimeout(t.Context(), 200*time.Millisecond)
		defer cancel()
		go func() {
			_, _ = pairing.WaitForChangeSide(ctx, p.SessionID, protocolv2.PairingStatusCreated, PairingPollDevice)
		}()

		select {
		case res := <-ch:
			require.ErrorIs(t, res.err, ErrPairingPollSuperseded)
			assert.Nil(t, res.p)
		case <-time.After(5 * time.Second):
			t.Fatal("the older long-poll wasn't evicted")
		}
	})
}
