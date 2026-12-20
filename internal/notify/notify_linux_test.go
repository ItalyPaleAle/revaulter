//go:build linux

package notify

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/godbus/dbus/v5"
	"github.com/stretchr/testify/require"
)

func TestEscapeLinuxMarkup(t *testing.T) {
	in := "<b>SSH auth</b> & \"host\" 'user'\nVerification code: 🐙 🐷 🔥 (K7F 3QX)"
	want := "&lt;b&gt;SSH auth&lt;/b&gt; &amp; &#34;host&#34; &#39;user&#39;\nVerification code: 🐙 🐷 🔥 (K7F 3QX)"
	require.Equal(t, want, escapeLinuxMarkup(in))
}

type fakeDBusNotifyCall struct {
	appName       string
	replacesID    uint32
	appIcon       string
	summary       string
	body          string
	actions       []string
	hints         map[string]dbus.Variant
	expireTimeout int32
}

type fakeDBusSession struct {
	mu          sync.Mutex
	connected   bool
	closedCount int
	nextID      uint32
	notifyErr   error
	closeNotif  []uint32
	notifyCalls []fakeDBusNotifyCall
}

func (s *fakeDBusSession) Notify(_ context.Context, appName string, replacesID uint32, appIcon string, summary string, body string, actions []string, hints map[string]dbus.Variant, expireTimeout int32) (uint32, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.notifyCalls = append(s.notifyCalls, fakeDBusNotifyCall{
		appName:       appName,
		replacesID:    replacesID,
		appIcon:       appIcon,
		summary:       summary,
		body:          body,
		actions:       actions,
		hints:         hints,
		expireTimeout: expireTimeout,
	})
	if s.notifyErr != nil {
		return 0, s.notifyErr
	}
	return s.nextID, nil
}

func (s *fakeDBusSession) CloseNotification(_ context.Context, id uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.closeNotif = append(s.closeNotif, id)
	return nil
}

func (s *fakeDBusSession) Connected() bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	return s.connected
}

func (s *fakeDBusSession) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.connected = false
	s.closedCount++
	return nil
}

func TestDBusNotifierNotifyAndClose(t *testing.T) {
	session := &fakeDBusSession{connected: true, nextID: 42}
	n := newDBusNotifier(func() (dbusSession, error) {
		return session, nil
	})

	h, err := n.Notify(t.Context(), Message{
		Title: "Revaulter <approval>",
		Body:  "SSH auth <prod> & \"ops\"\nVerification code: 🐙 🐷 🔥 (K7F 3QX)",
	})
	require.NoError(t, err)
	require.NotNil(t, h)

	require.Len(t, session.notifyCalls, 1)
	call := session.notifyCalls[0]
	require.Equal(t, dbusAppName, call.appName)
	require.Equal(t, uint32(0), call.replacesID)
	require.Empty(t, call.appIcon)
	require.Equal(t, "Revaulter &lt;approval&gt;", call.summary)
	require.Equal(t, "SSH auth &lt;prod&gt; &amp; &#34;ops&#34;\nVerification code: 🐙 🐷 🔥 (K7F 3QX)", call.body)
	require.NotNil(t, call.actions)
	require.Empty(t, call.actions)
	require.NotNil(t, call.hints)
	require.Empty(t, call.hints)
	require.Equal(t, dbusExpireDefault, call.expireTimeout)

	err = h.Close(t.Context())
	require.NoError(t, err)
	require.Equal(t, []uint32{42}, session.closeNotif)

	// A zero notification ID should not call CloseNotification
	session.nextID = 0
	h2, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "body"})
	require.NoError(t, err)
	err = h2.Close(t.Context())
	require.NoError(t, err)
	require.Equal(t, []uint32{42}, session.closeNotif)

	err = n.Close()
	require.NoError(t, err)
	require.Equal(t, 1, session.closedCount)
}

func TestDBusNotifierReusesAndReconnectsSession(t *testing.T) {
	var connects atomic.Int32
	first := &fakeDBusSession{connected: true, nextID: 1}
	second := &fakeDBusSession{connected: true, nextID: 2}

	n := newDBusNotifier(func() (dbusSession, error) {
		if connects.Add(1) == 1 {
			return first, nil
		}
		return second, nil
	})

	// Two calls on a healthy session reuse the same connection
	_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "one"})
	require.NoError(t, err)
	_, err = n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "two"})
	require.NoError(t, err)
	require.Equal(t, int32(1), connects.Load())
	require.Len(t, first.notifyCalls, 2)

	// Disconnecting the first session causes the next Notify to reconnect cleanly
	first.mu.Lock()
	first.connected = false
	first.mu.Unlock()

	h, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "three"})
	require.NoError(t, err)
	require.Equal(t, int32(2), connects.Load())
	require.Equal(t, 1, first.closedCount)

	err = h.Close(t.Context())
	require.NoError(t, err)
	require.Equal(t, []uint32{2}, second.closeNotif)

	err = n.Close()
	require.NoError(t, err)
	require.Equal(t, 1, second.closedCount)
}

func TestDBusNotifierErrorsAndClosedState(t *testing.T) {
	t.Run("connect failure returns error without panicking", func(t *testing.T) {
		connectErr := errors.New("missing DBUS_SESSION_BUS_ADDRESS")
		n := newDBusNotifier(func() (dbusSession, error) {
			return nil, connectErr
		})

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "body"})
		require.ErrorIs(t, err, connectErr)
	})

	t.Run("notify after Close fails cleanly", func(t *testing.T) {
		n := newDBusNotifier(func() (dbusSession, error) {
			return &fakeDBusSession{connected: true, nextID: 1}, nil
		})

		err := n.Close()
		require.NoError(t, err)

		_, err = n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "body"})
		require.ErrorContains(t, err, "notifier is closed")
	})

	t.Run("connectSessionBus fails cleanly on missing session socket", func(t *testing.T) {
		missingBus := filepath.Join(t.TempDir(), "nonexistent-bus.sock")
		t.Setenv("DBUS_SESSION_BUS_ADDRESS", "unix:path="+missingBus)

		n := New(nil)
		defer n.Close()

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "body"})
		require.Error(t, err)
	})
}
