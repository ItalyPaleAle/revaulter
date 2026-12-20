//go:build linux

package notify

import (
	"context"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"sync"

	"github.com/godbus/dbus/v5"
)

const (
	dbusNotificationsDest       = "org.freedesktop.Notifications"
	dbusNotificationsPath       = dbus.ObjectPath("/org/freedesktop/Notifications")
	dbusNotifyMethod            = "org.freedesktop.Notifications.Notify"
	dbusCloseNotificationMethod = "org.freedesktop.Notifications.CloseNotification"
	dbusAppName                 = "Revaulter"
	// dbusExpireDefault (-1) delegates notification expiration to the notification daemon's default policy
	dbusExpireDefault = int32(-1)
)

// New returns a desktop notifier for Linux backed by D-Bus org.freedesktop.Notifications
func New(_ *slog.Logger) Notifier {
	return newDBusNotifier(connectSessionBus)
}

// escapeLinuxMarkup escapes HTML/XML special characters so notification daemons that parse markup render text literally
func escapeLinuxMarkup(s string) string {
	return html.EscapeString(s)
}

// dbusSession abstracts the subset of D-Bus operations needed by dbusNotifier for unit testing
type dbusSession interface {
	Notify(ctx context.Context, appName string, replacesID uint32, appIcon string, summary string, body string, actions []string, hints map[string]dbus.Variant, expireTimeout int32) (uint32, error)
	CloseNotification(ctx context.Context, id uint32) error
	Connected() bool
	Close() error
}

type godbusSession struct {
	conn *dbus.Conn
}

// connectSessionBus opens a private connection to an existing D-Bus session bus without attempting auto-launch
func connectSessionBus() (dbusSession, error) {
	conn, err := dbus.SessionBusPrivateNoAutoStartup()
	if err != nil {
		return nil, fmt.Errorf("connect to D-Bus session bus: %w", err)
	}

	err = conn.Auth(nil)
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("authenticate with D-Bus session bus: %w", err)
	}

	err = conn.Hello()
	if err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("initialize D-Bus session bus: %w", err)
	}

	return &godbusSession{conn: conn}, nil
}

func (s *godbusSession) Notify(ctx context.Context, appName string, replacesID uint32, appIcon string, summary string, body string, actions []string, hints map[string]dbus.Variant, expireTimeout int32) (uint32, error) {
	obj := s.conn.Object(dbusNotificationsDest, dbusNotificationsPath)
	call := obj.CallWithContext(
		ctx,
		dbusNotifyMethod,
		0,
		appName,
		replacesID,
		appIcon,
		summary,
		body,
		actions,
		hints,
		expireTimeout,
	)

	var id uint32
	err := call.Store(&id)
	if err != nil {
		return 0, fmt.Errorf("D-Bus Notify call failed: %w", err)
	}

	return id, nil
}

func (s *godbusSession) CloseNotification(ctx context.Context, id uint32) error {
	obj := s.conn.Object(dbusNotificationsDest, dbusNotificationsPath)
	call := obj.CallWithContext(ctx, dbusCloseNotificationMethod, 0, id)
	err := call.Err
	if errors.Is(err, dbus.ErrClosed) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("D-Bus CloseNotification call failed: %w", err)
	}

	return nil
}

func (s *godbusSession) Connected() bool {
	return s.conn.Connected()
}

func (s *godbusSession) Close() error {
	return s.conn.Close()
}

type dbusNotifier struct {
	connect func() (dbusSession, error)

	mu      sync.Mutex
	session dbusSession
	closed  bool
}

func newDBusNotifier(connect func() (dbusSession, error)) *dbusNotifier {
	return &dbusNotifier{
		connect: connect,
	}
}

func (n *dbusNotifier) getSession() (dbusSession, error) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.closed {
		return nil, errors.New("notifier is closed")
	}

	if n.session != nil && n.session.Connected() {
		return n.session, nil
	}

	if n.session != nil {
		_ = n.session.Close()
		n.session = nil
	}

	session, err := n.connect()
	if err != nil {
		return nil, err
	}

	n.session = session
	return session, nil
}

func (n *dbusNotifier) dropSession(session dbusSession) {
	n.mu.Lock()
	defer n.mu.Unlock()

	if n.session == session {
		_ = n.session.Close()
		n.session = nil
	}
}

func (n *dbusNotifier) Notify(ctx context.Context, msg Message) (Handle, error) {
	session, err := n.getSession()
	if err != nil {
		return nil, err
	}

	id, err := session.Notify(
		ctx,
		dbusAppName,
		0,
		"",
		escapeLinuxMarkup(msg.Title),
		escapeLinuxMarkup(msg.Body),
		[]string{},
		map[string]dbus.Variant{},
		dbusExpireDefault,
	)
	if err != nil {
		if !session.Connected() {
			n.dropSession(session)
		}
		return nil, err
	}

	if id == 0 {
		return noopHandle{}, nil
	}

	return &dbusHandle{
		session: session,
		id:      id,
	}, nil
}

func (n *dbusNotifier) Close() error {
	n.mu.Lock()
	n.closed = true
	session := n.session
	n.session = nil
	n.mu.Unlock()

	if session == nil {
		return nil
	}

	return session.Close()
}

type dbusHandle struct {
	session dbusSession
	id      uint32
}

func (h *dbusHandle) Close(ctx context.Context) error {
	if h == nil || h.id == 0 || h.session == nil {
		return nil
	}

	if !h.session.Connected() {
		return nil
	}

	return h.session.CloseNotification(ctx, h.id)
}
