package notify

import (
	"context"
	"log/slog"
	"strings"
	"sync"
	"time"
	"unicode"
)

const (
	// ApprovalTitle is the title shown on desktop notifications for pending approval requests
	ApprovalTitle = "Revaulter approval"

	// MaxNoteLength is the maximum number of runes kept from a note in a desktop notification
	MaxNoteLength = 120

	// defaultTimeout bounds how long a notification send or dismiss call may run
	defaultTimeout = 3 * time.Second
)

// Message holds the plain-text title and body for a desktop notification
// Platform backends apply any transport-specific escaping they need
type Message struct {
	Title string
	Body  string
}

// Handle represents a displayed desktop notification that can be dismissed when the request finishes
type Handle interface {
	Close(ctx context.Context) error
}

// Notifier delivers desktop notifications for pending approval requests
type Notifier interface {
	Notify(ctx context.Context, msg Message) (Handle, error)
	Close() error
}

// noopHandle is returned by backends that cannot programmatically dismiss notifications
type noopHandle struct{}

func (noopHandle) Close(_ context.Context) error {
	return nil
}

// SanitizeNote cleans an untrusted note for display in a desktop notification
// Line breaks and tabs are replaced with spaces, control and bidirectional override characters are stripped, runs of spaces are collapsed, and excessively long text is truncated
func SanitizeNote(note string) string {
	var b strings.Builder
	b.Grow(len(note))

	lastWasSpace := true
	for _, r := range note {
		switch {
		case r == '\r' || r == '\n' || r == '\t' || r == '\u2028' || r == '\u2029' || r == ' ':
			if !lastWasSpace {
				b.WriteByte(' ')
				lastWasSpace = true
			}
		case unicode.IsControl(r) || isBidiControl(r):
			continue
		default:
			b.WriteRune(r)
			lastWasSpace = false
		}
	}

	cleaned := strings.TrimRight(b.String(), " ")
	return truncateRunes(cleaned, MaxNoteLength)
}

// isBidiControl reports whether r is a Unicode bidirectional control character that could reorder displayed text
func isBidiControl(r rune) bool {
	return (r >= 0x202A && r <= 0x202E) ||
		(r >= 0x2066 && r <= 0x2069) ||
		r == 0x200E ||
		r == 0x200F ||
		r == 0x061C
}

// truncateRunes caps s to maxRunes runes, ending with "..." when truncated
func truncateRunes(s string, maxRunes int) string {
	if maxRunes <= 0 {
		return ""
	}

	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}

	if maxRunes <= 3 {
		return string(runes[:maxRunes])
	}

	return string(runes[:maxRunes-3]) + "..."
}

// FormatApprovalMessage builds the desktop notification for an approval request
// When hideNote is true or note is empty after sanitization, only the verification code is shown
func FormatApprovalMessage(note string, verificationCode string, hideNote bool) Message {
	code := SanitizeNote(verificationCode)

	var cleanNote string
	if !hideNote {
		cleanNote = SanitizeNote(note)
	}

	var body string
	switch {
	case cleanNote != "" && code != "":
		body = cleanNote + "\nVerification code: " + code
	case code != "":
		body = "Verification code: " + code
	default:
		body = cleanNote
	}

	return Message{
		Title: ApprovalTitle,
		Body:  body,
	}
}

// Pending tracks an asynchronous notification delivery so it can be dismissed once the request completes, even if delivery is still in flight
type Pending struct {
	mu          sync.Mutex
	handle      Handle
	notified    bool
	dismissed   bool
	notifyDone  chan struct{}
	dismissDone chan struct{}
	timeout     time.Duration
	log         *slog.Logger
}

// SendAsync dispatches msg on notifier in a background goroutine with a short timeout
// Notification failures are logged as warnings and never block or fail the caller
func SendAsync(notifier Notifier, msg Message, log *slog.Logger) *Pending {
	return sendAsyncWithTimeout(notifier, msg, defaultTimeout, log)
}

func sendAsyncWithTimeout(notifier Notifier, msg Message, timeout time.Duration, log *slog.Logger) *Pending {
	if notifier == nil {
		return nil
	}

	if timeout <= 0 {
		timeout = defaultTimeout
	}

	p := &Pending{
		notifyDone:  make(chan struct{}),
		dismissDone: make(chan struct{}),
		timeout:     timeout,
		log:         log,
	}

	go p.deliver(notifier, msg)

	return p
}

func (p *Pending) deliver(notifier Notifier, msg Message) {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	handle, err := notifier.Notify(ctx, msg)
	cancel()

	if err != nil {
		if p.log != nil {
			p.log.Warn("Failed to send desktop notification", slog.Any("error", err))
		}

		p.mu.Lock()
		p.notified = true
		p.mu.Unlock()

		close(p.notifyDone)
		close(p.dismissDone)
		return
	}

	if handle == nil {
		handle = noopHandle{}
	}

	p.mu.Lock()
	p.handle = handle
	p.notified = true
	shouldClose := p.dismissed
	p.mu.Unlock()

	close(p.notifyDone)

	if shouldClose {
		p.closeHandle(handle)
		close(p.dismissDone)
	}
}

// Dismiss closes the notification if supported by the platform
// It is safe to call on a nil receiver, safe to call multiple times, and never blocks the caller
func (p *Pending) Dismiss() {
	if p == nil {
		return
	}

	p.mu.Lock()
	if p.dismissed {
		p.mu.Unlock()
		return
	}
	p.dismissed = true
	notified := p.notified
	handle := p.handle
	p.mu.Unlock()

	if !notified {
		// Delivery is still in flight; deliver() will close the handle once Notify returns
		return
	}

	if handle == nil {
		// Delivery failed and already closed dismissDone
		return
	}

	go func() {
		p.closeHandle(handle)
		close(p.dismissDone)
	}()
}

func (p *Pending) closeHandle(handle Handle) {
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	err := handle.Close(ctx)
	cancel()
	if err != nil && p.log != nil {
		p.log.Warn("Failed to dismiss desktop notification", slog.Any("error", err))
	}
}

// WaitNotified blocks until the asynchronous Notify call completes
func (p *Pending) WaitNotified() {
	if p == nil {
		return
	}
	<-p.notifyDone
}

// Wait blocks until both delivery and any triggered dismissal have completed
// Callers must invoke Dismiss before Wait
func (p *Pending) Wait() {
	if p == nil {
		return
	}
	<-p.dismissDone
}
