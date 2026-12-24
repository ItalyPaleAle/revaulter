package notify

import (
	"context"
	"errors"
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

	// notifyTimeout bounds how long sending a notification may take
	// It's long because a notification that appears after its call timed out can't be dismissed, and sending never delays the request
	notifyTimeout = 30 * time.Second

	// dismissTimeout bounds how long dismissing a notification may take
	dismissTimeout = 3 * time.Second

	// closeTimeout bounds how long Sender.Close may take, so a stuck desktop service can't keep the process from exiting
	closeTimeout = 3 * time.Second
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

// Sender sends notifications in the background, and dismisses them once their request completes or the sender is closed
type Sender struct {
	notifier Notifier
	log      *slog.Logger

	mu      sync.Mutex
	closed  bool
	closing chan struct{}
	wg      sync.WaitGroup
}

// NewSender returns a Sender that delivers notifications with notifier
// The Sender owns notifier, and closes it in Close
func NewSender(notifier Notifier, log *slog.Logger) *Sender {
	return &Sender{
		notifier: notifier,
		log:      log,
		closing:  make(chan struct{}),
	}
}

// Send shows msg in the background and returns immediately
// Failures are logged as warnings
// The caller must call Dismiss on the returned value once the request completes
func (s *Sender) Send(msg Message) *Pending {
	// Holding the lock guarantees that Close waits for every delivery that was started
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.closed {
		return nil
	}

	p := &Pending{
		dismissed: make(chan struct{}),
	}
	s.wg.Go(func() {
		s.deliver(p, msg)
	})

	return p
}

// deliver sends msg, then waits until it can be dismissed
func (s *Sender) deliver(p *Pending, msg Message) {
	ctx, cancel := context.WithTimeout(context.Background(), notifyTimeout)
	handle, err := s.notifier.Notify(ctx, msg)
	cancel()
	if err != nil {
		s.log.Warn("Failed to send desktop notification", slog.Any("error", err))
		return
	}

	if handle == nil {
		return
	}

	select {
	case <-p.dismissed:
	case <-s.closing:
	}

	ctx, cancel = context.WithTimeout(context.Background(), dismissTimeout)
	err = handle.Close(ctx)
	cancel()
	if err != nil {
		s.log.Warn("Failed to dismiss desktop notification", slog.Any("error", err))
	}
}

// Close dismisses the notifications that are still open, then closes the notifier
// It gives up after closeTimeout, even if the notifier is stuck
func (s *Sender) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	close(s.closing)
	s.mu.Unlock()

	done := make(chan error, 1)
	go func() {
		s.wg.Wait()
		done <- s.notifier.Close()
	}()

	timer := time.NewTimer(closeTimeout)
	defer timer.Stop()

	select {
	case err := <-done:
		return err
	case <-timer.C:
		return errors.New("timed out dismissing the open notifications")
	}
}

// Pending is a notification sent with Sender.Send
type Pending struct {
	once      sync.Once
	dismissed chan struct{}
}

// Dismiss removes the notification from the screen if the platform supports it, or as soon as it's delivered if it's still being sent
// It never blocks, and is safe to call multiple times and on a nil receiver
func (p *Pending) Dismiss() {
	if p == nil {
		return
	}

	p.once.Do(func() {
		close(p.dismissed)
	})
}
