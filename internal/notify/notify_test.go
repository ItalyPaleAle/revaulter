package notify

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
	"unicode/utf8"

	"github.com/stretchr/testify/require"
)

func TestSanitizeNote(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{
			name: "plain note unchanged",
			in:   "SSH auth laptop as deploy",
			want: "SSH auth laptop as deploy",
		},
		{
			name: "replaces newlines and tabs with single spaces",
			in:   "SSH auth\r\nFake line\tmore\u2028sep\u2029para",
			want: "SSH auth Fake line more sep para",
		},
		{
			name: "collapses repeated whitespace and trims edges",
			in:   "  \n\t  SSH   auth   as   alice \r\n ",
			want: "SSH auth as alice",
		},
		{
			name: "strips control characters",
			in:   "SSH\x00\x07\x1bauth\x7f\u0085test",
			want: "SSHauthtest",
		},
		{
			name: "strips unicode bidi control characters",
			in:   "SSH \u202eauth\u202c \u2066deploy\u2069\u200e\u200f\u061c",
			want: "SSH auth deploy",
		},
		{
			name: "only whitespace and control chars becomes empty",
			in:   "\x00\r\n\t  \x1b",
			want: "",
		},
		{
			name: "exact max length is not truncated",
			in:   strings.Repeat("a", MaxNoteLength),
			want: strings.Repeat("a", MaxNoteLength),
		},
		{
			name: "over max length is truncated with ellipsis",
			in:   strings.Repeat("a", MaxNoteLength+25),
			want: strings.Repeat("a", MaxNoteLength-1) + "…",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, SanitizeNote(tc.in))
		})
	}

	t.Run("truncates multi-byte UTF-8 on rune boundary", func(t *testing.T) {
		in := strings.Repeat("é", MaxNoteLength+10)
		got := SanitizeNote(in)
		require.True(t, utf8.ValidString(got))
		require.Equal(t, MaxNoteLength, utf8.RuneCountInString(got))
		require.True(t, strings.HasSuffix(got, "…"))
	})
}

func TestTruncateRunes(t *testing.T) {
	tests := []struct {
		name     string
		in       string
		maxRunes int
		want     string
	}{
		{name: "zero max returns empty", in: "hello", maxRunes: 0, want: ""},
		{name: "negative max returns empty", in: "hello", maxRunes: -1, want: ""},
		{name: "shorter than max unchanged", in: "hello", maxRunes: 10, want: "hello"},
		{name: "exact rune length unchanged", in: "ééé", maxRunes: 3, want: "ééé"},
		{name: "max 1 keeps first rune without ellipsis", in: "éé", maxRunes: 1, want: "é"},
		{name: "max 2 keeps first rune and ellipsis", in: "ééé", maxRunes: 2, want: "é…"},
		{name: "ascii truncated with single-rune ellipsis", in: "abcdef", maxRunes: 4, want: "abc…"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			require.Equal(t, tc.want, truncateRunes(tc.in, tc.maxRunes))
		})
	}
}

func TestFormatApprovalMessage(t *testing.T) {
	t.Run("includes sanitized note and verification code", func(t *testing.T) {
		msg := FormatApprovalMessage("SSH auth\nlaptop\x00 as deploy", "🐙 🐷 🔥 (K7F 3QX)", false)
		require.Equal(t, ApprovalTitle, msg.Title)
		require.Equal(t, "SSH auth laptop as deploy\nVerification code: 🐙 🐷 🔥 (K7F 3QX)", msg.Body)
	})

	t.Run("omits note when hideNote is true", func(t *testing.T) {
		msg := FormatApprovalMessage("SSH auth secret-host as deploy", "🐙 🐷 🔥 (K7F 3QX)", true)
		require.Equal(t, ApprovalTitle, msg.Title)
		require.Equal(t, "Verification code: 🐙 🐷 🔥 (K7F 3QX)", msg.Body)
	})

	t.Run("omits note when empty or control-only", func(t *testing.T) {
		msg := FormatApprovalMessage(" \r\n\x00 ", "🐙 🐷 🔥 (K7F 3QX)", false)
		require.Equal(t, ApprovalTitle, msg.Title)
		require.Equal(t, "Verification code: 🐙 🐷 🔥 (K7F 3QX)", msg.Body)
	})

	t.Run("handles empty verification code", func(t *testing.T) {
		msg := FormatApprovalMessage("Git signature", "", false)
		require.Equal(t, ApprovalTitle, msg.Title)
		require.Equal(t, "Git signature", msg.Body)
	})
}

func TestBuildOsascriptArgs(t *testing.T) {
	title := `-e " & (do shell script "id") & "`

	args := buildOsascriptArgs(title)

	// The title comes right after "--", so osascript never reads it as an option
	require.Equal(t, []string{"--", title}, args[len(args)-2:])

	// The script itself never contains the title
	for _, arg := range args[:len(args)-2] {
		require.NotContains(t, arg, "do shell script")
	}
}

func TestOsascriptNotifier(t *testing.T) {
	t.Run("sends the body through standard input only", func(t *testing.T) {
		var gotArgs []string
		var gotStdin string
		n := newOsascriptNotifier(func(_ context.Context, stdin string, args ...string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			gotStdin = stdin
			return nil, nil
		})

		msg := FormatApprovalMessage("SSH auth as deploy", "🐙 🐷 🔥 (K7F 3QX)", false)
		h, err := n.Notify(t.Context(), msg)
		require.NoError(t, err)
		require.NotNil(t, h)
		require.Equal(t, buildOsascriptArgs(msg.Title), gotArgs)
		require.Equal(t, msg.Body, gotStdin)

		// Other users can read the arguments with ps
		for _, arg := range gotArgs {
			require.NotContains(t, arg, "K7F 3QX")
			require.NotContains(t, arg, "deploy")
		}

		err = h.Close(t.Context())
		require.NoError(t, err)

		err = n.Close()
		require.NoError(t, err)
	})

	t.Run("error includes trimmed stderr output", func(t *testing.T) {
		n := newOsascriptNotifier(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return []byte("execution error: not allowed\n"), errors.New("exit status 1")
		})

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "code"})
		require.ErrorContains(t, err, "osascript notification failed")
		require.ErrorContains(t, err, "execution error: not allowed")
	})

	t.Run("error without output still wraps underlying error", func(t *testing.T) {
		runErr := errors.New("executable file not found")
		n := newOsascriptNotifier(func(_ context.Context, _ string, _ ...string) ([]byte, error) {
			return nil, runErr
		})

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "code"})
		require.ErrorIs(t, err, runErr)
	})
}

type fakeHandle struct {
	closeErr error
	closed   atomic.Int32
}

func (h *fakeHandle) Close(ctx context.Context) error {
	_, hasDeadline := ctx.Deadline()
	if !hasDeadline {
		return errors.New("the context has no deadline")
	}

	h.closed.Add(1)
	return h.closeErr
}

type fakeNotifier struct {
	notifyFn func(ctx context.Context, msg Message) (Handle, error)
	closeFn  func() error
}

func (n *fakeNotifier) Notify(ctx context.Context, msg Message) (Handle, error) {
	return n.notifyFn(ctx, msg)
}

func (n *fakeNotifier) Close() error {
	if n.closeFn != nil {
		return n.closeFn()
	}

	return nil
}

// newBufferLogger returns a logger, and a function that returns what was logged as a warning or above
func newBufferLogger() (*slog.Logger, func() string) {
	var buf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelWarn}))
	return log, buf.String
}

func TestSender(t *testing.T) {
	msg := Message{Title: ApprovalTitle, Body: "test"}

	t.Run("keeps the notification open until it's dismissed", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			h := &fakeHandle{}
			s := NewSender(&fakeNotifier{
				notifyFn: func(_ context.Context, got Message) (Handle, error) {
					if got != msg {
						return nil, errors.New("unexpected message")
					}
					return h, nil
				},
			}, log)

			p := s.Send(msg)
			time.Sleep(5 * time.Minute)
			synctest.Wait()
			require.Equal(t, int32(0), h.closed.Load())

			p.Dismiss()
			p.Dismiss()
			synctest.Wait()
			require.Equal(t, int32(1), h.closed.Load())

			err := s.Close()
			require.NoError(t, err)
			require.Equal(t, int32(1), h.closed.Load())
			require.Empty(t, logged())
		})
	})

	t.Run("dismisses a notification that was slow to appear", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			h := &fakeHandle{}
			s := NewSender(&fakeNotifier{
				notifyFn: func(ctx context.Context, _ Message) (Handle, error) {
					select {
					case <-time.After(10 * time.Second):
						return h, nil
					case <-ctx.Done():
						return nil, ctx.Err()
					}
				},
			}, log)

			// The request completes while the notification is still being sent
			start := time.Now()
			p := s.Send(msg)
			p.Dismiss()
			require.Zero(t, time.Since(start))
			synctest.Wait()
			require.Equal(t, int32(0), h.closed.Load())

			time.Sleep(10 * time.Second)
			synctest.Wait()
			require.Equal(t, int32(1), h.closed.Load())
			require.Empty(t, logged())
		})
	})

	t.Run("gives up on a notification that is never delivered", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			s := NewSender(&fakeNotifier{
				notifyFn: func(ctx context.Context, _ Message) (Handle, error) {
					<-ctx.Done()
					return nil, ctx.Err()
				},
			}, log)

			p := s.Send(msg)
			time.Sleep(notifyTimeout)
			synctest.Wait()
			require.Contains(t, logged(), "Failed to send desktop notification")
			require.Contains(t, logged(), context.DeadlineExceeded.Error())

			p.Dismiss()
			err := s.Close()
			require.NoError(t, err)
		})
	})

	t.Run("logs a warning when dismissing fails", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			h := &fakeHandle{closeErr: errors.New("close failed")}
			s := NewSender(&fakeNotifier{
				notifyFn: func(_ context.Context, _ Message) (Handle, error) {
					return h, nil
				},
			}, log)

			s.Send(msg).Dismiss()
			synctest.Wait()
			require.Contains(t, logged(), "Failed to dismiss desktop notification")
			require.Contains(t, logged(), "close failed")
		})
	})

	t.Run("accepts a notifier that returns no handle", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			s := NewSender(&fakeNotifier{
				notifyFn: func(_ context.Context, _ Message) (Handle, error) {
					return nil, nil
				},
			}, log)

			s.Send(msg).Dismiss()
			err := s.Close()
			require.NoError(t, err)
			require.Empty(t, logged())
		})
	})

	t.Run("dismissing a nil notification does nothing", func(t *testing.T) {
		var p *Pending
		p.Dismiss()
	})
}

func TestSenderClose(t *testing.T) {
	msg := Message{Title: ApprovalTitle, Body: "test"}

	t.Run("dismisses open notifications before closing the notifier", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			log, logged := newBufferLogger()
			opened := &fakeHandle{}
			sending := &fakeHandle{}
			handles := make(chan *fakeHandle, 2)
			handles <- opened

			closedFirst := false
			s := NewSender(&fakeNotifier{
				notifyFn: func(_ context.Context, _ Message) (Handle, error) {
					return <-handles, nil
				},
				closeFn: func() error {
					closedFirst = opened.closed.Load() == 0 || sending.closed.Load() == 0
					return nil
				},
			}, log)

			// One notification is on screen, and another is still being sent when the sender is closed
			s.Send(msg)
			synctest.Wait()
			s.Send(msg)
			go func() {
				time.Sleep(time.Second)
				handles <- sending
			}()

			err := s.Close()
			require.NoError(t, err)
			require.Equal(t, int32(1), opened.closed.Load())
			require.Equal(t, int32(1), sending.closed.Load())
			require.False(t, closedFirst, "the notifier was closed before the notifications were dismissed")
			require.Empty(t, logged())
		})
	})

	t.Run("returns the notifier's error, and only once", func(t *testing.T) {
		closeErr := errors.New("close failed")
		s := NewSender(&fakeNotifier{
			closeFn: func() error {
				return closeErr
			},
		}, slog.New(slog.DiscardHandler))

		err := s.Close()
		require.ErrorIs(t, err, closeErr)
		err = s.Close()
		require.NoError(t, err)
	})

	t.Run("does not send after closing", func(t *testing.T) {
		var sent atomic.Int32
		s := NewSender(&fakeNotifier{
			notifyFn: func(_ context.Context, _ Message) (Handle, error) {
				sent.Add(1)
				return nil, nil
			},
		}, slog.New(slog.DiscardHandler))

		err := s.Close()
		require.NoError(t, err)

		p := s.Send(msg)
		require.Nil(t, p)
		p.Dismiss()
		require.Zero(t, sent.Load())
	})

	t.Run("does not block when the notifier is stuck", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			// This notifier ignores its context, and blocks in both methods
			release := make(chan struct{})
			defer close(release)
			s := NewSender(&fakeNotifier{
				notifyFn: func(_ context.Context, _ Message) (Handle, error) {
					<-release
					return nil, nil
				},
				closeFn: func() error {
					<-release
					return nil
				},
			}, slog.New(slog.DiscardHandler))

			s.Send(msg)

			start := time.Now()
			err := s.Close()
			require.ErrorContains(t, err, "timed out")
			require.Equal(t, closeTimeout, time.Since(start))
		})
	})
}
