package notify

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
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
			want: strings.Repeat("a", MaxNoteLength-3) + "...",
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
		require.True(t, strings.HasSuffix(got, "..."))
	})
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
	adversarial := Message{
		Title: `-e " & (do shell script "id") & "`,
		Body:  "SSH auth \"quoted\" 'single' \\backslash\nVerification code: 🐙 🐷 🔥 (K7F 3QX)",
	}

	args := buildOsascriptArgs(adversarial)
	require.Equal(t, []string{
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		"--",
		adversarial.Title,
		adversarial.Body,
	}, args)

	// Confirm the script arguments never contain untrusted text
	for i := range 6 {
		require.NotContains(t, args[i], "do shell script")
		require.NotContains(t, args[i], "K7F")
	}
}

func TestOsascriptNotifier(t *testing.T) {
	t.Run("success invokes runner with argv args and returns noop handle", func(t *testing.T) {
		var gotArgs []string
		n := newOsascriptNotifier(func(_ context.Context, args ...string) ([]byte, error) {
			gotArgs = append([]string(nil), args...)
			return nil, nil
		})

		msg := FormatApprovalMessage("Git signature", "K7F 3QX", false)
		h, err := n.Notify(t.Context(), msg)
		require.NoError(t, err)
		require.NotNil(t, h)
		require.Equal(t, buildOsascriptArgs(msg), gotArgs)

		err = h.Close(t.Context())
		require.NoError(t, err)

		err = n.Close()
		require.NoError(t, err)
	})

	t.Run("error includes trimmed stderr output", func(t *testing.T) {
		n := newOsascriptNotifier(func(_ context.Context, _ ...string) ([]byte, error) {
			return []byte("execution error: not allowed\n"), errors.New("exit status 1")
		})

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "code"})
		require.ErrorContains(t, err, "osascript notification failed")
		require.ErrorContains(t, err, "execution error: not allowed")
	})

	t.Run("error without output still wraps underlying error", func(t *testing.T) {
		runErr := errors.New("executable file not found")
		n := newOsascriptNotifier(func(_ context.Context, _ ...string) ([]byte, error) {
			return nil, runErr
		})

		_, err := n.Notify(t.Context(), Message{Title: ApprovalTitle, Body: "code"})
		require.ErrorIs(t, err, runErr)
	})
}

type fakeHandle struct {
	closeFn func(ctx context.Context) error
	closed  atomic.Int32
}

func (h *fakeHandle) Close(ctx context.Context) error {
	h.closed.Add(1)
	if h.closeFn != nil {
		return h.closeFn(ctx)
	}
	return nil
}

type fakeNotifier struct {
	notifyFn func(ctx context.Context, msg Message) (Handle, error)
}

func (n *fakeNotifier) Notify(ctx context.Context, msg Message) (Handle, error) {
	return n.notifyFn(ctx, msg)
}

func (n *fakeNotifier) Close() error {
	return nil
}

func TestSendAsyncLifecycle(t *testing.T) {
	t.Run("dismisses handle after Notify completes and is idempotent", func(t *testing.T) {
		h := &fakeHandle{}
		n := &fakeNotifier{
			notifyFn: func(ctx context.Context, _ Message) (Handle, error) {
				_, hasDeadline := ctx.Deadline()
				require.True(t, hasDeadline, "Notify context must have a deadline")
				return h, nil
			},
		}

		p := SendAsync(n, Message{Title: ApprovalTitle, Body: "test"}, slog.New(slog.DiscardHandler))
		p.WaitNotified()
		require.Equal(t, int32(0), h.closed.Load())

		p.Dismiss()
		p.Dismiss()
		p.Wait()
		require.Equal(t, int32(1), h.closed.Load())
	})

	t.Run("dismiss while Notify is in flight closes handle once Notify returns", func(t *testing.T) {
		started := make(chan struct{})
		release := make(chan struct{})
		h := &fakeHandle{}
		n := &fakeNotifier{
			notifyFn: func(_ context.Context, _ Message) (Handle, error) {
				close(started)
				<-release
				return h, nil
			},
		}

		p := SendAsync(n, Message{Title: ApprovalTitle, Body: "test"}, slog.New(slog.DiscardHandler))
		<-started

		// Dismiss must return immediately without blocking on in-flight Notify
		p.Dismiss()
		require.Equal(t, int32(0), h.closed.Load())

		close(release)
		p.Wait()
		require.Equal(t, int32(1), h.closed.Load())
	})

	t.Run("notify error logs warning and does not fail caller", func(t *testing.T) {
		var logBuf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		n := &fakeNotifier{
			notifyFn: func(_ context.Context, _ Message) (Handle, error) {
				return nil, errors.New("no notification daemon")
			},
		}

		p := SendAsync(n, Message{Title: ApprovalTitle, Body: "test"}, log)
		p.WaitNotified()
		p.Dismiss()
		p.Wait()

		require.Contains(t, logBuf.String(), "Failed to send desktop notification")
		require.Contains(t, logBuf.String(), "no notification daemon")
	})

	t.Run("close error logs warning", func(t *testing.T) {
		var logBuf bytes.Buffer
		log := slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

		h := &fakeHandle{
			closeFn: func(_ context.Context) error {
				return errors.New("close failed")
			},
		}
		n := &fakeNotifier{
			notifyFn: func(_ context.Context, _ Message) (Handle, error) {
				return h, nil
			},
		}

		p := SendAsync(n, Message{Title: ApprovalTitle, Body: "test"}, log)
		p.WaitNotified()
		p.Dismiss()
		p.Wait()

		require.Contains(t, logBuf.String(), "Failed to dismiss desktop notification")
		require.Contains(t, logBuf.String(), "close failed")
	})

	t.Run("slow notifier hits short timeout without blocking caller", func(t *testing.T) {
		var gotErr error
		var mu sync.Mutex
		n := &fakeNotifier{
			notifyFn: func(ctx context.Context, _ Message) (Handle, error) {
				<-ctx.Done()
				mu.Lock()
				gotErr = ctx.Err()
				mu.Unlock()
				return nil, ctx.Err()
			},
		}

		p := sendAsyncWithTimeout(n, Message{Title: ApprovalTitle, Body: "test"}, 30*time.Millisecond, slog.New(slog.DiscardHandler))
		p.WaitNotified()
		p.Dismiss()
		p.Wait()

		mu.Lock()
		err := gotErr
		mu.Unlock()
		require.ErrorIs(t, err, context.DeadlineExceeded)
	})

	t.Run("nil notifier and nil pending are safe no-ops", func(t *testing.T) {
		p := SendAsync(nil, Message{Title: ApprovalTitle, Body: "test"}, nil)
		require.Nil(t, p)
		p.WaitNotified()
		p.Dismiss()
		p.Wait()
	})
}
