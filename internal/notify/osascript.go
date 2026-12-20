package notify

import (
	"context"
	"fmt"
	"strings"
)

// osascriptRunner executes osascript with the given arguments and returns combined output
type osascriptRunner func(ctx context.Context, args ...string) ([]byte, error)

// osascriptNotifier sends macOS notifications by invoking osascript directly without a shell
// Title and body are passed via argv to an "on run argv" handler so untrusted text can never inject AppleScript
type osascriptNotifier struct {
	run osascriptRunner
}

func newOsascriptNotifier(run osascriptRunner) *osascriptNotifier {
	return &osascriptNotifier{
		run: run,
	}
}

// buildOsascriptArgs builds the argument vector for osascript
// Using "on run argv" with "--" guarantees that title and body are treated strictly as string arguments even if they contain quotes, backslashes, or leading dashes
func buildOsascriptArgs(msg Message) []string {
	return []string{
		"-e", "on run argv",
		"-e", "display notification (item 2 of argv) with title (item 1 of argv)",
		"-e", "end run",
		"--",
		msg.Title,
		msg.Body,
	}
}

func (n *osascriptNotifier) Notify(ctx context.Context, msg Message) (Handle, error) {
	args := buildOsascriptArgs(msg)
	out, err := n.run(ctx, args...)
	if err != nil {
		detail := strings.TrimSpace(string(out))
		if detail != "" {
			return nil, fmt.Errorf("osascript notification failed: %w: %s", err, detail)
		}
		return nil, fmt.Errorf("osascript notification failed: %w", err)
	}

	return noopHandle{}, nil
}

func (n *osascriptNotifier) Close() error {
	return nil
}
