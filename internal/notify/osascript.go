package notify

import (
	"context"
	"fmt"
	"strings"
)

// osascriptRunner executes osascript with the given standard input and arguments, and returns combined output
type osascriptRunner func(ctx context.Context, stdin string, args ...string) ([]byte, error)

// osascriptNotifier sends macOS notifications by invoking osascript directly without a shell
// The title and body are passed as data, never as part of the script, so untrusted text can never inject AppleScript
// The body has the verification code, so it's sent through standard input: other users on the same Mac can read a process's arguments
type osascriptNotifier struct {
	run osascriptRunner
}

func newOsascriptNotifier(run osascriptRunner) *osascriptNotifier {
	return &osascriptNotifier{
		run: run,
	}
}

// buildOsascriptArgs builds the argument vector for a script that reads the notification's body from standard input
// Using "on run argv" with "--" guarantees that the title is treated strictly as a string argument even if it contains quotes, backslashes, or leading dashes
func buildOsascriptArgs(title string) []string {
	return []string{
		// Foundation is needed to read standard input as UTF-8 regardless of the locale
		"-e", `use framework "Foundation"`,
		"-e", "use scripting additions",
		"-e", "on run argv",
		"-e", "set input to current application's NSFileHandle's fileHandleWithStandardInput()'s readDataToEndOfFile()",
		"-e", "set message to (current application's NSString's alloc()'s initWithData:input encoding:(current application's NSUTF8StringEncoding)) as text",
		"-e", "display notification message with title (item 1 of argv)",
		"-e", "end run",
		"--",
		title,
	}
}

func (n *osascriptNotifier) Notify(ctx context.Context, msg Message) (Handle, error) {
	args := buildOsascriptArgs(msg.Title)
	out, err := n.run(ctx, msg.Body, args...)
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
