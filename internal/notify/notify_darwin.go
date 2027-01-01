//go:build darwin

package notify

import (
	"context"
	"log/slog"
	"os/exec"
	"strings"
)

// New returns a desktop notifier for macOS backed by osascript
func New(_ *slog.Logger) Notifier {
	return newOsascriptNotifier(runOsascript)
}

func runOsascript(ctx context.Context, stdin string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "osascript", args...)
	cmd.Stdin = strings.NewReader(stdin)

	return cmd.CombinedOutput()
}
