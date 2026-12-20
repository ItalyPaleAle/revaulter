//go:build darwin

package notify

import (
	"context"
	"log/slog"
	"os/exec"
)

// New returns a desktop notifier for macOS backed by osascript
func New(_ *slog.Logger) Notifier {
	return newOsascriptNotifier(runOsascript)
}

func runOsascript(ctx context.Context, args ...string) ([]byte, error) {
	return exec.CommandContext(ctx, "osascript", args...).CombinedOutput()
}
