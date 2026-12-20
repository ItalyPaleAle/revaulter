//go:build !linux && !darwin

package notify

import (
	"context"
	"log/slog"
)

// noopNotifier is used on platforms where desktop notifications are not supported
type noopNotifier struct{}

// New logs a warning and returns a no-op notifier on unsupported operating systems
func New(log *slog.Logger) Notifier {
	if log != nil {
		log.Warn("Desktop notifications are not supported on this operating system")
	}

	return noopNotifier{}
}

func (noopNotifier) Notify(_ context.Context, _ Message) (Handle, error) {
	return noopHandle{}, nil
}

func (noopNotifier) Close() error {
	return nil
}
