//go:build windows

package cmd

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// lockFile takes an exclusive lock on the file without waiting, and returns errLocked if another process holds it
// The lock is released when the file is closed, or when the process exits
func lockFile(f *os.File) error {
	// Lock the first byte, which works even though the file is empty
	err := windows.LockFileEx(
		windows.Handle(f.Fd()),
		windows.LOCKFILE_EXCLUSIVE_LOCK|windows.LOCKFILE_FAIL_IMMEDIATELY,
		0, 1, 0,
		new(windows.Overlapped),
	)
	if errors.Is(err, windows.ERROR_LOCK_VIOLATION) {
		return errLocked
	}

	return err
}

// ownedByCurrentUser reports whether the file belongs to the user running this process
// On Windows, the temporary directory is already private to each user
func ownedByCurrentUser(fs.FileInfo) bool {
	return true
}
