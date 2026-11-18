//go:build windows

package cmd

import (
	"errors"
	"io/fs"
	"os"

	"golang.org/x/sys/windows"
)

// lockFile acquires a non-blocking exclusive lock on f, or returns errLocked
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

// Windows gives each user a private temp directory, so no extra ownership check is needed
func ownedByCurrentUser(fs.FileInfo) bool {
	return true
}
