//go:build darwin || dragonfly || freebsd || linux || netbsd || openbsd

package cmd

import (
	"errors"
	"io/fs"
	"os"
	"syscall"
)

// lockFile acquires a non-blocking exclusive lock on f, or returns errLocked
func lockFile(f *os.File) error {
	err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- file descriptors fit in an int
	if errors.Is(err, syscall.EWOULDBLOCK) {
		return errLocked
	}

	return err
}

func ownedByCurrentUser(info fs.FileInfo) bool {
	st, ok := info.Sys().(*syscall.Stat_t)
	return ok && int64(st.Uid) == int64(os.Getuid())
}
