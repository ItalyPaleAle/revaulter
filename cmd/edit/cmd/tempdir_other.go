//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package cmd

import (
	"errors"
	"io/fs"
	"os"
)

// lockFile isn't supported on this platform, so directories left behind by earlier sessions are never deleted
func lockFile(*os.File) error {
	return errors.ErrUnsupported
}

// ownedByCurrentUser can't tell who owns a file on this platform
func ownedByCurrentUser(fs.FileInfo) bool {
	return false
}
