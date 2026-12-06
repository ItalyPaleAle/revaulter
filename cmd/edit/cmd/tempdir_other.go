//go:build !(darwin || dragonfly || freebsd || linux || netbsd || openbsd || windows)

package cmd

import (
	"errors"
	"io/fs"
	"os"
)

func lockFile(*os.File) error {
	return errors.ErrUnsupported
}

func ownedByCurrentUser(fs.FileInfo) bool {
	return false
}
