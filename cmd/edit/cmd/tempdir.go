package cmd

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const (
	tempDirPrefix   = "revaulter-edit-"
	tempDirLockName = ".revaulter-edit.lock"

	// staleTempDirMinAge prevents cleanup from racing a new session between creating and locking its lock file
	staleTempDirMinAge = time.Minute
)

var errLocked = errors.New("the file is locked by another process")

// privateTempDir holds the decrypted file for a single edit session
type privateTempDir struct {
	path string
	// Held with an exclusive lock while the session runs, or nil if locking failed
	lock *os.File
}

// tempDirBases returns candidate parent directories, preferring tmpfs mounts (XDG_RUNTIME_DIR, /dev/shm) over os.TempDir() to avoid writing plaintext to disk
func tempDirBases() []string {
	bases := make([]string, 0, 3)

	xdg := os.Getenv("XDG_RUNTIME_DIR")
	if xdg != "" {
		bases = append(bases, xdg)
	}

	if runtime.GOOS == "linux" {
		bases = append(bases, "/dev/shm")
	}

	bases = append(bases, os.TempDir())

	return bases
}

// newPrivateTempDir creates and locks a temp directory in the first usable base directory
func newPrivateTempDir(log *slog.Logger, bases []string) (*privateTempDir, error) {
	var errs []error
	for _, base := range bases {
		path, err := os.MkdirTemp(base, tempDirPrefix)
		if err != nil {
			errs = append(errs, err)
			continue
		}

		dir := &privateTempDir{path: path}
		dir.lock, err = lockTempDir(path)
		if err != nil {
			log.Debug("Failed to lock the temporary directory, so if this session doesn't exit cleanly, the next one won't delete the directory", slog.String("dir", path), slog.Any("error", err))
		}

		return dir, nil
	}

	return nil, fmt.Errorf("failed to create a temporary directory: %w", errors.Join(errs...))
}

// lockTempDir creates and locks the session lock file in dir
// If locking fails, it removes the lock file so cleanup won't treat dir as stale while this session runs
func lockTempDir(dir string) (*os.File, error) {
	path := filepath.Join(dir, tempDirLockName)
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600) // #nosec G304 -- the path is inside the directory this session created
	if err != nil {
		return nil, err
	}

	err = lockFile(f)
	if err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}

	return f, nil
}

// remove wipes all files in d, closes the lock, and deletes the directory
func (d *privateTempDir) remove() error {
	// Wipe every file in the directory, including any backups created by the editor
	wipeErr := wipeFiles(d.path)

	// Close the lock file first so Windows allows deleting it
	if d.lock != nil {
		_ = d.lock.Close()
		d.lock = nil
	}

	return errors.Join(wipeErr, os.RemoveAll(d.path))
}

// removeStaleTempDirs wipes and deletes unlocked session directories left by crashed processes
// Directories without a lock file are skipped so sessions from older versions or filesystems without locking aren't deleted
func removeStaleTempDirs(log *slog.Logger, bases []string) {
	for _, base := range bases {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}

		for _, e := range entries {
			if !e.IsDir() || !strings.HasPrefix(e.Name(), tempDirPrefix) {
				continue
			}

			path := filepath.Join(base, e.Name())
			dir := openStaleTempDir(path)
			if dir == nil {
				continue
			}

			err = dir.remove()
			if err != nil {
				log.Warn("Failed to delete a temporary directory left behind by an earlier session, which may still contain decrypted contents", slog.String("dir", path), slog.Any("error", err))
				continue
			}

			log.Info("Deleted a temporary directory left behind by an earlier session that didn't exit cleanly", slog.String("dir", path))
		}
	}
}

// openStaleTempDir locks and returns path if it belongs to a dead session, or nil otherwise
func openStaleTempDir(path string) *privateTempDir {
	// Skip symlinks and directories owned by other users in shared paths like /tmp
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !ownedByCurrentUser(info) {
		return nil
	}

	f, err := os.OpenFile(filepath.Join(path, tempDirLockName), os.O_RDWR, 0) // #nosec G304 -- the directory belongs to the current user
	if err != nil {
		return nil
	}

	lockInfo, err := f.Stat()
	if err != nil || time.Since(lockInfo.ModTime()) < staleTempDirMinAge {
		_ = f.Close()
		return nil
	}

	err = lockFile(f)
	if err != nil {
		_ = f.Close()
		return nil
	}

	return &privateTempDir{path: path, lock: f}
}

// wipeFiles zeroes every regular file under dir without following symlinks
func wipeFiles(dir string) error {
	var errs []error
	_ = filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			errs = append(errs, err)
			return nil
		}

		if d.Type().IsRegular() {
			err = wipeFile(path)
			if err != nil {
				errs = append(errs, err)
			}
		}

		return nil
	})

	return errors.Join(errs...)
}

// wipeFile overwrites path with zeros on a best-effort basis (copy-on-write filesystems may retain old blocks)
func wipeFile(path string) error {
	if path == "" {
		return nil
	}

	st, err := os.Stat(path)
	if err != nil {
		return err
	}

	f, err := os.OpenFile(path, os.O_WRONLY, 0o600) // #nosec G304 -- this is a file in the temporary directory of a session
	if err != nil {
		return err
	}
	defer f.Close()

	zeros := make([]byte, 4096)
	for written := int64(0); written < st.Size(); {
		n := int64(len(zeros))
		if remaining := st.Size() - written; remaining < n {
			n = remaining
		}

		w, err := f.Write(zeros[:n])
		if err != nil {
			return err
		}
		written += int64(w)
	}

	return f.Sync()
}
