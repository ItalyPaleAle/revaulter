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
	// tempDirPrefix starts the name of every temporary directory an edit session creates
	tempDirPrefix = "revaulter-edit-"

	// tempDirLockName is the file in a temporary directory that its session keeps locked for as long as it runs
	tempDirLockName = ".revaulter-edit.lock"

	// staleTempDirMinAge is how old a lock file must be before its directory can be deleted as left behind
	// A session creates the lock file a moment before it locks it, and this keeps other sessions from deleting the directory in between
	staleTempDirMinAge = time.Minute
)

// errLocked is returned by lockFile when another process holds the lock
var errLocked = errors.New("the file is locked by another process")

// privateTempDir is a directory that only the current user can access, which holds the decrypted contents while an edit session runs
type privateTempDir struct {
	path string
	// Open lock file, which tells other sessions that this one is still running
	// It's nil when the lock couldn't be taken, for example because the file system doesn't support locks
	lock *os.File
}

// tempDirBases returns the directories where a temporary directory can be created, from the most preferred
func tempDirBases() []string {
	bases := make([]string, 0, 3)

	// XDG_RUNTIME_DIR is usually a tmpfs that only the user can access, so the decrypted contents never reach a disk
	xdg := os.Getenv("XDG_RUNTIME_DIR")
	if xdg != "" {
		bases = append(bases, xdg)
	}

	// On Linux, /dev/shm is a tmpfs on nearly every system, while the default temporary directory is often on disk
	if runtime.GOOS == "linux" {
		bases = append(bases, "/dev/shm")
	}

	// The default temporary directory, which on macOS and Windows is always on disk
	bases = append(bases, os.TempDir())

	return bases
}

// newPrivateTempDir creates a directory only the current user can access, in the first of bases where that works
// os.MkdirTemp creates the directory with mode 0700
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
			log.Debug("Failed to lock the temporary directory, so if this session doesn't exit cleanly, the next one won't delete the directory", slog.String("dir", path), slog.Any("err", err))
		}

		return dir, nil
	}

	return nil, fmt.Errorf("failed to create a temporary directory: %w", errors.Join(errs...))
}

// lockTempDir creates the lock file in a new temporary directory and locks it, to tell other sessions that this one is running
// The OS releases the lock when the process exits, however it exits, so a later session can tell when the directory was left behind
// When the lock can't be taken, the lock file is deleted, so the directory is never mistaken for one that was left behind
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

// remove overwrites every file in the directory, then deletes the directory and releases the lock
func (d *privateTempDir) remove() error {
	// Overwrite the plaintext before deleting it, so it doesn't survive in a freed disk block
	// Every file is overwritten, which also covers the copies that some editors save next to the file, such as backups
	wipeErr := wipeFiles(d.path)

	// Windows can't delete a file that is open, so the lock file must be closed first
	if d.lock != nil {
		_ = d.lock.Close()
		d.lock = nil
	}

	return errors.Join(wipeErr, os.RemoveAll(d.path))
}

// removeStaleTempDirs deletes the temporary directories in bases that earlier sessions left behind, for example because they were killed
// A running session always holds the lock on its lock file, so a directory whose lock is free was left behind
// Directories without a lock file are kept: older versions of revaulter-edit didn't create one, and may still be running
func removeStaleTempDirs(log *slog.Logger, bases []string) {
	for _, base := range bases {
		entries, err := os.ReadDir(base)
		if err != nil {
			continue
		}

		for _, e := range entries {
			// Symbolic links aren't directories here, so they're skipped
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
				log.Warn("Failed to delete a temporary directory left behind by an earlier session, which may still contain decrypted contents", slog.String("dir", path), slog.Any("err", err))
				continue
			}

			log.Info("Deleted a temporary directory left behind by an earlier session that didn't exit cleanly", slog.String("dir", path))
		}
	}
}

// openStaleTempDir returns the directory with its lock taken, if it was left behind by a session that is no longer running
// It returns nil for every other directory, including those it can't be sure about
func openStaleTempDir(path string) *privateTempDir {
	// Other users can create directories with the same prefix in shared locations, such as /tmp
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || !ownedByCurrentUser(info) {
		return nil
	}

	f, err := os.OpenFile(filepath.Join(path, tempDirLockName), os.O_RDWR, 0) // #nosec G304 -- the directory belongs to the current user
	if err != nil {
		return nil
	}

	// A session that is just starting may not have locked its lock file yet
	lockInfo, err := f.Stat()
	if err != nil || time.Since(lockInfo.ModTime()) < staleTempDirMinAge {
		_ = f.Close()
		return nil
	}

	// If another process holds the lock, the session that created the directory is still running
	err = lockFile(f)
	if err != nil {
		_ = f.Close()
		return nil
	}

	return &privateTempDir{path: path, lock: f}
}

// wipeFiles overwrites every regular file in the directory and its subdirectories with zeros
// Symbolic links aren't followed, so nothing outside the directory is overwritten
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

// wipeFile overwrites a file with zeros before it is deleted
// This is best-effort: on copy-on-write and log-structured file systems the old contents can still exist elsewhere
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
