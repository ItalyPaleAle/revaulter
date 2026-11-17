package cmd

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestTempDirBases(t *testing.T) {
	t.Run("prefers XDG_RUNTIME_DIR", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "/run/user/1000")

		bases := tempDirBases()
		require.Equal(t, "/run/user/1000", bases[0])
		require.Equal(t, os.TempDir(), bases[len(bases)-1], "the default temporary directory must come last")
	})

	t.Run("without XDG_RUNTIME_DIR", func(t *testing.T) {
		t.Setenv("XDG_RUNTIME_DIR", "")

		expect := []string{os.TempDir()}
		if runtime.GOOS == "linux" {
			expect = []string{"/dev/shm", os.TempDir()}
		}
		require.Equal(t, expect, tempDirBases())
	})
}

func TestNewPrivateTempDir(t *testing.T) {
	t.Run("uses the first base that works, and locks the directory", func(t *testing.T) {
		base := t.TempDir()

		dir, err := newPrivateTempDir(testLogger(), []string{filepath.Join(base, "does-not-exist"), base})
		require.NoError(t, err)
		require.Equal(t, base, filepath.Dir(dir.path))

		if runtime.GOOS != "windows" {
			st, err := os.Stat(dir.path)
			require.NoError(t, err)
			require.Equal(t, os.FileMode(0o700), st.Mode().Perm())
		}

		// Another open file can't take the lock while the session holds it
		require.NotNil(t, dir.lock)
		f, err := os.OpenFile(filepath.Join(dir.path, tempDirLockName), os.O_RDWR, 0)
		require.NoError(t, err)
		require.ErrorIs(t, lockFile(f), errLocked)
		require.NoError(t, f.Close())

		require.NoError(t, dir.remove())
		require.NoDirExists(t, dir.path)
	})

	t.Run("fails when no base works", func(t *testing.T) {
		_, err := newPrivateTempDir(testLogger(), []string{filepath.Join(t.TempDir(), "does-not-exist")})
		require.ErrorContains(t, err, "failed to create a temporary directory")
	})
}

func TestRemoveStaleTempDirs(t *testing.T) {
	base := t.TempDir()
	old := time.Now().Add(-2 * staleTempDirMinAge)

	// newTempDir creates a directory like the ones sessions create, with an unlocked lock file of the given age if lockAge isn't zero
	newTempDir := func(name string, lockAge time.Time) string {
		path := filepath.Join(base, name)
		require.NoError(t, os.Mkdir(path, 0o700))
		require.NoError(t, os.WriteFile(filepath.Join(path, "notes.txt"), []byte("secret"), 0o600))

		if !lockAge.IsZero() {
			lockPath := filepath.Join(path, tempDirLockName)
			require.NoError(t, os.WriteFile(lockPath, nil, 0o600))
			require.NoError(t, os.Chtimes(lockPath, lockAge, lockAge))
		}

		return path
	}

	stale := newTempDir(tempDirPrefix+"stale", old)
	justCreated := newTempDir(tempDirPrefix+"just-created", time.Now())
	noLockFile := newTempDir(tempDirPrefix+"no-lock-file", time.Time{})
	otherPrefix := newTempDir("other-stale", old)

	// A session that is still running holds the lock
	running, err := newPrivateTempDir(testLogger(), []string{base})
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = running.remove()
	})
	require.NoError(t, os.Chtimes(filepath.Join(running.path, tempDirLockName), old, old))

	removeStaleTempDirs(testLogger(), []string{base, filepath.Join(base, "does-not-exist")})

	require.NoDirExists(t, stale)
	require.DirExists(t, justCreated, "a lock file that was just created may not be locked yet")
	require.DirExists(t, noLockFile, "directories without a lock file may come from an older version that's still running")
	require.DirExists(t, otherPrefix)
	require.DirExists(t, running.path, "the directory of a session that's running must be kept")
}

func TestRemoveStaleTempDirsSkipsSymlinks(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("creating symbolic links needs extra privileges on Windows")
	}

	base := t.TempDir()

	// The target looks like a directory left behind, but it's only reachable through the link
	target := filepath.Join(t.TempDir(), "target")
	require.NoError(t, os.Mkdir(target, 0o700))
	lockPath := filepath.Join(target, tempDirLockName)
	require.NoError(t, os.WriteFile(lockPath, nil, 0o600))
	old := time.Now().Add(-2 * staleTempDirMinAge)
	require.NoError(t, os.Chtimes(lockPath, old, old))

	require.NoError(t, os.Symlink(target, filepath.Join(base, tempDirPrefix+"link")))

	removeStaleTempDirs(testLogger(), []string{base})

	require.DirExists(t, target)
}

func TestWipeFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "plaintext.txt")
	err := os.WriteFile(path, []byte("secret contents"), 0o600)
	require.NoError(t, err)

	err = wipeFile(path)
	require.NoError(t, err)

	data, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, make([]byte, len("secret contents")), data)
}

func TestWipeFiles(t *testing.T) {
	dir := t.TempDir()

	// The file the editor works on, a backup it saved next to it, and a file in a subdirectory
	files := map[string]string{
		"notes.txt":         "secret contents",
		"notes.txt~":        "older secret contents",
		"sub/notes.txt.swp": "swapped secret contents",
	}
	for name, contents := range files {
		path := filepath.Join(dir, name)
		require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o700))
		require.NoError(t, os.WriteFile(path, []byte(contents), 0o600))
	}

	// A file outside the directory, reachable through a symbolic link, must not be touched
	outside := filepath.Join(t.TempDir(), "outside.txt")
	require.NoError(t, os.WriteFile(outside, []byte("unrelated"), 0o600))
	if runtime.GOOS != "windows" {
		require.NoError(t, os.Symlink(outside, filepath.Join(dir, "link.txt")))
	}

	require.NoError(t, wipeFiles(dir))

	for name, contents := range files {
		require.Equal(t, make([]byte, len(contents)), mustReadFile(t, filepath.Join(dir, name)), name)
	}
	require.Equal(t, []byte("unrelated"), mustReadFile(t, outside))
}
