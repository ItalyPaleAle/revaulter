package backup

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOpenWriterRestrictsPermissions(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Windows doesn't have Unix file permissions")
	}

	t.Run("new file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "revaulter.bak")

		w, closeFn, err := openWriter(path)
		require.NoError(t, err)
		_, err = w.Write([]byte("backup"))
		require.NoError(t, err)
		closeFn()

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	})

	t.Run("existing file", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "revaulter.bak")
		// Create it with a safe mode, then widen it, as an older version of revaulter would have left it
		err := os.WriteFile(path, []byte("an older and longer backup"), 0o600)
		require.NoError(t, err)
		err = os.Chmod(path, 0o644)
		require.NoError(t, err)

		w, closeFn, err := openWriter(path)
		require.NoError(t, err)
		_, err = w.Write([]byte("backup"))
		require.NoError(t, err)
		closeFn()

		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

		// The old content is replaced
		data, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, "backup", string(data))
	})
}
