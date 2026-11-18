package cmd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/testdata"
)

// v290Wrapper unwraps the v2.9.0 fixture's content key using its pre-derived operation key
// Browser-side unwrapping is tested in client/web/src/lib/v2-compat.test.ts
type v290Wrapper struct {
	t           *testing.T
	vector      testdata.V290EditFileVector
	unwrapCalls int
}

func (w *v290Wrapper) Wrap(context.Context, string, string, []byte, string) (*wrappedKey, error) {
	return nil, errors.New("not expected: the file's existing key must be reused")
}

func (w *v290Wrapper) Unwrap(_ context.Context, wk *wrappedKey, _ string) ([]byte, error) {
	w.unwrapCalls++

	require.Equal(w.t, w.vector.KeyLabel, wk.KeyLabel)
	require.Equal(w.t, w.vector.Algorithm, wk.Algorithm)

	key, err := base64.RawURLEncoding.DecodeString(w.vector.OperationKey)
	require.NoError(w.t, err)
	block, err := aes.NewCipher(key)
	require.NoError(w.t, err)
	aead, err := cipher.NewGCM(block)
	require.NoError(w.t, err)

	return aead.Open(nil, wk.Nonce, append(append([]byte{}, wk.Ciphertext...), wk.Tag...), nil)
}

func TestOpenV290File(t *testing.T) {
	vectors, err := testdata.LoadV290CompatVectors()
	require.NoError(t, err)
	ef := vectors.EditFile

	path := filepath.Join(t.TempDir(), "secrets.txt")
	err = os.WriteFile(path, []byte(ef.File), 0o600)
	require.NoError(t, err)

	wrapper := &v290Wrapper{t: t, vector: ef}
	opts := openOptions{
		Path:   path,
		Server: ef.Server,
	}

	file, plaintext, err := openFile(t.Context(), testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Equal(t, ef.Plaintext, string(plaintext))
	require.Equal(t, 1, wrapper.unwrapCalls)

	err = file.Save([]byte("API_TOKEN=edited-by-revaulter-edit-v3\n"))
	require.NoError(t, err)

	file, plaintext, err = openFile(t.Context(), testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Equal(t, "API_TOKEN=edited-by-revaulter-edit-v3\n", string(plaintext))
	require.Equal(t, ef.KeyLabel, file.keyInfo.KeyLabel)
	require.Equal(t, ef.Algorithm, file.keyInfo.Algorithm)
	require.Equal(t, 2, wrapper.unwrapCalls)
}
