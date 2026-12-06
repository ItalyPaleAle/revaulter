package cmd

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/pkg/revaulter"
)

// fakeWrapper stands in for Revaulter, wrapping keys with a local AES-256-GCM key
type fakeWrapper struct {
	key []byte

	wrapCalls   int
	unwrapCalls int
	lastNote    string
	unwrapErr   error
	returnKey   []byte
}

func newFakeWrapper(t *testing.T) *fakeWrapper {
	t.Helper()

	key := make([]byte, 32)
	_, err := rand.Read(key)
	require.NoError(t, err)

	return &fakeWrapper{key: key}
}

func (w *fakeWrapper) aead() (cipher.AEAD, error) {
	block, err := aes.NewCipher(w.key)
	if err != nil {
		return nil, err
	}

	return cipher.NewGCM(block)
}

func (w *fakeWrapper) Wrap(_ context.Context, keyLabel string, algorithm string, key []byte, note string) (*wrappedKey, error) {
	w.wrapCalls++
	w.lastNote = note

	canonicalLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(keyLabel)
	if !ok {
		return nil, errors.New("invalid key label")
	}

	aead, err := w.aead()
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, aead.NonceSize())
	_, err = rand.Read(nonce)
	if err != nil {
		return nil, err
	}

	combined := aead.Seal(nil, nonce, key, nil)

	return &wrappedKey{
		KeyLabel:   canonicalLabel,
		Algorithm:  algorithm,
		Ciphertext: combined[:len(combined)-16],
		Nonce:      nonce,
		Tag:        combined[len(combined)-16:],
	}, nil
}

func (w *fakeWrapper) Unwrap(_ context.Context, wk *wrappedKey, note string) ([]byte, error) {
	w.unwrapCalls++
	w.lastNote = note

	if w.unwrapErr != nil {
		return nil, w.unwrapErr
	}
	if w.returnKey != nil {
		return w.returnKey, nil
	}

	aead, err := w.aead()
	if err != nil {
		return nil, err
	}

	return aead.Open(nil, wk.Nonce, append(append([]byte{}, wk.Ciphertext...), wk.Tag...), nil)
}

func testLogger() *slog.Logger {
	return slog.New(slog.DiscardHandler)
}

func TestOpenFileCreatesAndReopens(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	wrapper := newFakeWrapper(t)
	ctx := t.Context()

	opts := openOptions{
		Path:      path,
		Server:    "https://revaulter.example.com",
		KeyLabel:  "notes",
		Algorithm: revaulter.AlgorithmA256GCM,
		Note:      "revaulter-edit notes.txt",
		Create:    true,
	}

	file, plaintext, err := openFile(ctx, testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Empty(t, plaintext, "a new file starts empty")
	require.Equal(t, 1, wrapper.wrapCalls)
	require.Equal(t, "revaulter-edit notes.txt", wrapper.lastNote)
	require.NoFileExists(t, path, "nothing is written until the contents are saved")

	// Save some contents, then open the file again
	contents := []byte("some secret notes\n")
	require.NoError(t, file.Save(contents))

	reopened, got, err := openFile(ctx, testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Equal(t, contents, got)
	require.Equal(t, 1, wrapper.unwrapCalls)
	require.Equal(t, "notes", reopened.keyInfo.KeyLabel)
	require.Equal(t, "https://revaulter.example.com", reopened.keyInfo.Server)
}

func TestOpenFileRequiresAnExistingFileWithoutCreate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "missing.txt")
	wrapper := newFakeWrapper(t)

	_, _, err := openFile(t.Context(), testLogger(), wrapper, openOptions{
		Path:      path,
		KeyLabel:  "notes",
		Algorithm: revaulter.AlgorithmA256GCM,
	})
	require.ErrorContains(t, err, "does not exist")
	require.Equal(t, 0, wrapper.wrapCalls)
	require.Equal(t, 0, wrapper.unwrapCalls)
}

func TestOpenFileRequiresAKeyLabelForNewFiles(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")

	_, _, err := openFile(t.Context(), testLogger(), newFakeWrapper(t), openOptions{
		Path:      path,
		Algorithm: revaulter.AlgorithmA256GCM,
		Create:    true,
	})
	require.ErrorContains(t, err, "--key-label is required")
}

func TestOpenFileRejectsAnInvalidContentKey(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	wrapper := newFakeWrapper(t)
	opts := openOptions{
		Path:      path,
		KeyLabel:  "notes",
		Algorithm: revaulter.AlgorithmA256GCM,
		Create:    true,
	}

	file, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
	require.NoError(t, err)
	err = file.Save([]byte("hello"))
	require.NoError(t, err)

	// A server that returns a key of the wrong size must not be trusted to be the file's key
	wrapper.returnKey = []byte("too-short")
	_, _, err = openFile(t.Context(), testLogger(), wrapper, opts)
	require.ErrorContains(t, err, "encryption key is 9 bytes, expected 32")
}

func TestOpenFilePropagatesUnwrapErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "notes.txt")
	wrapper := newFakeWrapper(t)
	opts := openOptions{
		Path:      path,
		KeyLabel:  "notes",
		Algorithm: revaulter.AlgorithmA256GCM,
		Create:    true,
	}

	file, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
	require.NoError(t, err)
	err = file.Save([]byte("hello"))
	require.NoError(t, err)

	wrapper.unwrapErr = errors.New("operation is canceled, denied, or failed")
	_, _, err = openFile(t.Context(), testLogger(), wrapper, opts)
	require.ErrorContains(t, err, "failed to unwrap the file's encryption key")
	require.ErrorContains(t, err, "denied")
}

func TestOpenFileRejectsAnUnreadableFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "notes.txt")
	err := os.WriteFile(path, []byte("this is not a JWE"), 0o600)
	require.NoError(t, err)

	_, _, err = openFile(t.Context(), testLogger(), newFakeWrapper(t), openOptions{
		Path:     path,
		KeyLabel: "notes",
		Create:   true,
	})
	require.ErrorContains(t, err, "failed to parse")
}

func createTestFile(t *testing.T, wrapper *fakeWrapper, server string, keyLabel string) openOptions {
	t.Helper()

	opts := openOptions{
		Path:      filepath.Join(t.TempDir(), "notes.txt"),
		Server:    server,
		KeyLabel:  keyLabel,
		Algorithm: revaulter.AlgorithmA256GCM,
		Create:    true,
		Saving:    true,
	}

	file, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
	require.NoError(t, err)
	err = file.Save([]byte("old contents"))
	require.NoError(t, err)

	return opts
}

func TestOpenFileConflictsWithHeader(t *testing.T) {
	const server = "https://revaulter.example.com"

	t.Run("saving with another key label fails", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")

		opts.KeyLabel = "notes-v2"
		_, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.ErrorContains(t, err, `is encrypted with key label "notes", not "notes-v2"`)
		require.ErrorContains(t, err, "--rotate-key")
		require.Equal(t, 0, wrapper.unwrapCalls, "the key isn't unwrapped for a request that cannot be used")
	})

	t.Run("saving with another server fails", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")

		opts.Server = "https://other.example.com"
		_, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.ErrorContains(t, err, `was encrypted with the Revaulter server "https://revaulter.example.com", not "https://other.example.com"`)
		require.ErrorContains(t, err, "--rotate-key")
		require.Equal(t, 0, wrapper.unwrapCalls)
	})

	t.Run("saving without a key label uses the file's", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")

		opts.KeyLabel = ""
		file, got, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.NoError(t, err)
		require.Equal(t, []byte("old contents"), got)
		require.Equal(t, "notes", file.keyInfo.KeyLabel)
	})

	t.Run("reading with another key label or server only warns", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")

		opts.Saving = false
		opts.Create = false
		opts.KeyLabel = "notes-v2"
		opts.Server = "https://other.example.com"
		file, got, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.NoError(t, err)
		require.Equal(t, []byte("old contents"), got)
		require.Equal(t, "notes", file.keyInfo.KeyLabel)
		require.Equal(t, server, file.keyInfo.Server)
	})
}

func TestOpenFileRotatesKey(t *testing.T) {
	const server = "https://revaulter.example.com"

	t.Run("new label and server", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")
		before, err := parseHeader(mustReadFile(t, opts.Path))
		require.NoError(t, err)

		opts.KeyLabel = "notes-v2"
		opts.Server = "https://other.example.com"
		opts.RotateKey = true
		file, plaintext, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.NoError(t, err)
		require.Empty(t, plaintext)
		require.Equal(t, 0, wrapper.unwrapCalls, "rotating doesn't need the old key")
		require.Equal(t, 2, wrapper.wrapCalls)
		err = file.Save([]byte("new contents"))
		require.NoError(t, err)

		after, err := parseHeader(mustReadFile(t, opts.Path))
		require.NoError(t, err)
		require.Equal(t, "notes-v2", after.Revaulter.KeyLabel)
		require.Equal(t, "https://other.example.com", after.Revaulter.Server)
		require.NotEqual(t, before.Revaulter.WrappedKey, after.Revaulter.WrappedKey)

		opts.RotateKey = false
		_, got, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.NoError(t, err)
		require.Equal(t, []byte("new contents"), got)
	})

	t.Run("keeps the file's label without a new one", func(t *testing.T) {
		wrapper := newFakeWrapper(t)
		opts := createTestFile(t, wrapper, server, "notes")

		opts.KeyLabel = ""
		opts.RotateKey = true
		file, _, err := openFile(t.Context(), testLogger(), wrapper, opts)
		require.NoError(t, err)
		require.Equal(t, "notes", file.keyInfo.KeyLabel)
		require.Equal(t, 0, wrapper.unwrapCalls)
	})

	t.Run("creates a file that does not exist", func(t *testing.T) {
		wrapper := newFakeWrapper(t)

		file, _, err := openFile(t.Context(), testLogger(), wrapper, openOptions{
			Path:      filepath.Join(t.TempDir(), "notes.txt"),
			Server:    server,
			KeyLabel:  "notes",
			Algorithm: revaulter.AlgorithmA256GCM,
			Create:    true,
			Saving:    true,
			RotateKey: true,
		})
		require.NoError(t, err)
		require.Equal(t, "notes", file.keyInfo.KeyLabel)
		require.Equal(t, 1, wrapper.wrapCalls)
	})

	t.Run("refuses to overwrite a file it didn't write", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "notes.txt")
		err := os.WriteFile(path, []byte("this is not a JWE"), 0o600)
		require.NoError(t, err)

		wrapper := newFakeWrapper(t)
		_, _, err = openFile(t.Context(), testLogger(), wrapper, openOptions{
			Path:      path,
			Server:    server,
			KeyLabel:  "notes",
			Algorithm: revaulter.AlgorithmA256GCM,
			Create:    true,
			Saving:    true,
			RotateKey: true,
		})
		require.ErrorContains(t, err, "failed to parse")
		require.Equal(t, 0, wrapper.wrapCalls)
	})
}

func TestRequestNote(t *testing.T) {
	t.Run("uses the file name", func(t *testing.T) {
		require.Equal(t, "revaulter-edit notes.txt", requestNote("", "/home/alice/notes.txt"))
	})

	t.Run("keeps a user-supplied note", func(t *testing.T) {
		require.Equal(t, "my note", requestNote("my note", "/home/alice/notes.txt"))
	})

	t.Run("replaces characters the server does not allow", func(t *testing.T) {
		require.Equal(t, "revaulter-edit my-notes-2-.txt", requestNote("", "/home/alice/my:notes(2).txt"))
	})

	t.Run("fits within the server's limit", func(t *testing.T) {
		note := requestNote("", "/home/alice/"+strings.Repeat("a", 200)+".txt")
		require.LessOrEqual(t, len(note), revaulter.MaxNoteLength)
		require.True(t, strings.HasSuffix(note, ".txt"))
	})
}

func TestOpenFileMixedCaseKeyLabelRoundTrip(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "secrets.yaml")
	wrapper := newFakeWrapper(t)
	ctx := t.Context()

	opts := openOptions{
		Path:      path,
		Server:    "https://revaulter.example.com",
		KeyLabel:  "Prod-Secrets",
		Algorithm: revaulter.AlgorithmA256GCM,
		Note:      "revaulter-edit secrets.yaml",
		Create:    true,
		Saving:    true,
	}

	file, plaintext, err := openFile(ctx, testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Empty(t, plaintext)
	require.Equal(t, "prod-secrets", file.keyInfo.KeyLabel)

	err = file.Save([]byte("api_key: s3cr3t\n"))
	require.NoError(t, err)

	// Reopening for saving with the same mixed-case or upper-case label succeeds without conflict
	reopened, reopenedPlaintext, err := openFile(ctx, testLogger(), wrapper, opts)
	require.NoError(t, err)
	require.Equal(t, []byte("api_key: s3cr3t\n"), reopenedPlaintext)

	err = reopened.Save([]byte("api_key: rotated\n"))
	require.NoError(t, err)

	upperOpts := opts
	upperOpts.KeyLabel = "PROD-SECRETS"
	_, reopenedUpper, err := openFile(ctx, testLogger(), wrapper, upperOpts)
	require.NoError(t, err)
	require.Equal(t, []byte("api_key: rotated\n"), reopenedUpper)

	// A genuinely different key label is still rejected when saving
	differentOpts := opts
	differentOpts.KeyLabel = "Staging-Secrets"
	_, _, err = openFile(ctx, testLogger(), wrapper, differentOpts)
	require.ErrorContains(t, err, `is encrypted with key label "prod-secrets"`)
}
