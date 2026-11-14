package cmd

import (
	"io"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientcore"
)

const (
	testFingerprintA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	testFingerprintB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// runTrustCmd runs the trust command with the given arguments
func runTrustCmd(t *testing.T, args ...string) error {
	t.Helper()

	cmd := newTrustCmd()
	cmd.SetArgs(args)
	cmd.SetOut(io.Discard)
	cmd.SetErr(io.Discard)
	cmd.SilenceUsage = true
	cmd.SilenceErrors = true

	return cmd.ExecuteContext(t.Context())
}

func TestTrustFingerprintPinsOffline(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")
	key := clientcore.TrustStoreKey("https://revaulter.example.com", "user-1")

	// No request key and no server: the fingerprint is pinned without connecting
	err := runTrustCmd(t,
		"--server", "https://revaulter.example.com/",
		"--user-id", "user-1",
		"--fingerprint", strings.ToUpper(testFingerprintA),
		"--trust-store", path,
	)
	require.NoError(t, err)

	ts, err := clientcore.LoadTrustStore(path)
	require.NoError(t, err)
	require.Contains(t, ts.Entries, key, "the server address must be stored without the trailing slash")
	require.Equal(t, testFingerprintA, ts.Entries[key].Fingerprint)
	require.Empty(t, ts.Entries[key].AnchorEs384PublicKey)

	// Pinning the same fingerprint again succeeds
	err = runTrustCmd(t,
		"--server", "https://revaulter.example.com",
		"--user-id", "user-1",
		"--fingerprint", clientcore.FormatFingerprint(testFingerprintA, 0),
		"--trust-store", path,
	)
	require.NoError(t, err)

	// A different fingerprint needs --replace
	err = runTrustCmd(t,
		"--server", "https://revaulter.example.com",
		"--user-id", "user-1",
		"--fingerprint", testFingerprintB,
		"--trust-store", path,
	)
	require.ErrorIs(t, err, clientcore.ErrDifferentAnchorPinned)
	require.ErrorContains(t, err, "--replace")

	ts, err = clientcore.LoadTrustStore(path)
	require.NoError(t, err)
	require.Equal(t, testFingerprintA, ts.Entries[key].Fingerprint)

	err = runTrustCmd(t,
		"--server", "https://revaulter.example.com",
		"--user-id", "user-1",
		"--fingerprint", testFingerprintB,
		"--replace",
		"--trust-store", path,
	)
	require.NoError(t, err)

	ts, err = clientcore.LoadTrustStore(path)
	require.NoError(t, err)
	require.Equal(t, testFingerprintB, ts.Entries[key].Fingerprint)
}

func TestTrustFlagValidation(t *testing.T) {
	path := filepath.Join(t.TempDir(), "trust.json")

	tests := []struct {
		name    string
		args    []string
		wantErr string
	}{
		{
			name:    "fingerprint without user ID",
			args:    []string{"--server", "https://revaulter.example.com", "--fingerprint", testFingerprintA},
			wantErr: "--fingerprint requires --user-id",
		},
		{
			name:    "replace without fingerprint",
			args:    []string{"--server", "https://revaulter.example.com", "--request-key", "rvk_abc", "--replace"},
			wantErr: "--replace requires --fingerprint",
		},
		{
			name:    "no request key and no fingerprint",
			args:    []string{"--server", "https://revaulter.example.com"},
			wantErr: "at least one of the flags in the group [request-key request-key-file fingerprint] is required",
		},
		{
			name:    "fingerprint with yes",
			args:    []string{"--server", "https://revaulter.example.com", "--user-id", "user-1", "--fingerprint", testFingerprintA, "--yes"},
			wantErr: "[fingerprint yes]",
		},
		{
			name:    "invalid fingerprint",
			args:    []string{"--server", "https://revaulter.example.com", "--user-id", "user-1", "--fingerprint", "abc"},
			wantErr: "must have 64 hexadecimal characters",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := runTrustCmd(t, append(tc.args, "--trust-store", path)...)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}
