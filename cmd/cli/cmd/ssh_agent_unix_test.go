//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

	"github.com/italypaleale/revaulter/internal/clienttest"
	"github.com/italypaleale/revaulter/internal/cliutil"
	"github.com/italypaleale/revaulter/internal/notify"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestShellQuoteEscapesSingleQuotes(t *testing.T) {
	got := shellQuote("/tmp/revaulter agent/alice's key.sock")
	require.Equal(t, "'/tmp/revaulter agent/alice'\\''s key.sock'", got)
}

func TestSSHAgentLoginNote(t *testing.T) {
	require.Equal(t, "SSH auth", sshAgentLoginNote("", ""))
	require.Equal(t, "SSH auth prod.example.com", sshAgentLoginNote("prod.example.com", ""))
	require.Equal(t, "SSH auth as deploy", sshAgentLoginNote("", "deploy"))
	require.Equal(t, "SSH auth prod.example.com as deploy", sshAgentLoginNote("prod.example.com", "deploy"))

	// The remote end chooses the user name, so characters notes can't contain, including spaces, are replaced
	require.Equal(t, "SSH auth as alice_example.com_and_more", sshAgentLoginNote("", "alice@example.com and more"))

	// A user name that doesn't fit is shortened
	note := sshAgentLoginNote(strings.Repeat("n", 60), strings.Repeat("u", 20))
	require.Len(t, note, protocolv2.MaxNoteLength)
	require.True(t, strings.HasSuffix(note, " as uuuu..."), note)

	// It's left out when there's no room for it
	longNote := strings.Repeat("n", sshAgentMaxUserNoteLength)
	require.Equal(t, sshAgentLoginNote(longNote, ""), sshAgentLoginNote(longNote, "deploy"))
}

func TestSSHAgentGitNote(t *testing.T) {
	require.Equal(t, "Git signature", sshAgentGitNote(""))
	require.Equal(t, "Git signature laptop", sshAgentGitNote("laptop"))
}

// newTestGitSignatureRequest returns what "ssh-keygen -Y sign -n git" asks the agent to sign
func newTestGitSignatureRequest(req sshSigSignedData) []byte {
	return append([]byte(sshSigMagic), ssh.Marshal(req)...)
}

func TestSSHAgentSignNoteChoosesTheRequestKind(t *testing.T) {
	key := newTestSSHPublicKey(t)

	note, pamReq, err := sshAgentSignNote(ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy")), key, "laptop", false)
	require.NoError(t, err)
	require.Equal(t, "SSH auth laptop as deploy", note)
	require.Nil(t, pamReq)

	hash := sha512.Sum512([]byte("commit"))
	note, pamReq, err = sshAgentSignNote(newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "sha512", Hash: hash[:]}), key, "laptop", false)
	require.NoError(t, err)
	require.Equal(t, "Git signature laptop", note)
	require.Nil(t, pamReq)

	_, _, err = sshAgentSignNote([]byte("anything else"), key, "", true)
	require.ErrorIs(t, err, errUnsupportedSignData)
}

func TestParseGitSignatureRequest(t *testing.T) {
	sha256Hash := sha256.Sum256([]byte("commit"))
	sha512Hash := sha512.Sum512([]byte("commit"))

	t.Run("SHA-512 hash", func(t *testing.T) {
		err := parseGitSignatureRequest(newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "sha512", Hash: sha512Hash[:]}))
		require.NoError(t, err)
	})

	t.Run("SHA-256 hash", func(t *testing.T) {
		err := parseGitSignatureRequest(newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "sha256", Hash: sha256Hash[:]}))
		require.NoError(t, err)
	})

	t.Run("reserved field is ignored", func(t *testing.T) {
		err := parseGitSignatureRequest(newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", Reserved: []byte("future"), HashAlgorithm: "sha512", Hash: sha512Hash[:]}))
		require.NoError(t, err)
	})

	rejected := map[string][]byte{
		"another namespace":        newTestGitSignatureRequest(sshSigSignedData{Namespace: "file", HashAlgorithm: "sha512", Hash: sha512Hash[:]}),
		"an unknown hash":          newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "md5", Hash: sha256Hash[:16]}),
		"a hash of the wrong size": newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "sha512", Hash: sha256Hash[:]}),
		"the message itself":       append([]byte(sshSigMagic), []byte("tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904")...),
		"data after the hash":      append(newTestGitSignatureRequest(sshSigSignedData{Namespace: "git", HashAlgorithm: "sha512", Hash: sha512Hash[:]}), 0x00),
		"only the preamble":        []byte(sshSigMagic),
	}
	for name, data := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			err := parseGitSignatureRequest(data)
			require.ErrorIs(t, err, errUnsupportedSignData)
		})
	}
}

// newTestSSHPublicKey returns a new ES256 key in SSH format
func newTestSSHPublicKey(t *testing.T) ssh.PublicKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	require.NoError(t, err)
	return pub
}

// newTestSSHUserAuthRequest returns what an SSH client signs to log in as user with key
func newTestSSHUserAuthRequest(key ssh.PublicKey, user string) sshUserAuthSignedData {
	return sshUserAuthSignedData{
		SessionID:    bytes.Repeat([]byte{0x42}, 32),
		Type:         sshMsgUserAuthRequest,
		User:         user,
		Service:      "ssh-connection",
		Method:       sshAuthMethodPublicKey,
		HasSignature: 1,
		Algorithm:    key.Type(),
		PublicKey:    key.Marshal(),
	}
}

func TestParseSSHUserAuthRequest(t *testing.T) {
	key := newTestSSHPublicKey(t)

	t.Run("public key login", func(t *testing.T) {
		data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))
		user, err := parseSSHUserAuthRequest(data, key)
		require.NoError(t, err)
		require.Equal(t, "deploy", user)
	})

	t.Run("host-bound public key login", func(t *testing.T) {
		hostPub, _, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		hostKey, err := ssh.NewPublicKey(hostPub)
		require.NoError(t, err)

		req := newTestSSHUserAuthRequest(key, "deploy")
		req.Method = sshAuthMethodPublicKeyHostBound
		req.Rest = ssh.Marshal(struct{ HostKey []byte }{HostKey: hostKey.Marshal()})

		user, err := parseSSHUserAuthRequest(ssh.Marshal(req), key)
		require.NoError(t, err)
		require.Equal(t, "deploy", user)
	})

	rejected := map[string]func() []byte{
		"a digest": func() []byte {
			digest := sha256.Sum256([]byte("release.tar.gz"))
			return digest[:]
		},
		"a JWS signing input": func() []byte {
			return []byte("eyJhbGciOiJFUzI1NiJ9.eyJzdWIiOiJhZG1pbiJ9")
		},
		"an empty session ID": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.SessionID = nil
			return ssh.Marshal(req)
		},
		"another message type": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Type = 51
			return ssh.Marshal(req)
		},
		"another service": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Service = "other"
			return ssh.Marshal(req)
		},
		"another method": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Method = "hostbased"
			return ssh.Marshal(req)
		},
		"no signature": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.HasSignature = 0
			return ssh.Marshal(req)
		},
		"a signature flag that isn't 1": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.HasSignature = 2
			return ssh.Marshal(req)
		},
		"another algorithm": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Algorithm = "ssh-ed25519"
			return ssh.Marshal(req)
		},
		"another key": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.PublicKey = newTestSSHPublicKey(t).Marshal()
			return ssh.Marshal(req)
		},
		"data after the key": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Rest = []byte("more")
			return ssh.Marshal(req)
		},
		"a host-bound login without a valid host key": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Method = sshAuthMethodPublicKeyHostBound
			req.Rest = ssh.Marshal(struct{ HostKey []byte }{HostKey: []byte("not a key")})
			return ssh.Marshal(req)
		},
		"a host-bound login with data after the host key": func() []byte {
			req := newTestSSHUserAuthRequest(key, "deploy")
			req.Method = sshAuthMethodPublicKeyHostBound
			req.Rest = append(ssh.Marshal(struct{ HostKey []byte }{HostKey: key.Marshal()}), 0x00)
			return ssh.Marshal(req)
		},
	}
	for name, data := range rejected {
		t.Run("rejects "+name, func(t *testing.T) {
			_, err := parseSSHUserAuthRequest(data(), key)
			require.ErrorIs(t, err, errUnsupportedSignData)
		})
	}

	t.Run("rejects a missing key", func(t *testing.T) {
		_, err := parseSSHUserAuthRequest(ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy")), nil)
		require.Error(t, err)
	})
}

func TestSSHAgentOperationContextCancelsOnShutdown(t *testing.T) {
	shutdown := make(chan struct{})
	a := &revaulterSSHAgent{shutdown: shutdown}

	ctx, cancel := a.operationContext(time.Hour)
	defer cancel()

	close(shutdown)

	select {
	case <-ctx.Done():
		require.ErrorIs(t, ctx.Err(), context.Canceled)
	case <-time.After(time.Second):
		t.Fatal("operation context was not cancelled by shutdown")
	}
}

// newSSHAgentFlagsWithRequired builds an ssh-agent flag set with the required base flags pre-filled so Validate can focus on agent-specific behavior
func newSSHAgentFlagsWithRequired(t *testing.T) *sshAgentFlags {
	t.Helper()
	f := &sshAgentFlags{}
	f.Server = "https://example.invalid"
	f.RequestKey = "rk-test"
	f.KeyLabel = "label-test"
	return f
}

// TestSSHAgentValidateNoteLength pins the client-side note check
// The agent prefixes every note, so the usable budget is MaxNoteLength minus the prefix
func TestSSHAgentValidateNoteLength(t *testing.T) {
	// The require.Len assertion below is the independent check on this budget: it fails if the constant and the note the agent actually builds disagree
	maxUserNote := sshAgentMaxUserNoteLength

	t.Run("accepts a note that exactly fills the budget", func(t *testing.T) {
		f := newSSHAgentFlagsWithRequired(t)
		f.Note = strings.Repeat("n", maxUserNote)
		err := f.Validate()
		require.NoError(t, err)
		// The git prefix is the longer one, so a git signature's note uses the whole budget
		require.Len(t, sshAgentGitNote(f.Note), protocolv2.MaxNoteLength)
	})

	t.Run("rejects a note over the budget", func(t *testing.T) {
		f := newSSHAgentFlagsWithRequired(t)
		f.Note = strings.Repeat("n", maxUserNote+1)

		err := f.Validate()
		require.ErrorContains(t, err, "note cannot be longer than")
		require.Greater(t, len(sshAgentGitNote(f.Note)), protocolv2.MaxNoteLength, "the rejected note must actually exceed the server limit")
	})

	t.Run("accepts an empty note", func(t *testing.T) {
		f := newSSHAgentFlagsWithRequired(t)
		err := f.Validate()
		require.NoError(t, err)
	})
}

// shortTempDir returns a temporary directory with a short path
// t.TempDir() embeds the test name, which easily pushes a socket path past the ~104 byte sun_path limit on macOS
//
//nolint:usetesting // t.TempDir() is exactly what produces the over-long path this helper exists to avoid
func shortTempDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "rv")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = os.RemoveAll(dir)
	})
	return dir
}

// TestListenAgentSocketPermissions asserts the socket is never world-accessible, even when it lives in a world-traversable directory
// The umask inside listenAgentSocket is what closes the window between net.Listen and the follow-up Chmod
func TestListenAgentSocketPermissions(t *testing.T) {
	// A 0777 parent directory is the case a custom --socket path can produce
	dir := shortTempDir(t)
	err := os.Chmod(dir, 0o777)
	require.NoError(t, err)

	socketPath := filepath.Join(dir, "agent.sock")
	l, err := listenAgentSocket(socketPath)
	require.NoError(t, err)
	defer l.Close()

	st, err := os.Stat(socketPath)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), st.Mode().Perm(), "agent socket must be owner-only")
}

// TestListenAgentSocketRestoresUmask makes sure the temporary umask narrowing does not leak into the rest of the process
func TestListenAgentSocketRestoresUmask(t *testing.T) {
	before := syscall.Umask(0o022)
	syscall.Umask(before)

	socketPath := filepath.Join(shortTempDir(t), "agent.sock")
	l, err := listenAgentSocket(socketPath)
	require.NoError(t, err)
	defer l.Close()

	after := syscall.Umask(0o022)
	syscall.Umask(after)
	require.Equal(t, before, after, "listenAgentSocket must restore the previous umask")
}

func TestDefaultSSHAgentSocketPathCreatesPrivateDirectories(t *testing.T) {
	// Without XDG_RUNTIME_DIR the agent creates a per-user directory under the temporary directory
	tmp := shortTempDir(t)
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("TMPDIR", tmp)

	socketPath, err := defaultSSHAgentSocketPath("main")
	require.NoError(t, err)

	base := filepath.Join(tmp, fmt.Sprintf("revaulter-ssh-agent-%d", os.Getuid()))
	require.Equal(t, filepath.Join(base, "revaulter", "ssh-agent-main.sock"), socketPath)
	for _, dir := range []string{base, filepath.Join(base, "revaulter")} {
		info, err := os.Lstat(dir)
		require.NoError(t, err)
		require.True(t, info.IsDir())
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm())
	}

	// Running again with the same directories works
	_, err = defaultSSHAgentSocketPath("main")
	require.NoError(t, err)
}

func TestDefaultSSHAgentSocketPathRejectsUnsafeDirectories(t *testing.T) {
	tests := map[string]struct {
		// setup prepares the runtime directory and returns the error the agent must report
		setup func(t *testing.T, runtimeDir string) string
	}{
		"runtime directory other users can access": {
			setup: func(t *testing.T, runtimeDir string) string {
				err := os.Chmod(runtimeDir, 0o777)
				require.NoError(t, err)
				return "can be accessed by other users"
			},
		},
		"agent directory other users can access": {
			setup: func(t *testing.T, runtimeDir string) string {
				err := os.Mkdir(filepath.Join(runtimeDir, "revaulter"), 0o700)
				require.NoError(t, err)
				err = os.Chmod(filepath.Join(runtimeDir, "revaulter"), 0o755)
				require.NoError(t, err)
				return "can be accessed by other users"
			},
		},
		"agent directory is a symlink": {
			setup: func(t *testing.T, runtimeDir string) string {
				target := filepath.Join(runtimeDir, "elsewhere")
				err := os.Mkdir(target, 0o700)
				require.NoError(t, err)
				err = os.Symlink(target, filepath.Join(runtimeDir, "revaulter"))
				require.NoError(t, err)
				return "is a symlink"
			},
		},
		"agent directory is a file": {
			setup: func(t *testing.T, runtimeDir string) string {
				err := os.WriteFile(filepath.Join(runtimeDir, "revaulter"), nil, 0o600)
				require.NoError(t, err)
				return "is not a directory"
			},
		},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			runtimeDir := shortTempDir(t)
			err := os.Chmod(runtimeDir, 0o700)
			require.NoError(t, err)
			t.Setenv("XDG_RUNTIME_DIR", runtimeDir)

			want := tc.setup(t, runtimeDir)

			_, err = defaultSSHAgentSocketPath("main")
			require.ErrorContains(t, err, want)
			require.ErrorContains(t, err, "--socket")
		})
	}
}

func TestSSHAgentSignsECDSALogins(t *testing.T) {
	tests := []struct {
		algorithm string
		keyType   string
	}{
		{algorithm: protocolv2.SigningAlgES256, keyType: ssh.KeyAlgoECDSA256},
		{algorithm: protocolv2.SigningAlgES384, keyType: ssh.KeyAlgoECDSA384},
		{algorithm: protocolv2.SigningAlgES512, keyType: ssh.KeyAlgoECDSA521},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			srv := clienttest.NewServer(t)

			flags := &sshAgentFlags{
				Server:       srv.URL,
				RequestKey:   clienttest.RequestKey,
				UserID:       clienttest.UserID,
				KeyLabel:     "ssh",
				Algorithm:    tt.algorithm,
				NoTrustStore: true,
			}
			err := flags.Validate()
			require.NoError(t, err)

			client, err := newCoreClient(slog.New(slog.DiscardHandler), flags, nil)
			require.NoError(t, err)

			a := &revaulterSSHAgent{
				shutdown: t.Context().Done(),
				client:   client,
				flags:    flags,
				log:      slog.New(slog.DiscardHandler),
			}

			keys, err := a.List()
			require.NoError(t, err)
			require.Len(t, keys, 1)
			key, err := ssh.ParsePublicKey(keys[0].Blob)
			require.NoError(t, err)
			require.Equal(t, tt.keyType, key.Type())

			data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))
			sig, err := a.Sign(key, data)
			require.NoError(t, err)
			require.Equal(t, tt.keyType, sig.Format)
			err = key.Verify(data, sig)
			require.NoError(t, err)
		})
	}
}

func TestSSHAgentNotifyFlags(t *testing.T) {
	t.Run("registers --notify with no default and removes --notify-hide-note", func(t *testing.T) {
		cmd := newSshAgentCmd()
		require.NotNil(t, cmd)

		notifyFlag := cmd.Flags().Lookup("notify")
		require.NotNil(t, notifyFlag)
		require.Equal(t, "no", notifyFlag.DefValue)
		require.Equal(t, "yes", notifyFlag.NoOptDefVal)

		hideNoteFlag := cmd.Flags().Lookup("notify-hide-note")
		require.Nil(t, hideNoteFlag)
	})

	t.Run("parses --notify flag values", func(t *testing.T) {
		tests := []struct {
			name         string
			args         []string
			wantValue    string
			wantEnabled  bool
			wantHideNote bool
			wantKeyLabel string
		}{
			{
				name:         "unset defaults to no",
				args:         []string{},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "bare --notify enables notifications",
				args:         []string{"--notify"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "bare --notify before another flag does not consume the next flag",
				args:         []string{"--notify", "--key-label", "main"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
				wantKeyLabel: "main",
			},
			{
				name:         "empty string treats --notify= as yes",
				args:         []string{"--notify="},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "whitespace-only value treats --notify as yes",
				args:         []string{"--notify=   "},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "yes",
				args:         []string{"--notify=yes"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "on",
				args:         []string{"--notify=on"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "y",
				args:         []string{"--notify=y"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "mixed-case YES",
				args:         []string{"--notify=YES"},
				wantValue:    "yes",
				wantEnabled:  true,
				wantHideNote: false,
			},
			{
				name:         "without-note",
				args:         []string{"--notify=without-note"},
				wantValue:    "without-note",
				wantEnabled:  true,
				wantHideNote: true,
			},
			{
				name:         "mixed-case Without-Note",
				args:         []string{"--notify=Without-Note"},
				wantValue:    "without-note",
				wantEnabled:  true,
				wantHideNote: true,
			},
			{
				name:         "no",
				args:         []string{"--notify=no"},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "off",
				args:         []string{"--notify=off"},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "n",
				args:         []string{"--notify=n"},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "mixed-case OFF",
				args:         []string{"--notify=OFF"},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "later --notify=no overrides earlier --notify",
				args:         []string{"--notify", "--notify=no"},
				wantValue:    "no",
				wantEnabled:  false,
				wantHideNote: false,
			},
			{
				name:         "later --notify=without-note overrides earlier --notify=no",
				args:         []string{"--notify=no", "--notify=without-note"},
				wantValue:    "without-note",
				wantEnabled:  true,
				wantHideNote: true,
			},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				cmd := newSshAgentCmd()
				err := cmd.Flags().Parse(tt.args)
				require.NoError(t, err)

				notifyFlag := cmd.Flags().Lookup("notify")
				require.NotNil(t, notifyFlag)
				require.Equal(t, tt.wantValue, notifyFlag.Value.String())

				mode, ok := notifyFlag.Value.(*sshAgentNotifyMode)
				require.True(t, ok)
				require.Equal(t, tt.wantEnabled, mode.Enabled())
				require.Equal(t, tt.wantHideNote, mode.HideNote())

				if tt.wantKeyLabel != "" {
					keyLabelFlag := cmd.Flags().Lookup("key-label")
					require.NotNil(t, keyLabelFlag)
					require.Equal(t, tt.wantKeyLabel, keyLabelFlag.Value.String())
				}
			})
		}
	})

	t.Run("rejects invalid --notify values", func(t *testing.T) {
		for _, val := range []string{"invalid", "true", "false", "hide-note", "1", "0"} {
			t.Run(val, func(t *testing.T) {
				cmd := newSshAgentCmd()
				err := cmd.Flags().Parse([]string{"--notify=" + val})
				require.ErrorContains(t, err, "--notify")
			})
		}
	})

	t.Run("rejects removed --notify-hide-note flag", func(t *testing.T) {
		cmd := newSshAgentCmd()
		err := cmd.Flags().Parse([]string{"--notify-hide-note"})
		require.ErrorContains(t, err, "unknown flag: --notify-hide-note")
	})

	t.Run("rejects space-separated --notify value with hint", func(t *testing.T) {
		cmd := newSshAgentCmd()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs([]string{"--notify", "without-note"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "--notify=without-note")
	})

	t.Run("rejects unexpected positional argument", func(t *testing.T) {
		cmd := newSshAgentCmd()
		cmd.SilenceUsage = true
		cmd.SilenceErrors = true
		cmd.SetArgs([]string{"extra"})
		err := cmd.Execute()
		require.ErrorContains(t, err, "unknown command")
	})

	t.Run("validates notify modes on flags struct", func(t *testing.T) {
		for _, mode := range []sshAgentNotifyMode{sshAgentNotifyOff, sshAgentNotifyOn, sshAgentNotifyWithoutNote} {
			f := newSSHAgentFlagsWithRequired(t)
			f.Notify = mode
			err := f.Validate()
			require.NoError(t, err)
		}

		f := newSSHAgentFlagsWithRequired(t)
		f.Notify = sshAgentNotifyMode(99)
		err := f.Validate()
		require.ErrorContains(t, err, "invalid --notify mode")
	})
}

type stubAgentNotifier struct {
	mu       sync.Mutex
	messages []notify.Message
	notifyFn func(ctx context.Context, msg notify.Message) (notify.Handle, error)
}

func (n *stubAgentNotifier) Notify(ctx context.Context, msg notify.Message) (notify.Handle, error) {
	n.mu.Lock()
	n.messages = append(n.messages, msg)
	n.mu.Unlock()

	if n.notifyFn != nil {
		return n.notifyFn(ctx, msg)
	}
	return nil, nil
}

func (n *stubAgentNotifier) Close() error {
	return nil
}

type stubAgentNotifyHandle struct {
	closedCh chan struct{}
	once     sync.Once
}

func (h *stubAgentNotifyHandle) Close(_ context.Context) error {
	h.once.Do(func() {
		close(h.closedCh)
	})
	return nil
}

func TestSSHAgentSignNotifications(t *testing.T) {
	newAgent := func(t *testing.T, notifier notify.Notifier, notifyMode sshAgentNotifyMode) (*revaulterSSHAgent, *clienttest.Server, ssh.PublicKey) {
		t.Helper()
		srv := clienttest.NewServer(t)

		flags := &sshAgentFlags{
			Server:       srv.URL,
			RequestKey:   clienttest.RequestKey,
			UserID:       clienttest.UserID,
			KeyLabel:     "ssh",
			Algorithm:    protocolv2.SigningAlgES256,
			NoTrustStore: true,
			Notify:       notifyMode,
		}
		err := flags.Validate()
		require.NoError(t, err)

		client, err := newCoreClient(slog.New(slog.DiscardHandler), flags, nil)
		require.NoError(t, err)

		log := slog.New(slog.DiscardHandler)
		notifications := notify.NewSender(notifier, log)
		t.Cleanup(func() {
			closeErr := notifications.Close()
			require.NoError(t, closeErr)
		})

		a := &revaulterSSHAgent{
			shutdown:      t.Context().Done(),
			client:        client,
			flags:         flags,
			log:           log,
			notifications: notifications,
		}

		keys, err := a.List()
		require.NoError(t, err)
		require.Len(t, keys, 1)
		key, err := ssh.ParsePublicKey(keys[0].Blob)
		require.NoError(t, err)

		return a, srv, key
	}

	t.Run("notifies with note and verification code and dismisses on completion", func(t *testing.T) {
		t.Setenv(cliutil.VerificationCodeFormatEnv, "")

		notifiedCh := make(chan struct{})
		handle := &stubAgentNotifyHandle{closedCh: make(chan struct{})}
		notifier := &stubAgentNotifier{
			notifyFn: func(_ context.Context, _ notify.Message) (notify.Handle, error) {
				close(notifiedCh)
				return handle, nil
			},
		}

		a, srv, key := newAgent(t, notifier, sshAgentNotifyOn)
		data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))
		sig, err := a.Sign(key, data)
		require.NoError(t, err)
		err = key.Verify(data, sig)
		require.NoError(t, err)

		select {
		case <-notifiedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for desktop notification")
		}

		select {
		case <-handle.closedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for desktop notification dismissal")
		}

		notifier.mu.Lock()
		msgs := append([]notify.Message(nil), notifier.messages...)
		notifier.mu.Unlock()
		require.Len(t, msgs, 1)
		require.Equal(t, notify.ApprovalTitle, msgs[0].Title)
		require.Contains(t, msgs[0].Body, "SSH auth as deploy")
		require.Contains(t, msgs[0].Body, cliutil.FormatVerificationCode(srv.LastVerificationCode()))
	})

	t.Run("omits note when --notify=without-note is set", func(t *testing.T) {
		t.Setenv(cliutil.VerificationCodeFormatEnv, "")

		notifiedCh := make(chan struct{})
		handle := &stubAgentNotifyHandle{closedCh: make(chan struct{})}
		notifier := &stubAgentNotifier{
			notifyFn: func(_ context.Context, _ notify.Message) (notify.Handle, error) {
				close(notifiedCh)
				return handle, nil
			},
		}

		a, srv, key := newAgent(t, notifier, sshAgentNotifyWithoutNote)
		data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))
		_, err := a.Sign(key, data)
		require.NoError(t, err)

		select {
		case <-notifiedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for desktop notification")
		}

		select {
		case <-handle.closedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for desktop notification dismissal")
		}

		notifier.mu.Lock()
		msgs := append([]notify.Message(nil), notifier.messages...)
		notifier.mu.Unlock()
		require.Len(t, msgs, 1)
		require.NotContains(t, msgs[0].Body, "SSH auth")
		require.NotContains(t, msgs[0].Body, "deploy")
		require.Contains(t, msgs[0].Body, cliutil.FormatVerificationCode(srv.LastVerificationCode()))
	})

	t.Run("failing notifier does not block or fail signing", func(t *testing.T) {
		notifiedCh := make(chan struct{})
		notifier := &stubAgentNotifier{
			notifyFn: func(_ context.Context, _ notify.Message) (notify.Handle, error) {
				close(notifiedCh)
				return nil, errors.New("dbus unavailable")
			},
		}

		a, _, key := newAgent(t, notifier, sshAgentNotifyOn)
		data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))
		sig, err := a.Sign(key, data)
		require.NoError(t, err)
		err = key.Verify(data, sig)
		require.NoError(t, err)

		select {
		case <-notifiedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for desktop notification attempt")
		}
	})

	t.Run("slow notifier does not block signing and is dismissed once Notify completes", func(t *testing.T) {
		releaseNotify := make(chan struct{})
		handle := &stubAgentNotifyHandle{closedCh: make(chan struct{})}
		notifier := &stubAgentNotifier{
			notifyFn: func(_ context.Context, _ notify.Message) (notify.Handle, error) {
				<-releaseNotify
				return handle, nil
			},
		}

		a, _, key := newAgent(t, notifier, sshAgentNotifyOn)
		data := ssh.Marshal(newTestSSHUserAuthRequest(key, "deploy"))

		// Sign must succeed immediately even while Notify is blocked waiting on releaseNotify
		sig, err := a.Sign(key, data)
		require.NoError(t, err)
		err = key.Verify(data, sig)
		require.NoError(t, err)

		close(releaseNotify)

		select {
		case <-handle.closedCh:
		case <-time.After(2 * time.Second):
			t.Fatal("timed out waiting for in-flight desktop notification dismissal")
		}
	})
}
