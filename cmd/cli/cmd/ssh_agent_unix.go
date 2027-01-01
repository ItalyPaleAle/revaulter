//go:build unix

package cmd

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/cliutil"
	"github.com/italypaleale/revaulter/internal/notify"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

// sshAgentNotifyMode controls desktop notifications for ssh-agent approval requests
// Implements pflag.Value
type sshAgentNotifyMode uint8

const (
	sshAgentNotifyOff sshAgentNotifyMode = iota
	sshAgentNotifyOn
	sshAgentNotifyWithoutNote
)

func (m *sshAgentNotifyMode) Set(s string) error {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "", "yes", "on", "y":
		*m = sshAgentNotifyOn
		return nil
	case "without-note":
		*m = sshAgentNotifyWithoutNote
		return nil
	case "no", "off", "n":
		*m = sshAgentNotifyOff
		return nil
	default:
		return errors.New("must be 'yes' ('on', 'y'), 'without-note', or 'no' ('off', 'n')")
	}
}

func (m sshAgentNotifyMode) String() string {
	switch m {
	case sshAgentNotifyOn:
		return "yes"
	case sshAgentNotifyWithoutNote:
		return "without-note"
	default:
		return "no"
	}
}

func (m sshAgentNotifyMode) Type() string {
	return "string"
}

func (m sshAgentNotifyMode) Enabled() bool {
	return m == sshAgentNotifyOn || m == sshAgentNotifyWithoutNote
}

func (m sshAgentNotifyMode) HideNote() bool {
	return m == sshAgentNotifyWithoutNote
}

type sshAgentFlags struct {
	v2OperationFlagsBase

	SocketPath string
	Comment    string
	AllowPAM   bool
	Notify     sshAgentNotifyMode
}

func newSshAgentCmd() *cobra.Command {
	f := &sshAgentFlags{}
	cmd := &cobra.Command{
		Use:   "ssh-agent",
		Short: "Run an SSH key agent that routes signing through Revaulter",
		Long: `Starts a local SSH agent that listens on a Unix socket.

SSH clients point SSH_AUTH_SOCK at the socket. When they request a signature, the agent sends a sign request to the Revaulter server. The user approves via their browser and passkey, and the resulting signature is returned to SSH.

The agent signs only SSH logins and git signatures (as git does when gpg.format is ssh), refusing anything else.
With --allow-pam, it also signs PAM authentications (pam_ssh_agent_auth format), such as sudo over a forwarded agent.

Note: The signing key must be published from the Revaulter web interface before the agent will advertise it. Publishing attaches an anchor-signed proof that binds the key to your pinned anchor, which is what stops a compromised server from substituting a key of its own. Run "revaulter-cli trust" (or any other revaulter-cli command) at least once with a TTY to pin the server anchor before running the agent in a non-interactive environment.`,
		Args: func(cmd *cobra.Command, args []string) error {
			if len(args) == 0 {
				return nil
			}

			// Because --notify has an optional value, "--notify without-note" leaves "without-note" as a positional argument instead of setting the flag value
			if cmd.Flags().Changed("notify") && strings.TrimSpace(args[0]) != "" {
				var mode sshAgentNotifyMode
				err := mode.Set(args[0])
				if err == nil {
					return fmt.Errorf("unexpected argument %q: pass the value with \"=\" (for example, --notify=%s)", args[0], args[0])
				}
			}

			return cobra.NoArgs(cmd, args)
		},
		RunE: f.Run,
	}

	f.BindBase(cmd)

	_ = cmd.MarkFlagRequired("key-label")
	defaultSocketPath := filepath.Join(defaultSSHAgentSocketDir(), "ssh-agent-<key-label>.sock")

	algFlag := cmd.Flags().Lookup("algorithm")
	if algFlag != nil {
		algFlag.DefValue = protocolv2.SigningAlgES256
		_ = algFlag.Value.Set(protocolv2.SigningAlgES256)
		algFlag.Usage = "Signing algorithm: 'ES256' (default), 'ES384', 'ES512', or 'Ed25519'"
	}

	cmd.Flags().StringVar(&f.SocketPath, "socket", "", "Path for the Unix socket (defaults to "+defaultSocketPath+")")
	cmd.Flags().StringVar(&f.Comment, "comment", "", `Comment attached to the key (default: "revaulter/<key-label>")`)
	cmd.Flags().BoolVar(&f.AllowPAM, "allow-pam", false, "Also sign PAM authentications (pam_ssh_agent_auth format, or pam_rssh with challenge=pam_ssh_agent_auth)")
	notifyFlag := cmd.Flags().VarPF(&f.Notify, "notify", "", "Show a desktop notification with the verification code when an approval request is submitted, set `--notify=without-note` to omit the approval note")
	notifyFlag.NoOptDefVal = "yes"

	return cmd
}

func (f *sshAgentFlags) Validate() error {
	err := f.v2OperationFlagsBase.Validate()
	if err != nil {
		return err
	}

	// Set default algorithm
	if f.Algorithm == "" {
		f.Algorithm = protocolv2.SigningAlgES256
	}

	canonical, ok := protocolv2.NormalizeSigningAlgorithm(f.Algorithm)
	switch {
	case !ok:
		return fmt.Errorf("unsupported signing algorithm %q", f.Algorithm)
	case canonical == protocolv2.SigningAlgEd25519ph:
		return errors.New("ssh-agent does not support Ed25519ph - use ES256, ES384, ES512, or Ed25519")
	case protocolv2.IsMLDSASigningAlgorithm(canonical):
		return fmt.Errorf("ssh-agent does not support %s yet - use ES256, ES384, ES512, or Ed25519", canonical)
	default:
		f.Algorithm = canonical
	}

	// Every sign request submitted by the agent carries a prefixed note, so the prefix eats into the server's limit
	// Per-request details (SSH user, PAM service/user/host) are appended only if they fit, so they aren't counted here
	if len(f.Note) > sshAgentMaxUserNoteLength {
		return fmt.Errorf(
			"note cannot be longer than %d characters when used with ssh-agent (got %d): the agent starts the note with %q, %q, or %q",
			sshAgentMaxUserNoteLength, len(f.Note), sshAgentLoginNotePrefix, sshAgentGitNotePrefix, sshAgentPAMNotePrefix,
		)
	}

	switch f.Notify {
	case sshAgentNotifyOff, sshAgentNotifyOn, sshAgentNotifyWithoutNote:
	default:
		return fmt.Errorf("invalid --notify mode %d", f.Notify)
	}

	return nil
}

func (f *sshAgentFlags) Run(cmd *cobra.Command, _ []string) error {
	log := logging.LogFromContext(cmd.Context())

	// Validate the flags
	err := f.Validate()
	if err != nil {
		return fmt.Errorf("invalid flags: %w", err)
	}

	err = confirmNoMitmProtection(&f.v2OperationFlagsBase)
	if err != nil {
		return err
	}

	// Set the default values
	if f.Comment == "" {
		f.Comment = "revaulter/" + f.KeyLabel
	}
	if f.SocketPath == "" {
		f.SocketPath, err = defaultSSHAgentSocketPath(f.KeyLabel)
		if err != nil {
			return err
		}
	}

	// Get the client for the Revaulter server
	// The agent runs unattended, so it can never prompt to pin an anchor
	client, err := newCoreClient(log, &f.v2OperationFlagsBase, nil)
	if err != nil {
		return err
	}

	// Remove stale socket file if it exists
	_ = os.Remove(f.SocketPath)

	// Create a listener on the UDS
	l, err := listenAgentSocket(f.SocketPath)
	if err != nil {
		return err
	}
	defer func() {
		l.Close()
		_ = os.Remove(f.SocketPath)
	}()

	ctx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var notifications *notify.Sender
	if f.Notify.Enabled() {
		notifications = notify.NewSender(notify.New(log), log)
		defer func() {
			// Dismisses the notifications of requests that are still waiting for approval
			closeErr := notifications.Close()
			if closeErr != nil {
				log.Warn("Failed to close desktop notifications", slog.Any("error", closeErr))
			}
		}()
	}

	a := &revaulterSSHAgent{
		shutdown:      ctx.Done(),
		client:        client,
		flags:         f,
		log:           log,
		notifications: notifications,
	}

	log.Info("SSH agent listening",
		slog.String("socket", f.SocketPath),
		slog.String("keyLabel", f.KeyLabel),
		slog.String("comment", f.Comment),
		slog.Bool("allowPam", f.AllowPAM),
		slog.String("notify", f.Notify.String()),
	)
	fmt.Fprintf(os.Stderr, "export SSH_AUTH_SOCK=%s\n", shellQuote(f.SocketPath))

	// Accept connections in a background goroutine
	go func() {
		for {
			conn, lErr := l.Accept()
			if lErr != nil {
				if shouldStopAccepting(ctx, lErr) {
					return
				}

				if isRetriableAcceptError(lErr) {
					log.Warn("Retriable SSH agent accept error", slog.Any("error", lErr))
					time.Sleep(100 * time.Millisecond)
					continue
				}

				log.Error("SSH agent accept error", slog.Any("error", lErr))
				return
			}

			go func() {
				defer conn.Close()
				// ServeAgent always returns a non-nil error, including io.EOF when the client disconnects normally
				rErr := agent.ServeAgent(a, conn)
				if !errors.Is(rErr, net.ErrClosed) {
					log.Debug("SSH agent connection closed", slog.Any("error", rErr))
				}
			}()
		}
	}()

	// Block until the context is canceled
	<-ctx.Done()

	log.Info("SSH agent shutting down")

	return nil
}

// listenAgentSocket creates the agent's Unix socket listener with owner-only permissions
func listenAgentSocket(socketPath string) (net.Listener, error) {
	// net.Listen creates the socket with 0666&^umask, so narrowing the umask first is what keeps the socket from being briefly world-accessible between Listen and the Chmod below
	// Nothing else in the process creates files concurrently at this point, so temporarily changing the process-wide umask is safe
	oldUmask := syscall.Umask(0o077)
	l, err := net.Listen("unix", socketPath)
	syscall.Umask(oldUmask)
	if err != nil {
		return nil, fmt.Errorf("failed to create Unix socket %s: %w", socketPath, err)
	}

	// Restrict socket to owner-only access
	// The umask above already covers this on platforms that apply it to sockets, this makes the result explicit regardless
	err = os.Chmod(socketPath, 0o600)
	if err != nil {
		l.Close()
		return nil, fmt.Errorf("failed to set socket permissions: %w", err)
	}

	return l, nil
}

// shouldStopAccepting reports whether an accept error is part of normal shutdown
func shouldStopAccepting(ctx context.Context, err error) bool {
	select {
	case <-ctx.Done():
		return true
	default:
	}

	return errors.Is(err, net.ErrClosed)
}

// isRetriableAcceptError reports whether an accept error should be retried
func isRetriableAcceptError(err error) bool {
	return errors.Is(err, syscall.EINTR) ||
		errors.Is(err, syscall.ECONNABORTED) ||
		errors.Is(err, syscall.EMFILE) ||
		errors.Is(err, syscall.ENFILE) ||
		errors.Is(err, syscall.ENOBUFS) ||
		errors.Is(err, syscall.ENOMEM)
}

// defaultSSHAgentSocketPath returns a socket path under a private per-user directory
// It creates the directories that are missing, and fails if another user could replace the socket
func defaultSSHAgentSocketPath(keyLabel string) (string, error) {
	// Check every directory from the outermost one that must be private
	// When XDG_RUNTIME_DIR is unset that's the per-user directory under the temporary directory, which other users could otherwise create first, as a symlink or with a mode that lets them swap its contents
	base, dir := defaultSSHAgentSocketDirs()
	for _, d := range []string{base, dir} {
		err := ensurePrivateDir(d)
		if err != nil {
			return "", fmt.Errorf("SSH agent socket directory: %w - fix it or choose another path with --socket", err)
		}
	}

	return filepath.Join(dir, "ssh-agent-"+keyLabel+".sock"), nil
}

// defaultSSHAgentSocketDir returns the resolved private directory for the default socket path
func defaultSSHAgentSocketDir() string {
	_, dir := defaultSSHAgentSocketDirs()
	return dir
}

// defaultSSHAgentSocketDirs returns the directory for the default socket path, and the directory that contains it
// Both must be private to the current user
func defaultSSHAgentSocketDirs() (base string, dir string) {
	base = os.Getenv("XDG_RUNTIME_DIR")
	if base == "" {
		base = filepath.Join(os.TempDir(), fmt.Sprintf("revaulter-ssh-agent-%d", os.Getuid()))
	}

	return base, filepath.Join(base, "revaulter")
}

// ensurePrivateDir creates dir with mode 0700 if it doesn't exist, and checks that it's a directory owned by the current user that no one else can access
// For existing directories, report wrong modes
func ensurePrivateDir(dir string) error {
	err := os.Mkdir(dir, 0o700)
	created := err == nil
	if err != nil && !errors.Is(err, fs.ErrExist) {
		return fmt.Errorf("failed to create %s: %w", dir, err)
	}

	// Use Lstat so a symlink is detected instead of followed
	info, err := os.Lstat(dir)
	if err != nil {
		return fmt.Errorf("failed to check %s: %w", dir, err)
	}

	st, ok := info.Sys().(*syscall.Stat_t)
	switch {
	case info.Mode()&fs.ModeSymlink != 0:
		return fmt.Errorf("%s is a symlink", dir)
	case !info.IsDir():
		return fmt.Errorf("%s is not a directory", dir)
	case !ok || int64(st.Uid) != int64(os.Getuid()):
		return fmt.Errorf("%s is not owned by the current user", dir)
	}

	// Mkdir applies the umask, so a new directory may need its mode set explicitly
	perm := info.Mode().Perm()
	if created && perm != 0o700 {
		err = os.Chmod(dir, 0o700)
		if err != nil {
			return fmt.Errorf("failed to set the permissions of %s: %w", dir, err)
		}

		perm = 0o700
	}

	if perm&0o077 != 0 {
		return fmt.Errorf("%s can be accessed by other users (mode %04o, it must be 0700)", dir, perm)
	}

	return nil
}

// revaulterSSHAgent implements agent.Agent, routing all sign requests through Revaulter
type revaulterSSHAgent struct {
	shutdown      <-chan struct{}
	client        *clientcore.Client
	flags         *sshAgentFlags
	log           *slog.Logger
	notifications *notify.Sender
}

// List returns the signing public key registered for the configured label
func (a *revaulterSSHAgent) List() ([]*agent.Key, error) {
	ctx, cancel := a.operationContext(30 * time.Second)
	defer cancel()

	advertised, err := a.fetchSigningPubkey(ctx)
	if err != nil {
		// ServeAgent only reports a generic failure to the SSH client, so without this the reason is invisible to the operator
		a.log.Error("Failed to list the signing key", slog.Any("error", err))
		return nil, err
	}

	return []*agent.Key{{
		Format:  advertised.SSHPub.Type(),
		Blob:    advertised.SSHPub.Marshal(),
		Comment: a.flags.Comment,
	}}, nil
}

// Sign submits a sign request to the Revaulter server and translates the response into SSH wire format
func (a *revaulterSSHAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	// Sign only SSH logins, git signatures, and PAM authentications if allowed, so a forwarded agent can't get a signature over anything else, such as a release digest or a JWT
	note, pamReq, err := sshAgentSignNote(data, key, a.flags.Note, a.flags.AllowPAM)
	if err != nil {
		a.log.Error("Refusing to sign", slog.Any("error", err))
		return nil, err
	}

	ctx, cancel := a.operationContext(a.signTimeout())
	defer cancel()

	advertised, err := a.validateSigningKey(ctx, key)
	if err != nil {
		// As in List, the SSH client only ever sees a generic failure
		a.log.Error("Refusing to sign", slog.Any("error", err))
		return nil, err
	}

	// Compute the value to sign
	var value string
	ecParams, isECDSA := protocolv2.ECDSAParameters(a.flags.Algorithm)
	if isECDSA {
		// RFC 5656 pairs nistp256/384/521 with SHA-256/384/512, matching JWA's ES256/384/512
		h := ecParams.Hash.New()
		_, _ = h.Write(data)
		value = base64.RawURLEncoding.EncodeToString(h.Sum(nil))
	} else {
		// For Ed25519, hashing is done during the signing process
		err = ensureWithinInputLimit("ssh-agent signing input", len(data))
		if err != nil {
			return nil, err
		}

		value = base64.RawURLEncoding.EncodeToString(data)
	}

	var pendingNotification *notify.Pending
	defer func() {
		pendingNotification.Dismiss()
	}()

	// Submit the sign request and wait for the user to approve it in the browser
	res, err := a.client.Execute(ctx, clientcore.Request{
		Operation: protocolv2.OperationSign,
		KeyLabel:  a.flags.KeyLabel,
		Algorithm: a.flags.Algorithm,
		Timeout:   a.flags.GetTimeoutDuration(),
		Note:      note,
		Value:     value,
		OnSubmitted: func(state string, code protocolv2.VerificationCode) {
			formattedCode := cliutil.FormatVerificationCode(code)
			attrs := []any{
				slog.String("state", state),
				slog.String("verificationCode", formattedCode),
			}
			a.log.Info("Waiting for browser confirmation", append(attrs, pamLogAttrs(pamReq)...)...)

			if a.notifications != nil {
				msg := notify.FormatApprovalMessage(note, formattedCode, a.flags.Notify.HideNote())
				pendingNotification = a.notifications.Send(msg)
			}
		},
	})
	if err != nil {
		return nil, fmt.Errorf("sign request failed: %w", err)
	}

	// Parse and validate the response
	signResp, sigBytes, err := parseAndValidateV2SignResponse(res.State, a.flags.KeyLabel, a.flags.Algorithm, res.Payload)
	if err != nil {
		return nil, err
	}

	// The browser reports which key it signed with, inside the E2EE envelope the server cannot read or forge
	// Comparing it against the advertised key catches a server that served one key to List() and relayed a signature from another
	if signResp.SigningKeyID == "" {
		err = errors.New("sign response does not report a signing key id - the server is running a version that is too old for this version of revaulter-cli")
		a.log.Error("Refusing to return the signature", slog.Any("error", err))
		return nil, err
	}
	if subtle.ConstantTimeCompare([]byte(signResp.SigningKeyID), []byte(advertised.KeyID)) != 1 {
		err = fmt.Errorf("the browser signed with key %q but the server advertised key %q", signResp.SigningKeyID, advertised.KeyID)
		a.log.Error("Refusing to return the signature", slog.Any("error", err))
		return nil, err
	}

	sig := &ssh.Signature{Format: key.Type()}
	if isECDSA {
		// Convert IEEE P1363 r||s to the SSH ECDSA wire format: mpint r, mpint s
		r := new(big.Int).SetBytes(sigBytes[:ecParams.CoordinateSize])
		s := new(big.Int).SetBytes(sigBytes[ecParams.CoordinateSize:])
		sig.Blob = ssh.Marshal(struct{ R, S *big.Int }{R: r, S: s})
	} else {
		sig.Blob = sigBytes
	}
	err = key.Verify(data, sig)
	if err != nil {
		return nil, fmt.Errorf("verify SSH signature response: %w", err)
	}

	return sig, nil
}

const (
	// sshAgentLoginNotePrefix is prepended to the user's --note on sign requests for SSH logins
	sshAgentLoginNotePrefix = "SSH auth"

	// sshAgentGitNotePrefix is prepended to the user's --note on sign requests for git signatures
	sshAgentGitNotePrefix = "Git signature"

	// sshAgentMaxUserNoteLength is how much of the server's note budget is left for the user's own --note
	// The longer prefix and the space that joins it to the user's text count against protocolv2.MaxNoteLength
	sshAgentMaxUserNoteLength = protocolv2.MaxNoteLength - max(len(sshAgentLoginNotePrefix), len(sshAgentGitNotePrefix), len(sshAgentPAMNotePrefix)) - 1
)

// errUnsupportedSignData is returned when the agent is asked to sign data that isn't an SSH login, a git signature, or an allowed PAM authentication with its key
var errUnsupportedSignData = errors.New("the agent signs only SSH logins and git signatures with its key, and PAM authentications with --allow-pam")

// sshAgentSignNote validates data for key and returns the approval note
// For PAM requests, it also returns the parsed request details for logging
func sshAgentSignNote(data []byte, key ssh.PublicKey, extra string, allowPAM bool) (string, *pamAuthRequest, error) {
	// A login request can't start with the magic preamble: read as the length of its session ID, it would be over 1 GB
	if bytes.HasPrefix(data, []byte(sshSigMagic)) {
		err := parseGitSignatureRequest(data)
		if err != nil {
			return "", nil, err
		}

		return sshAgentGitNote(extra), nil, nil
	}

	// PAM requests are shaped like logins, with their own message type and service
	if isPAMAuthRequest(data) {
		if !allowPAM {
			return "", nil, fmt.Errorf("%w: %w", errUnsupportedSignData, errPAMNotAllowed)
		}

		req, err := parsePAMAuthRequest(data, key)
		if err != nil {
			return "", nil, err
		}

		return sshAgentPAMNote(extra, req), &req, nil
	}

	user, err := parseSSHUserAuthRequest(data, key)
	if err != nil {
		return "", nil, err
	}

	return sshAgentLoginNote(extra, user), nil, nil
}

// sshAgentGitNote returns the note shown to the user for git signature approvals
func sshAgentGitNote(extra string) string {
	if extra == "" {
		return sshAgentGitNotePrefix
	}

	return sshAgentGitNotePrefix + " " + extra
}

// sshAgentLoginNote returns the note shown to the user for SSH login approvals
// It ends with the user name the SSH client logs in as, shortened if it doesn't fit in the note
func sshAgentLoginNote(extra string, sshUser string) string {
	note := sshAgentLoginNotePrefix
	if extra != "" {
		note += " " + extra
	}

	user := sanitizeSSHUserForNote(sshUser)
	room := protocolv2.MaxNoteLength - len(note) - len(" as ")
	switch {
	case user == "" || room < len("x..."):
		return note
	case len(user) > room:
		user = user[:room-len("...")] + "..."
	}

	return note + " as " + user
}

// sanitizeSSHUserForNote replaces the characters that notes can't contain
// Spaces are replaced too, so the remote end, which chooses the user name, can't make it read like the rest of the note
func sanitizeSSHUserForNote(user string) string {
	b := []byte(user)
	for i, ch := range b {
		if (ch < 'A' || ch > 'Z') && (ch < 'a' || ch > 'z') && (ch < '0' || ch > '9') && ch != '.' && ch != '_' && ch != '-' {
			b[i] = '_'
		}
	}

	return string(b)
}

const (
	// sshMsgUserAuthRequest is the SSH_MSG_USERAUTH_REQUEST message number (RFC 4252)
	sshMsgUserAuthRequest = 50
	// sshAuthMethodPublicKey is the public key authentication method (RFC 4252 section 7)
	sshAuthMethodPublicKey = "publickey"
	// sshAuthMethodPublicKeyHostBound is the OpenSSH variant of the public key method that also binds the server's host key
	sshAuthMethodPublicKeyHostBound = "publickey-hostbound-v00@openssh.com"
)

// sshUserAuthSignedData is the data an SSH client signs to log in with a public key (RFC 4252 section 7)
// What follows the key depends on the method
type sshUserAuthSignedData struct {
	SessionID []byte
	Type      byte
	User      string
	Service   string
	Method    string
	// HasSignature is a boolean, read as a byte so that only the value 1 is accepted
	HasSignature byte
	Algorithm    string
	PublicKey    []byte
	Rest         []byte `ssh:"rest"`
}

// parseSSHUserAuthRequest checks that data is what an SSH client signs to log in with key, and returns the user name it logs in as
// The checks match what OpenSSH's agent does for keys restricted to logins
func parseSSHUserAuthRequest(data []byte, key ssh.PublicKey) (string, error) {
	if key == nil {
		return "", errors.New("missing SSH public key")
	}

	var req sshUserAuthSignedData
	err := ssh.Unmarshal(data, &req)
	if err != nil {
		return "", fmt.Errorf("%w: %w", errUnsupportedSignData, err)
	}

	switch {
	case len(req.SessionID) == 0:
		return "", fmt.Errorf("%w: the session ID is empty", errUnsupportedSignData)
	case req.Type != sshMsgUserAuthRequest:
		return "", fmt.Errorf("%w: unexpected message type %d", errUnsupportedSignData, req.Type)
	case req.Service != "ssh-connection":
		return "", fmt.Errorf("%w: unexpected service %q", errUnsupportedSignData, req.Service)
	case req.HasSignature != 1:
		return "", fmt.Errorf("%w: the request doesn't carry a signature", errUnsupportedSignData)
	case req.Algorithm != key.Type():
		return "", fmt.Errorf("%w: unexpected key algorithm %q", errUnsupportedSignData, req.Algorithm)
	case !bytes.Equal(req.PublicKey, key.Marshal()):
		return "", fmt.Errorf("%w: the request is for another key", errUnsupportedSignData)
	}

	switch req.Method {
	case sshAuthMethodPublicKey:
		if len(req.Rest) != 0 {
			return "", fmt.Errorf("%w: unexpected data after the key", errUnsupportedSignData)
		}
	case sshAuthMethodPublicKeyHostBound:
		// The server's host key follows, and nothing else
		var hostBound struct {
			HostKey []byte
		}
		err = ssh.Unmarshal(req.Rest, &hostBound)
		if err != nil {
			return "", fmt.Errorf("%w: invalid host key: %w", errUnsupportedSignData, err)
		}
		_, err = ssh.ParsePublicKey(hostBound.HostKey)
		if err != nil {
			return "", fmt.Errorf("%w: invalid host key: %w", errUnsupportedSignData, err)
		}
	default:
		return "", fmt.Errorf("%w: unexpected method %q", errUnsupportedSignData, req.Method)
	}

	return req.User, nil
}

const (
	// sshSigMagic starts the data that "ssh-keygen -Y sign" asks the agent to sign (PROTOCOL.sshsig in OpenSSH)
	sshSigMagic = "SSHSIG"
	// sshSigNamespaceGit is the namespace git uses for commit and tag signatures
	sshSigNamespaceGit = "git"
)

// sshSigSignedData is the data that "ssh-keygen -Y sign" asks the agent to sign, after the magic preamble
// It holds a hash of the message, not the message
type sshSigSignedData struct {
	Namespace string
	// Reserved is empty today, and the format says to ignore it
	Reserved      []byte
	HashAlgorithm string
	Hash          []byte
}

// parseGitSignatureRequest checks that data is what "ssh-keygen -Y sign" asks the agent to sign for git
// Signatures for other namespaces are refused
func parseGitSignatureRequest(data []byte) error {
	var req sshSigSignedData
	err := ssh.Unmarshal(data[len(sshSigMagic):], &req)
	if err != nil {
		return fmt.Errorf("%w: invalid SSH signature request: %w", errUnsupportedSignData, err)
	}

	if req.Namespace != sshSigNamespaceGit {
		return fmt.Errorf("%w: SSH signatures for namespace %q aren't allowed", errUnsupportedSignData, req.Namespace)
	}

	var hashSize int
	switch req.HashAlgorithm {
	case "sha256":
		hashSize = sha256.Size
	case "sha512":
		hashSize = sha512.Size
	default:
		return fmt.Errorf("%w: unexpected hash algorithm %q", errUnsupportedSignData, req.HashAlgorithm)
	}
	if len(req.Hash) != hashSize {
		return fmt.Errorf("%w: the hash is %d bytes, not %d", errUnsupportedSignData, len(req.Hash), hashSize)
	}

	return nil
}

// validateSigningKey rejects sign requests for keys this agent did not advertise
// Returns the advertised key so the caller can cross-check it against the key the browser reports having actually used
func (a *revaulterSSHAgent) validateSigningKey(ctx context.Context, key ssh.PublicKey) (advertisedSigningKey, error) {
	if key == nil {
		return advertisedSigningKey{}, errors.New("missing SSH public key")
	}

	advertised, err := a.fetchSigningPubkey(ctx)
	if err != nil {
		return advertisedSigningKey{}, fmt.Errorf("fetch advertised signing key: %w", err)
	}

	if !bytes.Equal(key.Marshal(), advertised.SSHPub.Marshal()) {
		return advertisedSigningKey{}, errors.New("requested SSH key is not managed by this agent")
	}

	return advertised, nil
}

// operationContext creates a per-agent-operation context that is cancelled on agent shutdown or timeout
func (a *revaulterSSHAgent) operationContext(timeout time.Duration) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	done := make(chan struct{})

	go func() {
		select {
		case <-a.shutdown:
			cancel()
		case <-done:
		}
	}()

	return ctx, func() {
		close(done)
		cancel()
	}
}

var errSSHNotSupported = errors.New("not supported")

// Add, Remove, RemoveAll, Lock, Unlock, Signers are not supported
func (a *revaulterSSHAgent) Add(_ agent.AddedKey) error     { return errSSHNotSupported }
func (a *revaulterSSHAgent) Remove(_ ssh.PublicKey) error   { return errSSHNotSupported }
func (a *revaulterSSHAgent) RemoveAll() error               { return errSSHNotSupported }
func (a *revaulterSSHAgent) Lock(_ []byte) error            { return errSSHNotSupported }
func (a *revaulterSSHAgent) Unlock(_ []byte) error          { return errSSHNotSupported }
func (a *revaulterSSHAgent) Signers() ([]ssh.Signer, error) { return nil, errSSHNotSupported }

// advertisedSigningKey is the signing key the agent advertises to SSH clients, after it has been bound to the pinned anchor
// KeyID is the RFC 7638 JWK thumbprint, which is the same identifier the browser echoes in the E2EE sign response
type advertisedSigningKey struct {
	SSHPub ssh.PublicKey
	KeyID  string
}

// fetchSigningPubkey retrieves the stored signing public key for the configured label and algorithm
// The key is only returned after its anchor-signed publication proof has been verified against the anchor pinned in the trust store, so a compromised server cannot substitute a key of its choosing
func (a *revaulterSSHAgent) fetchSigningPubkey(parentCtx context.Context) (advertisedSigningKey, error) {
	key, err := a.client.SigningPublicKey(parentCtx, a.flags.KeyLabel, a.flags.Algorithm)
	if err != nil {
		return advertisedSigningKey{}, err
	}

	// Convert the public key into the SSH public key format
	var sshPub ssh.PublicKey
	switch pub := key.PublicKey.(type) {
	case *ecdsa.PublicKey:
		sshPub, err = ssh.NewPublicKey(pub)
	case ed25519.PublicKey:
		sshPub, err = ssh.NewPublicKey(pub)
	default:
		return advertisedSigningKey{}, fmt.Errorf("unsupported SSH signing key type %T", key.PublicKey)
	}
	if err != nil {
		return advertisedSigningKey{}, fmt.Errorf("build SSH public key: %w", err)
	}

	return advertisedSigningKey{SSHPub: sshPub, KeyID: key.KeyID}, nil
}

// shellQuote returns a POSIX single-quoted shell literal
func shellQuote(value string) string {
	return "'" + strings.ReplaceAll(value, "'", "'\\''") + "'"
}

// signTimeout returns the per-request sign timeout: flags timeout + grace, or a 5-minute default
func (a *revaulterSSHAgent) signTimeout() time.Duration {
	const defaultTimeout = 5 * time.Minute
	const grace = 30 * time.Second

	d := a.flags.GetTimeoutDuration()
	if d > 0 {
		return d + grace
	}

	return defaultTimeout
}
