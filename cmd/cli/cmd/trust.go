package cmd

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/cliutil"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

type trustCmd struct {
	Server string

	// At most one of RequestKey or RequestKeyFile can be set, and one is required unless Fingerprint is set (cobra enforces both)
	// Run() resolves the file into RequestKey, so GetRequestKey reads the key from a single place
	RequestKey     string
	RequestKeyFile string
	UserID         string

	Fingerprint string
	Replace     bool

	Insecure       bool
	NoH2C          bool
	TrustStorePath string
	Yes            bool
}

// These methods implement coreClientFlags so trustCmd can be passed to newCoreClient
func (c *trustCmd) GetServer() string {
	return c.Server
}

func (c *trustCmd) GetRequestKey() string {
	return c.RequestKey
}

func (c *trustCmd) GetRequestKeyFile() string {
	return c.RequestKeyFile
}

func (c *trustCmd) GetUserID() string {
	return c.UserID
}

func (c *trustCmd) GetConnectionOptions() (bool, bool) {
	return c.Insecure, c.NoH2C
}

func (c *trustCmd) GetTrustStorePath() string {
	return c.TrustStorePath
}

func (c *trustCmd) GetNoTrustStore() bool {
	return false
}

func newTrustCmd() *cobra.Command {
	impl := &trustCmd{}
	cmd := &cobra.Command{
		Use:   "trust",
		Short: "Pin a Revaulter server's anchor in the local trust store",
		Long: `Pins the hybrid anchor public keys (ES384 + ML-DSA-87) of a Revaulter user in the local trust store.

The recommended way is to copy the command shown in the web UI, under Settings → User, which pins the anchor fingerprint with --fingerprint.
When the request key is enabled, that command also passes it, so the CLI checks the server's anchor against the fingerprint right away. The anchor is also checked on each CLI command.

Without --fingerprint, the CLI connects to the server, fetches the anchor, verifies the bundle signatures, and pins the anchor using TOFU (Trust On First Use) after asking for confirmation.

All subsequent commands (sign, encrypt, decrypt, ssh-agent) verify the pinned anchor and refuse to proceed if it changes unexpectedly.

If the anchor is already pinned and matches, the command confirms it and exits successfully.`,
		RunE: impl.Run,
	}

	defaultPath, _ := clientcore.DefaultTrustStorePath()
	var trustStoreDefault string
	if defaultPath != "" {
		trustStoreDefault = " (defaults to " + defaultPath + ")"
	}

	// Set flags
	cmd.Flags().StringVarP(&impl.Server, "server", "s", "", "Address of the Revaulter server")
	_ = cmd.MarkFlagRequired("server")
	cmd.Flags().StringVarP(&impl.RequestKey, "request-key", "k", "", "Per-user request key used to authenticate with the server, or a JWT from a trusted OIDC issuer (which requires --user-id). Required unless --fingerprint is set. Mutually exclusive with --request-key-file")
	cmd.Flags().StringVar(&impl.RequestKeyFile, "request-key-file", "", "Path to a file containing the per-user request key, mutually exclusive with --request-key")
	cmd.MarkFlagsMutuallyExclusive("request-key", "request-key-file")
	cmd.Flags().StringVar(&impl.UserID, "user-id", "", "ID of the user the request is for, as shown in the web UI under Settings → User. Required unless an anchor is already pinned for the server, with --fingerprint, and when the request key is a JWT")
	cmd.Flags().StringVar(&impl.Fingerprint, "fingerprint", "", "Anchor fingerprint to pin, as shown in the web UI under Settings → User. Requires --user-id")
	cmd.Flags().BoolVar(&impl.Replace, "replace", false, "Replace a different anchor that is already pinned for the user. Requires --fingerprint")
	cmd.Flags().BoolVar(&impl.Insecure, "insecure", false, "Skip TLS certificate validation when connecting to the Revaulter server")
	cmd.Flags().BoolVar(&impl.NoH2C, "no-h2c", false, "Do not attempt connecting with HTTP/2 Cleartext when not using TLS")
	cmd.Flags().StringVar(&impl.TrustStorePath, "trust-store", "", "Path to the anchor trust store"+trustStoreDefault)
	cmd.Flags().BoolVarP(&impl.Yes, "yes", "y", false, "Accept the anchor fingerprint without prompting (for non-interactive use)")
	cmd.MarkFlagsMutuallyExclusive("fingerprint", "yes")
	cmd.MarkFlagsOneRequired("request-key", "request-key-file", "fingerprint")

	return cmd
}

func (c *trustCmd) Run(cmd *cobra.Command, _ []string) error {
	log := logging.LogFromContext(cmd.Context())
	c.Server = strings.TrimSuffix(c.Server, "/")

	hasRequestKey := c.RequestKey != "" || c.RequestKeyFile != ""
	switch {
	case c.Replace && c.Fingerprint == "":
		return errors.New("--replace requires --fingerprint")
	case c.Fingerprint != "" && c.UserID == "":
		return errors.New("--fingerprint requires --user-id")
	}

	if hasRequestKey {
		requestKey, err := resolveRequestKey(c.RequestKey, c.RequestKeyFile)
		if err != nil {
			return err
		}

		c.RequestKey = requestKey
	}

	if c.Fingerprint != "" {
		return c.pinFingerprint(cmd.Context(), log, hasRequestKey)
	}

	return c.pinOnFirstUse(cmd.Context(), log)
}

// pinFingerprint pins the anchor fingerprint passed with --fingerprint
// When a request key is available, it also checks that the server presents that anchor now
func (c *trustCmd) pinFingerprint(ctx context.Context, log *slog.Logger, verify bool) error {
	path, err := clientcore.ResolveTrustStorePath(c.TrustStorePath)
	if err != nil {
		return err
	}

	ts, err := clientcore.LoadTrustStore(path)
	if err != nil {
		return err
	}

	changed, err := ts.PinFingerprint(c.Server, c.UserID, c.Fingerprint, c.Replace)
	if errors.Is(err, clientcore.ErrDifferentAnchorPinned) {
		return fmt.Errorf("%w - if you're sure the new fingerprint is correct, run the command again with --replace", err)
	} else if err != nil {
		return err
	}

	if verify {
		var updated bool
		updated, err = c.verifyServerAnchor(ctx, log, ts)
		if err != nil {
			return err
		}
		changed = changed || updated
	}

	if changed {
		err = saveTrustStore(log, path, ts)
		if err != nil {
			return err
		}

		log.Info("Anchor pinned",
			slog.String("server", c.Server),
			slog.String("userId", c.UserID),
			slog.String("trustStore", path),
		)
	}

	switch {
	case changed && verify:
		fmt.Fprintf(os.Stderr, "Anchor pinned for %s (user %s), and verified against the server\nTrust store: %s\n", c.Server, c.UserID, path)
	case changed:
		fmt.Fprintf(os.Stderr, "Anchor pinned for %s (user %s)\nThe server's anchor will be checked against it the next time the CLI connects\nTrust store: %s\n", c.Server, c.UserID, path)
	case verify:
		fmt.Fprintf(os.Stderr, "Anchor for %s (user %s) is already pinned — verified OK\n", c.Server, c.UserID)
	default:
		fmt.Fprintf(os.Stderr, "Anchor for %s (user %s) is already pinned with this fingerprint\n", c.Server, c.UserID)
	}

	return nil
}

// verifyServerAnchor fetches the server's anchor bundle and checks it against the pin in ts
// The pin must already be in ts: without a confirmer, a server presenting a different anchor fails instead of being pinned on first use
func (c *trustCmd) verifyServerAnchor(ctx context.Context, log *slog.Logger, ts *clientcore.TrustStore) (changed bool, err error) {
	client, err := newCoreClient(log, c, nil)
	if err != nil {
		return false, err
	}

	resp, err := client.FetchPubkeyBundle(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to fetch server pubkey bundle: %w", err)
	}

	return clientcore.VerifyAndPinAnchor(c.Server, resp, ts, nil)
}

// pinOnFirstUse fetches the server's anchor and pins it after the user confirms it (TOFU)
func (c *trustCmd) pinOnFirstUse(ctx context.Context, log *slog.Logger) error {
	// Get a client for the server
	client, err := newCoreClient(log, c, nil)
	if err != nil {
		return err
	}

	// Resolve the trust store path and load the trust store
	path, err := client.TrustStorePath()
	if err != nil {
		return err
	}

	ts, err := clientcore.LoadTrustStore(path)
	if err != nil {
		return err
	}

	// Fetch the pubkey bundle
	resp, err := client.FetchPubkeyBundle(ctx)
	if err != nil {
		return fmt.Errorf("failed to fetch server pubkey bundle: %w", err)
	}

	_, alreadyPinned := ts.Entries[clientcore.TrustStoreKey(c.Server, resp.UserID)]
	changed, err := clientcore.VerifyAndPinAnchor(c.Server, resp, ts, c.anchorConfirmer())
	if err != nil {
		return err
	}

	// Save if the anchor was pinned, or if an existing pin was completed
	if changed {
		err = saveTrustStore(log, path, ts)
		if err != nil {
			return err
		}
	}

	if alreadyPinned {
		fmt.Fprintf(os.Stderr, "Anchor for %s (user %s) is already pinned — verified OK\n", c.Server, resp.UserID)
		return nil
	}

	fmt.Fprintf(os.Stderr, "Anchor pinned for %s (user %s)\nTrust store: %s\n", c.Server, resp.UserID, path)
	log.Info("Anchor pinned",
		slog.String("server", c.Server),
		slog.String("userId", resp.UserID),
		slog.String("trustStore", path),
	)

	return nil
}

// saveTrustStore writes the trust store, wrapping errors with context for the user
func saveTrustStore(log *slog.Logger, path string, ts *clientcore.TrustStore) error {
	err := clientcore.SaveTrustStore(log, path, ts)
	if err != nil {
		return fmt.Errorf("save trust store: %w", err)
	}

	return nil
}

// anchorConfirmer builds the confirmer used for first-contact pinning
// --yes accepts without prompting (for scripts/CI), otherwise a TTY is required
func (c *trustCmd) anchorConfirmer() clientcore.ConfirmAnchorFunc {
	if c.Yes {
		return func(server, userID, fingerprint string) (bool, error) {
			fmt.Fprintf(os.Stderr, "Pinning anchor for %s (user %s) without confirmation (--yes).\n", server, userID)
			fmt.Fprintf(os.Stderr, "Anchor fingerprint:\n%s\n", clientcore.FormatFingerprint(fingerprint, 2))
			return true, nil
		}
	}

	if !cliutil.IsInteractiveTerminal() {
		return func(server, userID, fingerprint string) (bool, error) {
			return false, fmt.Errorf(
				"anchor for %s (user %s) is not pinned yet (fingerprint %s); rerun with a TTY, pass the fingerprint shown in the web UI with --fingerprint, or use --yes for non-interactive pinning",
				server, userID, fingerprint,
			)
		}
	}

	// Prompt the user for confirmation
	reader := bufio.NewReader(os.Stdin)
	return func(server, userID, fingerprint string) (bool, error) {
		fmt.Fprintf(os.Stderr, "First contact with %s for user %s.\n", server, userID)
		fmt.Fprintf(os.Stderr, "Anchor fingerprint:\n%s\n", clientcore.FormatFingerprint(fingerprint, 2))
		fmt.Fprintf(os.Stderr, "Check that it matches the fingerprint shown in the web UI under Settings → User.\n")
		fmt.Fprint(os.Stderr, "Pin this anchor? [y/N]: ")

		// Read the response
		line, err := reader.ReadString('\n')
		if err != nil {
			return false, fmt.Errorf("read answer: %w", err)
		}

		line = strings.ToLower(strings.TrimSpace(line))
		return line == "y" || line == "yes", nil
	}
}
