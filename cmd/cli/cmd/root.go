package cmd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/spf13/cobra"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/utils/logging"
)

var (
	rootCmd = &cobra.Command{
		Use:           "revaulter-cli",
		Short:         "A CLI for interacting with Revaulter",
		Long:          `revaulter-cli helps interacting with Revaulter v2 servers`,
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRun: func(cmd *cobra.Command, args []string) {
			// Enable debug logging if the verbose flag is set
			if pf.Verbose {
				pf.logLevel.Set(slog.LevelDebug)
			}
		},
	}
	pf persistentFlags
)

type persistentFlags struct {
	Verbose bool

	logLevel *slog.LevelVar
}

func init() {
	pf.logLevel = &slog.LevelVar{}
	pf.logLevel.Set(slog.LevelInfo)

	// Set persistent flags
	rootCmd.PersistentFlags().BoolVarP(&pf.Verbose, "verbose", "V", false, "Show debug-level logs")

	// Register sub-commands
	cmds := []*cobra.Command{
		newV2OperationCmd("encrypt", "Encrypt data", func() v2OperationFlags { return &v2OperationFlagsEncrypt{} }),
		newV2OperationCmd("decrypt", "Decrypt data", func() v2OperationFlags { return &v2OperationFlagsDecrypt{} }),
		newV2OperationCmd("sign", "Sign data", func() v2OperationFlags { return &v2OperationFlagsSign{} }),
		newCheckCmd(),
		newVersionCmd(),
		newTrustCmd(),
	}

	// The ssh-agent command is only available on Unix systems
	sshAgentCmd := newSshAgentCmd()
	if sshAgentCmd != nil {
		cmds = append(cmds, sshAgentCmd)
	}

	rootCmd.AddCommand(cmds...)
}

// Run executes the root command
func Run() bool {
	// Get the logger
	// Logs are printed to stderr
	log := slog.New(logging.SlogHandler(false, pf.logLevel, os.Stderr))
	slog.SetDefault(log)

	// Create a context with the logger built-in
	ctx := logging.LogToContext(context.Background(), log)

	// Run the command
	err := rootCmd.ExecuteContext(ctx)
	if errors.Is(err, clientcore.ErrUserIDRequired) {
		// Tell the user how to pass the user ID
		err = fmt.Errorf("%w (pass it with --user-id)", err)
	} else if errors.Is(err, clientcore.ErrRequestExpired) {
		// Tell the user how to allow more time
		err = fmt.Errorf("%w (use --timeout to allow more time)", err)
	}
	if err != nil {
		log.Error(err.Error())
		return false
	}

	return true
}
