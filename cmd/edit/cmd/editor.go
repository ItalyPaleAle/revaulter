package cmd

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"
)

// pollInterval is how often the temporary file is checked for changes while the editor is running
// It is short enough that a save feels immediate, and long enough that watching a file costs nothing
const pollInterval = 400 * time.Millisecond

// editorStopTimeout is how long the editor has to exit after this process receives SIGHUP or SIGTERM, before it's killed
// Editors exit right away on those signals, so this only matters for one that ignores them
// It's a variable so tests can shorten it
var editorStopTimeout = 5 * time.Second

// editSession runs an editor on the decrypted contents of a file, re-encrypting them every time the editor saves
type editSession struct {
	file   *encryptedFile
	log    *slog.Logger
	editor string
	// Do not add the "--wait" flag to editors that need it
	noAutoWait bool
	// When set, the log is paused while the editor is running, and everything logged in the meantime is written out when it exits
	logOutput *pausableWriter

	// Path of the temporary file the editor works on
	tempPath string
	// Hash of the contents that are currently persisted in the encrypted file
	savedHash [32]byte
	// Modification time of the temporary file as this tool last wrote it
	tempModTime time.Time
	// Whether the encrypted file has been written at least once
	saved bool
	// Number of times the contents have been saved during this session
	saveCount int
}

// resolveEditor returns the command to launch, from the --editor flag or the usual environment variables
func resolveEditor(flag string) (string, error) {
	candidates := []string{flag, os.Getenv("VISUAL"), os.Getenv("EDITOR")}
	for _, c := range candidates {
		c = strings.TrimSpace(c)
		if c != "" {
			return c, nil
		}
	}

	return "", errors.New("no editor configured: set EDITOR or VISUAL, or pass --editor")
}

// editorFileName returns the name to give the temporary file the editor opens
// The name of the encrypted file is reused, minus any encryption-related extension, so editors still pick the right syntax highlighting
func editorFileName(path string) string {
	name := filepath.Base(path)
	for _, ext := range []string{".jwe", ".enc", ".encrypted"} {
		if strings.HasSuffix(strings.ToLower(name), ext) {
			name = name[:len(name)-len(ext)]
			break
		}
	}

	// The lock file of the temporary directory already uses tempDirLockName
	name = strings.TrimSpace(name)
	if name == "" || name == "." || name == string(filepath.Separator) || name == tempDirLockName {
		name = "revaulter-edit.txt"
	}

	return name
}

// run writes the plaintext to a temporary file, launches the editor on it, and saves the encrypted file every time the editor writes new contents
// The temporary file is deleted when the session ends
func (s *editSession) run(ctx context.Context, plaintext []byte) error {
	// Catch the signals that would otherwise end this process before it deletes the decrypted contents
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGHUP, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	dir, err := newPrivateTempDir(s.log, tempDirBases())
	if err != nil {
		return err
	}
	defer func() {
		rErr := dir.remove()
		if rErr != nil {
			s.log.Warn("Failed to delete the temporary directory, which may still contain the decrypted contents", slog.String("dir", dir.path), slog.Any("err", rErr))
		}
	}()

	s.tempPath = filepath.Join(dir.path, editorFileName(s.file.Path))
	err = os.WriteFile(s.tempPath, plaintext, 0o600)
	if err != nil {
		return fmt.Errorf("failed to write the temporary file: %w", err)
	}

	st, err := os.Stat(s.tempPath)
	if err != nil {
		return fmt.Errorf("failed to stat the temporary file: %w", err)
	}
	s.tempModTime = st.ModTime()
	s.savedHash = sha256.Sum256(plaintext)

	args := s.editorArgs()
	if !s.noAutoWait && needsWaitFlag(args) {
		s.log.Info(
			"Adding the '--wait' flag to the editor, which would otherwise return before the file has been edited: pass '--no-auto-wait' to omit it",
			slog.String("editor", s.editor),
		)
		args = append(args, waitFlagName)
	}

	extraArgs := vimArgs(args)
	if len(extraArgs) > 0 {
		s.log.Debug(
			"Adding options so the editor doesn't keep copies of the contents outside the temporary directory",
			slog.String("editor", s.editor),
			slog.Any("args", extraArgs),
		)
		args = append(args, extraArgs...)
	}

	cmd := exec.CommandContext(ctx, args[0], append(args[1:], s.tempPath)...) // #nosec G204 -- the editor is chosen by the user, via --editor or the environment
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr

	s.log.Info("Launching the editor", slog.String("editor", s.editor), slog.String("file", s.file.Path))

	// Editors such as nano and vim draw over the whole terminal, so anything logged from now on would land in the middle of the file being edited
	// Hold the log until the editor has exited and the terminal is ours again
	if s.logOutput != nil {
		s.logOutput.Pause()
		defer func() {
			rErr := s.logOutput.Resume()
			if rErr != nil {
				fmt.Fprintln(os.Stderr, "Failed to write the log messages collected while the editor was running:", rErr)
			}
		}()
	}

	err = cmd.Start()
	if err != nil {
		return fmt.Errorf("failed to launch the editor %q: %w", s.editor, err)
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()

	var (
		editorErr error
		// SIGHUP or SIGTERM, if this process received one
		stopSignal os.Signal
		// Fires if the editor is still running some time after stopSignal
		stopTimeout <-chan time.Time
	)
	for running := true; running; {
		select {
		case editorErr = <-done:
			running = false
		case sig := <-sigCh:
			switch {
			case sig == os.Interrupt:
				// Nothing to do: while the editor is in the foreground, Ctrl-C belongs to it, and it decides what to do with it
			case stopSignal == nil:
				// This process is asked to exit, so the editor must exit too, before the temporary directory is deleted
				// A closing terminal also sends SIGHUP to the editor, but SIGTERM only reaches this process, so it's passed on
				stopSignal = sig
				stopTimeout = time.After(editorStopTimeout)
				if sig == syscall.SIGTERM {
					_ = cmd.Process.Signal(sig)
				}
			}
		case <-stopTimeout:
			s.log.Warn("The editor didn't exit after the signal, so it's being killed", slog.String("signal", stopSignal.String()))
			_ = cmd.Process.Kill()
			stopTimeout = nil
		case <-ticker.C:
			sErr := s.saveIfChanged()
			if sErr != nil {
				// A failed save must not take the editor down: the user may still be able to fix the problem and save again
				s.log.Error("Failed to save the file", slog.Any("err", sErr))
			}
		}
	}

	// The editor may have saved between the last poll and its exit
	err = s.saveIfChanged()
	if err != nil {
		return err
	}

	if stopSignal != nil {
		return fmt.Errorf("the session was stopped by a signal (%v)", stopSignal)
	}

	if editorErr != nil {
		return fmt.Errorf("the editor exited with an error: %w", editorErr)
	}

	if s.saveCount == 0 {
		s.log.Info("No changes were saved")
	}

	return nil
}

// editorArgs splits the editor command into the program and its arguments
func (s *editSession) editorArgs() []string {
	args := splitCommand(s.editor)
	if len(args) == 0 {
		return []string{s.editor}
	}

	return args
}

// waitFlagName is the flag that tells an editor to wait until the file has been closed
const waitFlagName = "--wait"

// editorsNeedingWait are editors that open the file in an existing window and return right away, so the session would end before the user has typed anything
// They all accept "--wait", which keeps the process alive until the file is closed
var editorsNeedingWait = []string{"code", "subl"}

// waitFlagAliases are the arguments that already tell an editor to wait, so the flag is never added twice
var waitFlagAliases = []string{waitFlagName, "-w"}

// needsWaitFlag reports whether the editor must be told to wait, and has not been told already
func needsWaitFlag(args []string) bool {
	if len(args) == 0 {
		return false
	}

	if !slices.Contains(editorsNeedingWait, executableName(args[0])) {
		return false
	}

	for _, arg := range args[1:] {
		if slices.Contains(waitFlagAliases, arg) {
			return false
		}
	}

	return true
}

// vimEditors are the editors that take vim's command-line options
// "vi" isn't one of them: on some systems it's nvi or BusyBox vi, which reject those options
var vimEditors = []string{"vim", "nvim", "gvim", "mvim"}

// vimArgs returns the options that keep vim and Neovim from saving copies of the contents outside the temporary directory, or nil for other editors
//   - "-i NONE" turns off the viminfo or ShaDa file, where registers and command history are saved, and those can contain text from the file
//   - "-n" turns off the swap file, which is saved in a shared directory when 'directory' is set, as it is by default in Neovim
//   - 'backup' and 'undofile' save copies of the contents in 'backupdir' and 'undodir', which are usually shared directories too
//
// The editor command can override "-i NONE" with its own "-i"
// 'backup' and 'undofile' are turned off with "-c", which runs after the user's configuration and plugins have loaded
func vimArgs(args []string) []string {
	if len(args) == 0 || !slices.Contains(vimEditors, executableName(args[0])) {
		return nil
	}

	// Everything after "--" is a file name
	if slices.Contains(args[1:], "--") {
		return nil
	}

	extra := make([]string, 0, 5)
	if !slices.Contains(args[1:], "-i") {
		extra = append(extra, "-i", "NONE")
	}
	if !slices.Contains(args[1:], "-n") {
		extra = append(extra, "-n")
	}
	// "silent!" hides the error from builds of vim that don't support undo files
	extra = append(extra, "-c", "silent! set nobackup noundofile")

	return extra
}

// executableName returns the name of the program, without its directory or a ".exe" suffix, so editors can be matched however they're invoked
func executableName(path string) string {
	name := strings.ToLower(filepath.Base(path))
	return strings.TrimSuffix(name, ".exe")
}

// saveIfChanged re-encrypts the temporary file when its contents changed since the last save
func (s *editSession) saveIfChanged() error {
	plaintext, err := os.ReadFile(s.tempPath) // #nosec G304 -- this is the temporary file this session created
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			// Some editors replace the file while saving, so it can be missing for an instant
			return nil
		}
		return fmt.Errorf("failed to read the temporary file: %w", err)
	}

	hash := sha256.Sum256(plaintext)
	if hash == s.savedHash && (s.saved || !s.tempFileTouched()) {
		return nil
	}

	err = s.file.Save(plaintext)
	if err != nil {
		return err
	}

	s.savedHash = hash
	s.saved = true
	s.saveCount++
	s.log.Info("Saved the encrypted file", slog.String("file", s.file.Path), slog.Int("bytes", len(plaintext)))

	return nil
}

// tempFileTouched reports whether the editor wrote the temporary file at least once
// It is what makes an intentionally empty new file get saved, since its contents never differ from the empty file this session created
func (s *editSession) tempFileTouched() bool {
	st, err := os.Stat(s.tempPath)
	if err != nil {
		return false
	}

	return !st.ModTime().Equal(s.tempModTime)
}

// splitCommand splits a command line into its arguments, honoring single and double quotes
// It is deliberately minimal: it covers editor commands such as `code --wait` or `"/path/with spaces/editor" -f`, without pulling in a shell
func splitCommand(cmd string) []string {
	var (
		args    []string
		current strings.Builder
		quote   rune
		hasArg  bool
	)

	for _, r := range cmd {
		switch {
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				current.WriteRune(r)
			}
		case r == '\'' || r == '"':
			quote = r
			hasArg = true
		case r == ' ' || r == '\t':
			if hasArg {
				args = append(args, current.String())
				current.Reset()
				hasArg = false
			}
		default:
			current.WriteRune(r)
			hasArg = true
		}
	}

	if hasArg {
		args = append(args, current.String())
	}

	return args
}
