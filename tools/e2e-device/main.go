//go:build e2e

// This app plays a native Revaulter app for the E2E tests, using the client library with software device keys
// It's built with the "e2e" tag, like the other helper apps the Playwright tests run, because the software keys are test-only
//
// It reads one JSON command per line on stdin and writes one JSON event per line on stdout:
//
//   - {"cmd":"join","payload":"..."} pairs with the payload the web client shows, printing "code" with the 6-digit code, then "paired" once the web client confirmed
//   - {"cmd":"unlock","password":"..."} locks the account, then unlocks it again, logging in with the device keys when the session or the wrappers changed, and prints "unlocked"
//   - {"cmd":"quit"} exits
//
// Failures print an "error" event, with a stable code for the errors the tests check
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
)

type command struct {
	Cmd      string `json:"cmd"`
	Payload  string `json:"payload,omitempty"`
	Password string `json:"password,omitempty"`
}

type event struct {
	Event             string `json:"event"`
	Cmd               string `json:"cmd,omitempty"`
	Code              string `json:"code,omitempty"`
	CredentialID      string `json:"credentialId,omitempty"`
	AnchorFingerprint string `json:"anchorFingerprint,omitempty"`
	LoggedIn          bool   `json:"loggedIn,omitempty"`
	Stale             bool   `json:"stale,omitempty"`
	Error             string `json:"error,omitempty"`
	ErrorCode         string `json:"errorCode,omitempty"`
}

type device struct {
	cfg     session.Config
	name    string
	out     *json.Encoder
	account *session.Account
}

func main() {
	name := flag.String("name", "E2E device", "Name the device sends when pairing")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	d := &device{
		cfg: session.Config{
			Keys:     devicekeys.SoftwareFactory{},
			Pins:     session.NewMemoryPinStore(),
			Accounts: session.NewMemoryAccountStore(),
			// The wrappers this device makes itself use a low cost, like the web client's E2E build
			Argon2idCost: cryptocore.Argon2idCost{M: 8, T: 1, P: 1},
		},
		name: *name,
		out:  json.NewEncoder(os.Stdout),
	}

	d.emit(event{Event: "ready"})

	scanner := bufio.NewScanner(os.Stdin)
	scanner.Buffer(make([]byte, 64<<10), 1<<20)
	for scanner.Scan() {
		var cmd command
		err := json.Unmarshal(scanner.Bytes(), &cmd)
		if err != nil {
			d.fail("", fmt.Errorf("invalid command: %w", err))
			continue
		}

		switch cmd.Cmd {
		case "join":
			err = d.join(ctx, cmd.Payload)
		case "unlock":
			err = d.unlock(ctx, cmd.Password)
		case "quit":
			return
		default:
			err = fmt.Errorf("unknown command %q", cmd.Cmd)
		}
		if err != nil {
			d.fail(cmd.Cmd, err)
		}
	}
}

// join pairs with the payload, then waits until the web client confirmed the codes and completed the session
func (d *device) join(ctx context.Context, payload string) error {
	if d.account != nil {
		return errors.New("this device is already paired")
	}

	ctx, cancel := context.WithTimeout(ctx, 6*time.Minute)
	defer cancel()

	joining, err := session.Join(ctx, d.cfg, payload, d.name)
	if err != nil {
		return err
	}
	defer joining.Destroy()

	code, err := joining.WaitForCode(ctx)
	if err != nil {
		return err
	}
	d.emit(event{Event: "code", Code: code})

	account, err := joining.WaitForCompletion(ctx)
	if err != nil {
		return err
	}
	d.account = account

	d.emit(event{Event: "paired", CredentialID: account.CredentialID()})
	return nil
}

// unlock starts from the locked state, so each call proves the password opens the device's current wrappers
func (d *device) unlock(ctx context.Context, password string) error {
	if d.account == nil {
		return errors.New("this device isn't paired yet")
	}

	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()

	d.account.Lock()
	res, err := d.account.Unlock(ctx, password)
	if err != nil {
		return err
	}

	fingerprint, err := d.account.AnchorFingerprint()
	if err != nil {
		return err
	}

	d.emit(event{
		Event:             "unlocked",
		CredentialID:      d.account.CredentialID(),
		AnchorFingerprint: fingerprint,
		LoggedIn:          res.LoggedIn,
		Stale:             res.Stale,
	})
	return nil
}

func (d *device) emit(e event) {
	err := d.out.Encode(e)
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "failed to write event: %v\n", err)
	}
}

func (d *device) fail(cmd string, err error) {
	d.emit(event{
		Event:     "error",
		Cmd:       cmd,
		Error:     err.Error(),
		ErrorCode: errorCode(err),
	})
}

// errorCode returns a stable code for the errors the tests check
func errorCode(err error) string {
	switch {
	case errors.Is(err, session.ErrWrongPassword):
		return "wrong_password"
	case errors.Is(err, session.ErrPasswordRequired):
		return "password_required"
	case errors.Is(err, session.ErrPairingCanceled):
		return "pairing_canceled"
	case errors.Is(err, session.ErrPairingExpired):
		return "pairing_expired"
	default:
		return ""
	}
}
