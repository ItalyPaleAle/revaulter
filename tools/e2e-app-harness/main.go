//go:build unit && e2e

// This app plays everything but the Apple app in the app's end-to-end tests: the server, an existing client of the account, and the CLI
// It's built with the "e2e" tag like the other helper apps the E2E tests run, and also with the "unit" tag because it uses the server's test helpers and software device keys
//
// It starts a server on a free port on 127.0.0.1 over plain HTTP with a temporary SQLite database, seeds a ready user, and pairs a first device with software keys, which plays the existing client
// Then it reads one JSON command per line on stdin, and writes one JSON event per line on stdout:
//
//   - At startup it prints "ready" with the server URL, the user ID, the account password if one is set, the anchor fingerprint, and the credential ID of its own device
//   - {"cmd":"invite"} opens a pairing session from the existing client and prints "invite" with the payload and link, then "code" with the 6-digit code once the app's hello arrives
//   - {"cmd":"confirm","password":"..."} completes the pairing, with the account password unless one is given, and prints "paired"
//   - {"cmd":"request","operation":"...","keyLabel":"...","algorithm":"...","value":"..."} submits a request as the CLI does and prints "request" with its state and verification code
//     For ML-DSA sign requests, pass "message" instead of "value": like the CLI, the harness computes μ from the message and the public key the server stores, so the key must exist first
//     Once the request ends, it prints "result" with the status: "approved" with the decrypted payload, "declined" when it was declined, canceled, or expired on the server, "expired" when the CLI stopped waiting first, or "failed"
//     For sign requests, "verified" tells whether the signature verifies with the key the existing client derives on its own
//   - {"cmd":"changePassword","password":"..."} changes the password from the existing client, re-wrapping every other device, and prints "passwordChanged"
//   - {"cmd":"unlock","password":"..."} locks the existing client and unlocks it again, and prints "unlocked"
//   - {"cmd":"credentials"} prints "credentials" with the account's credentials
//   - {"cmd":"info"} prints "info" with the account's display name and allowed IPs
//   - {"cmd":"quit"} stops the server and exits, as does closing stdin
//
// Failures print an "error" event with a stable code and a message, and the harness keeps running
// Logs go to stderr
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/gin-gonic/gin"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/server"
)

// Wrappers made by the harness use a low Argon2id cost, like the other end-to-end tests
var argon2idCost = cryptocore.Argon2idCost{M: 8, T: 1, P: 1}

var errNoInvite = errors.New("no pairing session is open: send invite first")

// Stable error codes for the "error" event
const (
	errCodeStartup          = "startup"
	errCodeInvalidCommand   = "invalid_command"
	errCodeUnknownCommand   = "unknown_command"
	errCodeNoInvite         = "no_invite"
	errCodeWrongPassword    = "wrong_password"
	errCodePasswordRequired = "password_required"
	errCodePairingCanceled  = "pairing_canceled"
	errCodePairingExpired   = "pairing_expired"
	errCodeTimeout          = "timeout"
	errCodeFailed           = "failed"
)

type command struct {
	Cmd string `json:"cmd"`
	// Password is nil when the command doesn't set one
	Password       *string `json:"password,omitempty"`
	Payload        string  `json:"payload,omitempty"`
	DeviceName     string  `json:"deviceName,omitempty"`
	Operation      string  `json:"operation,omitempty"`
	KeyLabel       string  `json:"keyLabel,omitempty"`
	Algorithm      string  `json:"algorithm,omitempty"`
	Value          string  `json:"value,omitempty"`
	Nonce          string  `json:"nonce,omitempty"`
	Tag            string  `json:"tag,omitempty"`
	AdditionalData string  `json:"additionalData,omitempty"`
	// Base64url message of an ML-DSA sign request, which the harness turns into μ
	Message string `json:"message,omitempty"`
	Note    string `json:"note,omitempty"`
	// Request timeout as a Go duration, 2m by default
	Timeout string `json:"timeout,omitempty"`
}

type credential struct {
	ID           string `json:"id"`
	CredentialID string `json:"credentialId"`
	Type         string `json:"type"`
	DisplayName  string `json:"displayName"`
}

type event struct {
	Event string `json:"event"`
	Cmd   string `json:"cmd,omitempty"`

	// ready
	Server            string `json:"server,omitempty"`
	UserID            string `json:"userId,omitempty"`
	Password          string `json:"password,omitempty"`
	AnchorFingerprint string `json:"anchorFingerprint,omitempty"`
	CredentialID      string `json:"credentialId,omitempty"`

	// invite, code, paired
	Payload string `json:"payload,omitempty"`
	Link    string `json:"link,omitempty"`
	Code    string `json:"code,omitempty"`
	Name    string `json:"name,omitempty"`

	// request, result
	State     string          `json:"state,omitempty"`
	CodeEmoji string          `json:"codeEmoji,omitempty"`
	Status    string          `json:"status,omitempty"`
	Result    json.RawMessage `json:"result,omitempty"`
	Verified  *bool           `json:"verified,omitempty"`

	// passwordChanged, unlocked
	Rewrapped []string `json:"rewrapped,omitempty"`
	Skipped   []string `json:"skipped,omitempty"`
	LoggedIn  *bool    `json:"loggedIn,omitempty"`
	Stale     *bool    `json:"stale,omitempty"`

	// credentials, info
	Credentials []credential `json:"credentials,omitempty"`
	DisplayName string       `json:"displayName,omitempty"`
	AllowedIPs  []string     `json:"allowedIps,omitempty"`

	// error
	Error     string `json:"error,omitempty"`
	ErrorCode string `json:"errorCode,omitempty"`
}

type inviteResult struct {
	device *session.InvitedDevice
	err    error
}

type harness struct {
	ctx     context.Context //nolint:containedctx // The harness is a long-running process, and its commands end with it
	account *session.Account
	cli     *clientcore.Client

	outLock sync.Mutex
	out     *json.Encoder

	lock     sync.Mutex
	password string
	invite   *session.Invite
	invited  chan inviteResult
}

func main() {
	os.Exit(start())
}

// start runs the harness and returns the exit code, so deferred calls run before the process exits
func start() int {
	userID := flag.String("user-id", "user-e2e", "ID of the user to create")
	password := flag.String("password", "", "Account password, or empty for none")
	deviceName := flag.String("device-name", "Harness device", "Name of the harness's own device")
	flag.Parse()

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	// Stdout carries only the protocol, so Gin must not print to it
	gin.SetMode(gin.ReleaseMode)
	gin.DefaultWriter = os.Stderr
	gin.DefaultErrorWriter = os.Stderr

	h := &harness{
		ctx:      ctx,
		out:      json.NewEncoder(os.Stdout),
		password: *password,
	}

	err := h.run(ctx, *userID, *deviceName, os.Stdin)
	if err != nil {
		h.emit(event{Event: "error", Error: err.Error(), ErrorCode: errCodeStartup})
		return 1
	}

	return 0
}

func (h *harness) run(ctx context.Context, userID string, deviceName string, in io.Reader) error {
	log := slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))

	tmpDir, err := os.MkdirTemp("", "revaulter-e2e-app-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmpDir)

	srv, err := server.StartE2EServer(ctx, server.E2EServerOptions{
		DatabasePath: filepath.Join(tmpDir, "revaulter.db"),
		Log:          log,
	})
	if err != nil {
		return fmt.Errorf("failed to start server: %w", err)
	}
	defer func() {
		stopErr := srv.Stop()
		if stopErr != nil {
			log.Warn("Failed to stop the server", slog.Any("error", stopErr))
		}
	}()

	u, err := server.SeedReadyUser(ctx, srv.Server, userID, h.password, argon2idCost)
	if err != nil {
		return fmt.Errorf("failed to seed user: %w", err)
	}

	cfg := session.Config{
		Transport:    api.NewHTTPTransport(nil),
		Keys:         devicekeys.SoftwareFactory{},
		Pins:         session.NewMemoryPinStore(),
		Accounts:     session.NewMemoryAccountStore(),
		Argon2idCost: argon2idCost,
	}
	pairCtx, pairCancel := context.WithTimeout(ctx, time.Minute)
	defer pairCancel()
	account, err := server.PairFromPasskey(pairCtx, srv.URL, cfg.Transport, u, cfg, deviceName, argon2idCost)
	if err != nil {
		return fmt.Errorf("failed to pair the harness's device: %w", err)
	}
	_, err = account.Unlock(pairCtx, h.password)
	if err != nil {
		return fmt.Errorf("failed to unlock the harness's device: %w", err)
	}
	h.account = account

	h.cli, err = clientcore.NewClient(clientcore.Config{
		Server:            srv.URL,
		RequestKey:        u.RequestKey(),
		UserID:            u.UserID(),
		AnchorFingerprint: u.AnchorFingerprint(),
		Logger:            log,
	})
	if err != nil {
		return fmt.Errorf("failed to create the CLI client: %w", err)
	}

	h.emit(event{
		Event:             "ready",
		Server:            srv.URL,
		UserID:            u.UserID(),
		Password:          h.password,
		AnchorFingerprint: u.AnchorFingerprint(),
		CredentialID:      account.CredentialID(),
	})

	h.serve(ctx, in)
	return nil
}

// serve handles commands until quit, the end of stdin, or a signal
func (h *harness) serve(ctx context.Context, in io.Reader) {
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		scanner := bufio.NewScanner(in)
		scanner.Buffer(make([]byte, 64<<10), 1<<20)
		for scanner.Scan() {
			lines <- append([]byte(nil), scanner.Bytes()...)
		}
	}()

	for {
		var line []byte
		var ok bool
		select {
		case <-ctx.Done():
			return
		case line, ok = <-lines:
			if !ok {
				return
			}
		}

		var cmd command
		err := json.Unmarshal(line, &cmd)
		if err != nil {
			h.fail("", errCodeInvalidCommand, fmt.Errorf("invalid command: %w", err))
			continue
		}

		switch cmd.Cmd {
		case "invite":
			err = h.startInvite()
		case "confirm":
			err = h.confirm(cmd)
		case "join":
			err = h.startJoin(cmd)
		case "request":
			err = h.request(cmd)
		case "changePassword":
			err = h.changePassword(cmd)
		case "unlock":
			err = h.unlock(cmd)
		case "credentials":
			err = h.credentials()
		case "info":
			err = h.info()
		case "quit":
			return
		default:
			h.fail(cmd.Cmd, errCodeUnknownCommand, fmt.Errorf("unknown command %q", cmd.Cmd))
			continue
		}
		if err != nil {
			h.fail(cmd.Cmd, errorCode(err), err)
		}
	}
}

// startInvite opens a pairing session, then waits in the background for the app's hello
func (h *harness) startInvite() error {
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()

	invite, err := h.account.InviteDevice(ctx)
	if err != nil {
		return err
	}
	invited := make(chan inviteResult, 1)

	h.lock.Lock()
	h.invite = invite
	h.invited = invited
	h.lock.Unlock()

	h.emit(event{Event: "invite", Payload: invite.Payload(), Link: invite.Link()})

	go func() {
		waitCtx, waitCancel := context.WithDeadline(h.ctx, invite.ExpiresAt().Add(30*time.Second))
		defer waitCancel()

		device, wErr := invite.WaitForDevice(waitCtx)
		if wErr != nil {
			h.fail("invite", errorCode(wErr), wErr)
		} else {
			h.emit(event{Event: "code", Code: device.Code, Name: device.Name, CredentialID: device.CredentialID})
		}
		invited <- inviteResult{device: device, err: wErr}
	}()

	return nil
}

// confirm completes the pairing the last invite opened, once the app's hello arrived
func (h *harness) confirm(cmd command) error {
	h.lock.Lock()
	invite := h.invite
	invited := h.invited
	password := h.password
	h.invite = nil
	h.invited = nil
	h.lock.Unlock()

	if invite == nil {
		return errNoInvite
	}
	if cmd.Password != nil {
		password = *cmd.Password
	}

	var res inviteResult
	select {
	case res = <-invited:
	case <-time.After(2 * time.Minute):
		return context.DeadlineExceeded
	}
	if res.err != nil {
		return res.err
	}

	ctx, cancel := context.WithTimeout(h.ctx, time.Minute)
	defer cancel()

	completed, err := invite.Confirm(ctx, password, "")
	if err != nil {
		return err
	}

	h.emit(event{Event: "paired", CredentialID: completed.CredentialID, Name: res.device.Name})
	return nil
}

// startJoin joins a pairing session opened by the app, emits "joined" with the 6-digit code, and unlocks the new device once confirmed
func (h *harness) startJoin(cmd command) error {
	if cmd.Payload == "" {
		return errors.New("missing payload")
	}
	name := cmd.DeviceName
	if name == "" {
		name = "Joined harness device"
	}

	cfg := session.Config{
		Transport:    api.NewHTTPTransport(nil),
		Keys:         devicekeys.SoftwareFactory{},
		Pins:         session.NewMemoryPinStore(),
		Accounts:     session.NewMemoryAccountStore(),
		Argon2idCost: argon2idCost,
	}

	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()

	joining, err := session.Join(ctx, cfg, cmd.Payload, name)
	if err != nil {
		return err
	}

	go func() {
		waitCtx, waitCancel := context.WithTimeout(h.ctx, 2*time.Minute)
		defer waitCancel()

		code, cErr := joining.WaitForCode(waitCtx)
		if cErr != nil {
			joining.Destroy()
			h.fail("join", errorCode(cErr), cErr)
			return
		}
		h.emit(event{Event: "joined", Code: code, Name: name})

		joinedAccount, wErr := joining.WaitForCompletion(waitCtx)
		if wErr != nil {
			joining.Destroy()
			h.fail("join", errorCode(wErr), wErr)
			return
		}

		h.lock.Lock()
		pw := h.password
		h.lock.Unlock()
		if cmd.Password != nil {
			pw = *cmd.Password
		}

		_, uErr := joinedAccount.Unlock(waitCtx, pw)
		if uErr != nil {
			h.fail("join", errorCode(uErr), uErr)
			return
		}
		h.emit(event{Event: "joinCompleted", CredentialID: joinedAccount.CredentialID(), Name: joinedAccount.DeviceName()})
	}()

	return nil
}

// request submits a request as the CLI does, then reports its outcome in the background
func (h *harness) request(cmd command) (err error) {
	timeout := 2 * time.Minute
	if cmd.Timeout != "" {
		timeout, err = time.ParseDuration(cmd.Timeout)
		if err != nil {
			return fmt.Errorf("invalid timeout: %w", err)
		}
	}

	req := clientcore.Request{
		Operation:      cmd.Operation,
		KeyLabel:       cmd.KeyLabel,
		Algorithm:      cmd.Algorithm,
		Timeout:        timeout,
		Note:           cmd.Note,
		Value:          cmd.Value,
		Nonce:          cmd.Nonce,
		Tag:            cmd.Tag,
		AdditionalData: cmd.AdditionalData,
	}

	// The CLI's own deadline is a little longer than the request's, so the server's expiry comes first
	ctx, cancel := context.WithTimeout(h.ctx, timeout+30*time.Second)

	// ML-DSA requests carry μ, which the CLI computes from the message and the key's public key on the server
	var message []byte
	if cmd.Message != "" {
		message, err = base64.RawURLEncoding.DecodeString(cmd.Message)
		if err != nil {
			cancel()
			return fmt.Errorf("invalid message: %w", err)
		}

		mu, err := h.cli.ComputeMLDSAMu(ctx, cmd.KeyLabel, cmd.Algorithm, bytes.NewReader(message))
		if err != nil {
			cancel()
			return err
		}

		req.Value = base64.RawURLEncoding.EncodeToString(mu)
	}

	submitted, err := server.StartCLIRequest(ctx, h.cli, req)
	if err != nil {
		cancel()
		return err
	}

	h.emit(event{
		Event:     "request",
		State:     submitted.State,
		Code:      submitted.Code.Text(),
		CodeEmoji: submitted.Code.Emoji(),
	})

	go func() {
		defer cancel()

		rErr := <-submitted.Err
		switch {
		case rErr == nil:
			payload := <-submitted.Result
			e := event{Event: "result", State: submitted.State, Status: "approved", Result: payload}
			if req.Operation == protocolv2.OperationSign {
				verified := h.verifySignature(req, payload, message)
				e.Verified = &verified
			}
			h.emit(e)
		case errors.Is(rErr, context.DeadlineExceeded):
			h.emit(event{Event: "result", State: submitted.State, Status: "expired", Error: rErr.Error()})
		case isDeclined(rErr):
			h.emit(event{Event: "result", State: submitted.State, Status: "declined"})
		default:
			h.emit(event{Event: "result", State: submitted.State, Status: "failed", Error: rErr.Error()})
		}
	}()

	return nil
}

// isDeclined reports whether the CLI stopped waiting because the request was declined, canceled, or expired on the server
// The server answers the result call of those requests with 409 Conflict, which the CLI reports with its own errors
func isDeclined(err error) bool {
	if errors.Is(err, clientcore.ErrRequestDeclined) || errors.Is(err, clientcore.ErrRequestExpired) {
		return true
	}

	msg := err.Error()
	return strings.Contains(msg, "status code: 409") || strings.Contains(msg, "(status 409)") || strings.Contains(msg, "canceled, denied, or failed")
}

// verifySignature checks a sign result with the key the existing client derives from the primary key on its own
// message is the signed message of an ML-DSA request, whose value is μ
func (h *harness) verifySignature(req clientcore.Request, payload []byte, message []byte) bool {
	var res struct {
		SigningKeyID string `json:"signingKeyId"`
		Signature    string `json:"signature"`
	}
	err := json.Unmarshal(payload, &res)
	if err != nil {
		return false
	}

	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()
	derived, err := h.account.DeriveSigningKey(ctx, req.KeyLabel, req.Algorithm)
	if err != nil || derived.ID != res.SigningKeyID {
		return false
	}

	signature, err := base64.RawURLEncoding.DecodeString(res.Signature)
	if err != nil {
		return false
	}

	// ML-DSA signatures over μ are pure ML-DSA signatures of the message
	params, isMLDSA := protocolv2.MLDSAParameters(req.Algorithm)
	if isMLDSA {
		raw, err := protocolv2.ParseMLDSASigningPEM([]byte(derived.PEM), req.Algorithm)
		if err != nil {
			return false
		}

		key, err := mldsa.NewPublicKey(params, raw)
		if err != nil {
			return false
		}

		return mldsa.Verify(key, message, signature, nil) == nil
	}

	block, _ := pem.Decode([]byte(derived.PEM))
	if block == nil {
		return false
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return false
	}

	input, err := base64.RawURLEncoding.DecodeString(req.Value)
	if err != nil {
		return false
	}

	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		// ECDSA signs a digest, and the signature is raw r||s with the curve's coordinate size
		params, ok := protocolv2.ECDSAParameters(req.Algorithm)
		if !ok || key.Curve != params.Curve || len(signature) != params.SignatureSize() {
			return false
		}

		r := new(big.Int).SetBytes(signature[:params.CoordinateSize])
		s := new(big.Int).SetBytes(signature[params.CoordinateSize:])
		return ecdsa.Verify(key, input, r, s)
	case ed25519.PublicKey:
		if req.Algorithm == protocolv2.SigningAlgEd25519ph {
			err = ed25519.VerifyWithOptions(key, input, signature, &ed25519.Options{Hash: crypto.SHA512})
			return err == nil
		}

		return ed25519.Verify(key, input, signature)
	default:
		return false
	}
}

// changePassword changes the password from the existing client, re-wrapping every other device on the account
func (h *harness) changePassword(cmd command) error {
	if cmd.Password == nil {
		return errors.New("missing password")
	}

	ctx, cancel := context.WithTimeout(h.ctx, time.Minute)
	defer cancel()

	creds, err := h.account.ListCredentials(ctx)
	if err != nil {
		return err
	}
	var devices []string
	for _, c := range creds {
		if c.Type == protocolv2.CredentialTypeDevice && c.CredentialID != h.account.CredentialID() {
			devices = append(devices, c.CredentialID)
		}
	}

	res, err := h.account.ChangePassword(ctx, *cmd.Password, devices)
	if err != nil {
		return err
	}

	h.lock.Lock()
	h.password = *cmd.Password
	h.lock.Unlock()

	h.emit(event{Event: "passwordChanged", Rewrapped: res.Rewrapped, Skipped: res.Skipped})
	return nil
}

// unlock locks the existing client and unlocks it again, signing in again when its session or wrappers changed
func (h *harness) unlock(cmd command) error {
	h.lock.Lock()
	password := h.password
	h.lock.Unlock()
	if cmd.Password != nil {
		password = *cmd.Password
	}

	ctx, cancel := context.WithTimeout(h.ctx, time.Minute)
	defer cancel()

	h.account.Lock()
	res, err := h.account.Unlock(ctx, password)
	if err != nil {
		return err
	}

	h.lock.Lock()
	h.password = password
	h.lock.Unlock()

	h.emit(event{Event: "unlocked", LoggedIn: &res.LoggedIn, Stale: &res.Stale})
	return nil
}

func (h *harness) credentials() error {
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()

	creds, err := h.account.ListCredentials(ctx)
	if err != nil {
		return err
	}

	out := make([]credential, len(creds))
	for i, c := range creds {
		out[i] = credential{
			ID:           c.ID,
			CredentialID: c.CredentialID,
			Type:         c.Type,
			DisplayName:  c.DisplayName,
		}
	}

	h.emit(event{Event: "credentials", Credentials: out})
	return nil
}

func (h *harness) info() error {
	ctx, cancel := context.WithTimeout(h.ctx, 30*time.Second)
	defer cancel()

	info, err := h.account.Info(ctx)
	if err != nil {
		return err
	}

	h.emit(event{Event: "info", DisplayName: info.DisplayName, AllowedIPs: info.AllowedIPs})
	return nil
}

func (h *harness) emit(e event) {
	h.outLock.Lock()
	defer h.outLock.Unlock()

	// The "ready" event carries the test account's password, which the tests need to unlock the app
	err := h.out.Encode(e) // #nosec G117 -- test password of a throwaway account
	if err != nil {
		_, _ = fmt.Fprintf(os.Stderr, "failed to write event: %v\n", err)
	}
}

func (h *harness) fail(cmd string, code string, err error) {
	h.emit(event{
		Event:     "error",
		Cmd:       cmd,
		Error:     err.Error(),
		ErrorCode: code,
	})
}

// errorCode returns a stable code for the errors the tests check
func errorCode(err error) string {
	switch {
	case errors.Is(err, session.ErrWrongPassword):
		return errCodeWrongPassword
	case errors.Is(err, session.ErrPasswordRequired):
		return errCodePasswordRequired
	case errors.Is(err, session.ErrPairingCanceled):
		return errCodePairingCanceled
	case errors.Is(err, session.ErrPairingExpired):
		return errCodePairingExpired
	case errors.Is(err, context.DeadlineExceeded):
		return errCodeTimeout
	case errors.Is(err, errNoInvite):
		return errCodeNoInvite
	default:
		return errCodeFailed
	}
}
