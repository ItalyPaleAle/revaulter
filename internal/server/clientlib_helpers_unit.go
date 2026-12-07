//go:build unit

// This file is only built when the "unit" tag is set
// It holds helpers shared by the client library tests in this package and by tools/e2e-app-harness, which runs the server for the Apple app's end-to-end tests

package server

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/italypaleale/go-kit/servicerunner"

	"github.com/italypaleale/revaulter/internal/actors"
	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/config"
	"github.com/italypaleale/revaulter/internal/db"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// SeededUser is a ready user created directly in the database, with a passkey whose keys the caller knows
type SeededUser struct {
	userID       string
	password     string
	primaryKey   []byte
	anchor       *cryptocore.Anchor
	fingerprint  string
	requestKey   string
	credentialID string
	token        string
}

func (u *SeededUser) UserID() string {
	return u.userID
}

// Password returns the account password, or "" if the account has none
func (u *SeededUser) Password() string {
	return u.password
}

// AnchorFingerprint returns the fingerprint of the user's anchor, which clients pin
func (u *SeededUser) AnchorFingerprint() string {
	return u.fingerprint
}

// RequestKey returns the static key the CLI authenticates requests with
func (u *SeededUser) RequestKey() string {
	return u.requestKey
}

// UnlockedKeys returns a copy of the user's primary key and anchor, as a client holds them once unlocked
func (u *SeededUser) UnlockedKeys() (*cryptocore.UnlockedKeys, error) {
	anchor, err := cryptocore.ParseAnchorSecret(u.anchor.Secret())
	if err != nil {
		return nil, err
	}

	return &cryptocore.UnlockedKeys{
		PrimaryKey: append([]byte(nil), u.primaryKey...),
		Anchor:     anchor,
	}, nil
}

// SeedReadyUser creates a user with passkey-wrapped keys and a signed v3 public key bundle, and a bearer session for the passkey
// cost is the Argon2id cost of the passkey wrapper when password is set
func SeedReadyUser(ctx context.Context, srv *Server, userID string, password string, cost cryptocore.Argon2idCost) (*SeededUser, error) {
	primaryKey, err := cryptocore.GeneratePrimaryKey()
	if err != nil {
		return nil, err
	}
	anchor, err := cryptocore.GenerateAnchor()
	if err != nil {
		return nil, err
	}
	fingerprint, err := anchor.Fingerprint()
	if err != nil {
		return nil, err
	}

	prfSecret := make([]byte, cryptocore.SecretSize)
	_, err = rand.Read(prfSecret)
	if err != nil {
		return nil, err
	}
	var params *protocolv2.Argon2idParams
	if password != "" {
		params, err = cryptocore.NewArgon2idParams(cost)
		if err != nil {
			return nil, err
		}
	}
	wrappingKey, err := cryptocore.DeriveWrappingKey(prfSecret, userID, password, params)
	if err != nil {
		return nil, err
	}
	wrappedPrimaryKey, err := cryptocore.WrapPrimaryKey(primaryKey, wrappingKey, userID, params)
	if err != nil {
		return nil, err
	}
	wrappedAnchorKey, err := cryptocore.WrapAnchor(anchor, wrappingKey, userID)
	if err != nil {
		return nil, err
	}

	requestPub, err := cryptocore.RequestEncPublicKey(primaryKey, userID)
	if err != nil {
		return nil, err
	}
	bundle, err := anchor.PubkeyBundle(userID, requestPub)
	if err != nil {
		return nil, err
	}
	bundleSig, err := anchor.SignPubkeyBundle(bundle)
	if err != nil {
		return nil, err
	}
	jwk, err := anchor.ES384PublicJWK()
	if err != nil {
		return nil, err
	}

	credentialID := "cred-" + userID
	user, err := db.ExecuteInTransaction(ctx, srv.db, 30*time.Second, func(ctx context.Context, tx *db.DbTx) (*db.User, error) {
		as := tx.AuthStore()
		_, rErr := as.RegisterUser(ctx, db.RegisterUserInput{
			UserID:         userID,
			DisplayName:    "User " + userID,
			WebAuthnUserID: base64.RawURLEncoding.EncodeToString([]byte("webauthn-" + userID)),
			CredentialID:   credentialID,
			PublicKey:      `{}`,
			SignCount:      1,
			SessionTTL:     config.Get().SessionTimeout,
		})
		if rErr != nil {
			return nil, rErr
		}

		_, rErr = as.FinalizeSignup(ctx, db.FinalizeSignupInput{
			UserID:                       userID,
			WrappedPrimaryKey:            wrappedPrimaryKey,
			WrappedAnchorKey:             wrappedAnchorKey,
			RequestEncPubkey:             requestPub,
			AnchorEs384PublicKey:         jwk.CanonicalBody(),
			AnchorMldsa87PublicKey:       base64.RawURLEncoding.EncodeToString(anchor.MLDSA87PublicKey()),
			PubkeyBundleSignatureEs384:   bundleSig.ES384,
			PubkeyBundleSignatureMldsa87: bundleSig.MLDSA87,
			PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
		})
		if rErr != nil {
			return nil, rErr
		}

		return as.GetUserByID(ctx, userID)
	})
	if err != nil {
		return nil, err
	}
	if user == nil {
		return nil, errors.New("seeded user not found")
	}

	sess, err := newAuthSessionToken(user, credentialID, protocolv2.CredentialTypePasskey, config.Get().SessionTimeout)
	if err != nil {
		return nil, err
	}
	sess.Transport = sessionTransportBearer
	token, err := signAuthSessionToken(sess)
	if err != nil {
		return nil, err
	}

	return &SeededUser{
		userID:       userID,
		password:     password,
		primaryKey:   primaryKey,
		anchor:       anchor,
		fingerprint:  fingerprint,
		requestKey:   user.RequestKey,
		credentialID: credentialID,
		token:        token,
	}, nil
}

// JoiningDevice is a device joining an account with session.Join, in the background
type JoiningDevice struct {
	codeCh    chan string
	accountCh chan *session.Account
	errCh     chan error
	wg        sync.WaitGroup
}

// StartJoin sends the device's hello for payload, then waits in the background for the code and the completion
func StartJoin(ctx context.Context, cfg session.Config, payload string, deviceName string) (*JoiningDevice, error) {
	joining, err := session.Join(ctx, cfg, payload, deviceName)
	if err != nil {
		return nil, err
	}

	d := &JoiningDevice{
		codeCh:    make(chan string, 1),
		accountCh: make(chan *session.Account, 1),
		errCh:     make(chan error, 2),
	}
	d.wg.Go(func() {
		defer joining.Destroy()

		code, rErr := joining.WaitForCode(ctx)
		if rErr != nil {
			d.errCh <- rErr
			return
		}
		d.codeCh <- code

		account, rErr := joining.WaitForCompletion(ctx)
		if rErr != nil {
			d.errCh <- rErr
			return
		}
		d.accountCh <- account
	})

	return d, nil
}

// Code waits for the 6-digit code the device shows
func (d *JoiningDevice) Code(timeout time.Duration) (string, error) {
	select {
	case code := <-d.codeCh:
		return code, nil
	case err := <-d.errCh:
		return "", err
	case <-time.After(timeout):
		return "", errors.New("timed out waiting for pairing code")
	}
}

// Account waits for pairing to complete, and returns the paired account
func (d *JoiningDevice) Account(timeout time.Duration) (*session.Account, error) {
	select {
	case account := <-d.accountCh:
		return account, nil
	case err := <-d.errCh:
		return nil, err
	case <-time.After(timeout):
		return nil, errors.New("timed out waiting for pairing completion")
	}
}

// Wait waits until the background join ends
func (d *JoiningDevice) Wait() {
	d.wg.Wait()
}

// PairFromPasskey pairs a new device with session.Join, playing the web client signed in with the user's passkey
// server is the address the device uses for the server, and transport is how the web client reaches it
func PairFromPasskey(ctx context.Context, server string, transport api.Transport, u *SeededUser, cfg session.Config, deviceName string, cost cryptocore.Argon2idCost) (*session.Account, error) {
	web, err := api.NewClient(server, transport)
	if err != nil {
		return nil, err
	}
	web.SetSessionToken(u.token)

	created, err := web.PairingCreate(ctx, server)
	if err != nil {
		return nil, err
	}
	invite, err := cryptocore.NewPairingInvite(server, u.userID, created.SessionID, u.fingerprint)
	if err != nil {
		return nil, err
	}
	defer invite.Destroy()

	device, err := StartJoin(ctx, cfg, invite.Payload().String(), deviceName)
	if err != nil {
		return nil, err
	}
	defer device.Wait()

	res, err := web.PairingGet(ctx, created.SessionID, protocolv2.PairingStatusCreated)
	if err != nil {
		return nil, err
	}
	if res.Status != protocolv2.PairingStatusHello || res.Hello == nil {
		return nil, fmt.Errorf("unexpected pairing status %q", res.Status)
	}
	if res.Hello.DeviceName != deviceName {
		return nil, fmt.Errorf("hello has device name %q, but the device sent %q", res.Hello.DeviceName, deviceName)
	}
	err = invite.AcceptHello(res.Hello)
	if err != nil {
		return nil, err
	}

	keys, err := u.UnlockedKeys()
	if err != nil {
		return nil, err
	}
	defer keys.Destroy()

	nonce, code, err := invite.NewNonce(keys.Anchor)
	if err != nil {
		return nil, err
	}

	err = web.PairingNonce(ctx, &protocolv2.PairingNonceRequest{
		SessionID:        created.SessionID,
		Nonce:            nonce.Nonce,
		NonceMAC:         nonce.NonceMAC,
		SignatureEs384:   nonce.SignatureEs384,
		SignatureMldsa87: nonce.SignatureMldsa87,
	})
	if err != nil {
		return nil, err
	}
	deviceCode, err := device.Code(10 * time.Second)
	if err != nil {
		return nil, err
	}
	if deviceCode != code {
		return nil, fmt.Errorf("device shows code %q, but the web client shows %q", deviceCode, code)
	}

	info, err := web.Session(ctx)
	if err != nil {
		return nil, err
	}
	complete, err := invite.Complete(keys, deviceName, u.password, cost, info.CredentialWrappedKeyEpoch, time.Now())
	if err != nil {
		return nil, err
	}

	_, err = web.PairingComplete(ctx, complete)
	if err != nil {
		return nil, err
	}

	return device.Account(10 * time.Second)
}

// CLIRequest is a request the CLI submitted and is waiting on
type CLIRequest struct {
	State string
	// Code is the verification code the CLI shows
	Code protocolv2.VerificationCode
	// Result receives the decrypted payload once the request is approved
	Result <-chan []byte
	// Err receives the outcome: nil once Result has the payload, or the error that ended the request
	Err <-chan error
}

// StartCLIRequest submits req as the CLI does, and returns once the server accepted it
// The CLI keeps waiting for the outcome in the background until ctx ends
func StartCLIRequest(ctx context.Context, cli *clientcore.Client, req clientcore.Request) (*CLIRequest, error) {
	type submitted struct {
		state string
		code  protocolv2.VerificationCode
	}
	submittedCh := make(chan submitted, 1)
	resultCh := make(chan []byte, 1)
	errCh := make(chan error, 1)

	req.OnSubmitted = func(state string, code protocolv2.VerificationCode) {
		submittedCh <- submitted{state: state, code: code}
	}

	go func() {
		res, err := cli.Execute(ctx, req)
		if err != nil {
			errCh <- err
			return
		}
		resultCh <- res.Payload
		errCh <- nil
	}()

	select {
	case s := <-submittedCh:
		return &CLIRequest{State: s.state, Code: s.code, Result: resultCh, Err: errCh}, nil
	case err := <-errCh:
		return nil, err
	case <-time.After(10 * time.Second):
		return nil, errors.New("timed out waiting for request submission")
	}
}

// E2EServer is a server running in-process on a loopback TCP port over plain HTTP, for end-to-end tests of native clients
type E2EServer struct {
	// Address clients use to reach the server
	URL    string
	Server *Server

	cancel context.CancelFunc
	errCh  chan error
}

// E2EServerOptions configures StartE2EServer
type E2EServerOptions struct {
	// Path of the SQLite database file
	DatabasePath string
	// Logger for the server and its actors; logs are discarded when nil
	Log *slog.Logger
}

// StartE2EServer starts the server and its actor host on a free port on 127.0.0.1, without TLS
// It replaces the global configuration, so only one can run per process
func StartE2EServer(ctx context.Context, opts E2EServerOptions) (*E2EServer, error) {
	log := opts.Log
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("failed to listen: %w", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port //nolint:forcetypeassert
	peerAddress, err := freeUDPAddress()
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	secretKey := make([]byte, 32)
	_, err = rand.Read(secretKey)
	if err != nil {
		_ = ln.Close()
		return nil, err
	}

	// WebAuthn needs a host name, while clients use the IP address the listener is bound to
	baseURL := "http://localhost:" + strconv.Itoa(port)
	config.SetTestConfig(map[string]any{
		"databaseDSN":        opts.DatabasePath,
		"secretKey":          base64.RawURLEncoding.EncodeToString(secretKey),
		"baseUrl":            baseURL,
		"webauthnRpId":       "localhost",
		"webauthnOrigins":    []string{baseURL},
		"bind":               "127.0.0.1",
		"port":               port,
		"francisPeerAddress": peerAddress,
		"francisDatabaseDSN": ":memory:",
	})

	// Native clients sign in again after each restart and password change, which the default limits would refuse in a long test
	wrappedKeyRateLimit = 1000
	authRateLimitRPM = 10_000

	dbConn, err := db.Open(ctx, opts.DatabasePath)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	err = db.RunMigrations(ctx, dbConn, log)
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("failed to run migrations: %w", err)
	}

	actorsHost, err := actors.NewHost(actors.NewHostOptions{
		Log:      log,
		DB:       dbConn,
		Notifier: NewWebhookNotifier(nil),
	})
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("failed to create actor host: %w", err)
	}

	srv, err := NewServer(NewServerOpts{
		Log:    log,
		DB:     dbConn,
		Actors: actorsHost,
	})
	if err != nil {
		_ = ln.Close()
		return nil, fmt.Errorf("failed to create server: %w", err)
	}
	srv.appListener = ln

	// Run the actor host and the server as the main package does
	runCtx, cancel := context.WithCancel(ctx)
	actorsReady := servicerunner.NewReady()
	serverDrained := servicerunner.NewReady()
	errCh := make(chan error, 1)
	go func() {
		errCh <- servicerunner.
			NewServiceRunner(
				func(ctx context.Context) error {
					return srv.actors.Run(ctx, actorsReady, serverDrained)
				},
				func(ctx context.Context) error {
					defer serverDrained.Signal()
					return actorsReady.Await(srv.Run)(ctx)
				},
			).
			Run(runCtx)
	}()

	s := &E2EServer{
		URL:    "http://127.0.0.1:" + strconv.Itoa(port),
		Server: srv,
		cancel: cancel,
		errCh:  errCh,
	}

	err = s.waitHealthy(ctx)
	if err != nil {
		_ = s.Stop()
		return nil, err
	}

	return s, nil
}

func (s *E2EServer) waitHealthy(ctx context.Context) error {
	client := &http.Client{Timeout: time.Second}
	deadline := time.Now().Add(20 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-s.errCh:
			return fmt.Errorf("server stopped while starting: %w", err)
		default:
		}

		req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL+"/healthz", nil)
		if err != nil {
			return err
		}
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			if res.StatusCode >= 200 && res.StatusCode < 300 {
				return nil
			}
		}

		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}

	return errors.New("timed out waiting for the server to start")
}

// Stop shuts the server down and waits for it
func (s *E2EServer) Stop() error {
	s.cancel()
	select {
	case err := <-s.errCh:
		return err
	case <-time.After(15 * time.Second):
		return errors.New("timed out waiting for the server to stop")
	}
}

// freeUDPAddress returns a loopback address with a UDP port that is currently free, for the actor host's peer server
func freeUDPAddress() (string, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		return "", err
	}
	addr := conn.LocalAddr().String()
	err = conn.Close()
	if err != nil {
		return "", err
	}

	return addr, nil
}
