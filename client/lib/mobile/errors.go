package mobile

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
)

// Errors returned by this package are prefixed with "<code>: " so Swift callers can branch on ErrorCode and display ErrorMessage
const (
	ErrorCodePasswordRequired         = "password_required"
	ErrorCodeWrongPassword            = "wrong_password"
	ErrorCodeLocked                   = "locked"
	ErrorCodeSignedOut                = "signed_out"
	ErrorCodeNoAccount                = "no_account"
	ErrorCodeAccountExists            = "account_exists"
	ErrorCodeDeviceLoginFailed        = "device_login_failed"
	ErrorCodeNotPinned                = "not_pinned"
	ErrorCodeAnchorMismatch           = "anchor_mismatch"
	ErrorCodeStoredKeysMismatch       = "stored_keys_mismatch"
	ErrorCodeLastPasskey              = "last_passkey"
	ErrorCodeOwnCredential            = "own_credential" // #nosec G101 -- error code identifier, not a credential
	ErrorCodePairingCanceled          = "pairing_canceled"
	ErrorCodePairingExpired           = "pairing_expired"
	ErrorCodeInvalidPairingPayload    = "invalid_pairing_payload"
	ErrorCodeRequestMismatch          = "request_mismatch"
	ErrorCodeRequestUndecryptable     = "request_undecryptable"
	ErrorCodeInvalidVerificationCode  = "invalid_verification_code"
	ErrorCodeAuthenticationFailed     = "authentication_failed"
	ErrorCodeSecureEnclaveUnavailable = "secure_enclave_unavailable"
	ErrorCodeKeychain                 = "keychain"
	ErrorCodeCanceled                 = "canceled"
	ErrorCodeTimeout                  = "timeout"
	ErrorCodeUnauthorized             = "unauthorized"
	ErrorCodeRateLimited              = "rate_limited"
	ErrorCodeServer                   = "server"
	ErrorCodeOther                    = "other"
)

var (
	errInvalidPairingPayload    = errors.New("invalid pairing payload")
	errAuthenticationFailed     = errors.New("authentication failed")
	errSecureEnclaveUnavailable = errors.New("secure enclave unavailable")
	errKeychain                 = errors.New("keychain error")
)

type codedError struct {
	code string
	err  error
}

func (e *codedError) Error() string {
	return e.code + ": " + e.err.Error()
}

func (e *codedError) Unwrap() error {
	return e.err
}

func wrapError(err error) error {
	if err == nil {
		return nil
	}

	_, ok := errors.AsType[*codedError](err)
	if ok {
		return err
	}

	return &codedError{code: errorCode(err), err: err}
}

var sentinelCodes = []struct {
	err  error
	code string
}{
	{session.ErrPasswordRequired, ErrorCodePasswordRequired},
	{session.ErrWrongPassword, ErrorCodeWrongPassword},
	{session.ErrLocked, ErrorCodeLocked},
	{session.ErrSignedOut, ErrorCodeSignedOut},
	{session.ErrNoAccount, ErrorCodeNoAccount},
	{session.ErrAccountExists, ErrorCodeAccountExists},
	{session.ErrDeviceLoginFailed, ErrorCodeDeviceLoginFailed},
	{session.ErrNotPinned, ErrorCodeNotPinned},
	{session.ErrAnchorMismatch, ErrorCodeAnchorMismatch},
	{session.ErrLastPasskey, ErrorCodeLastPasskey},
	{session.ErrOwnCredential, ErrorCodeOwnCredential},
	{session.ErrPairingCanceled, ErrorCodePairingCanceled},
	{session.ErrPairingExpired, ErrorCodePairingExpired},
	{errInvalidPairingPayload, ErrorCodeInvalidPairingPayload},
	{cryptocore.ErrRequestMismatch, ErrorCodeRequestMismatch},
	{cryptocore.ErrRequestUndecryptable, ErrorCodeRequestUndecryptable},
	{cryptocore.ErrInvalidVerificationCode, ErrorCodeInvalidVerificationCode},
	{errAuthenticationFailed, ErrorCodeAuthenticationFailed},
	{errSecureEnclaveUnavailable, ErrorCodeSecureEnclaveUnavailable},
	{errKeychain, ErrorCodeKeychain},
	{context.Canceled, ErrorCodeCanceled},
	{context.DeadlineExceeded, ErrorCodeTimeout},
}

// bridgePlatformError preserves structured error codes thrown across gobind by Swift callbacks
func bridgePlatformError(err error, fallbackSentinel error) error {
	if err == nil {
		return nil
	}

	msg := err.Error()
	code := ErrorCode(msg)
	rest := ErrorMessage(msg)
	switch code {
	case ErrorCodeCanceled:
		if rest == "" {
			return context.Canceled
		}
		return fmt.Errorf("%w: %s", context.Canceled, rest)
	case ErrorCodeAuthenticationFailed:
		return fmt.Errorf("%w: %s", errAuthenticationFailed, rest)
	case ErrorCodeSecureEnclaveUnavailable:
		return fmt.Errorf("%w: %s", errSecureEnclaveUnavailable, rest)
	case ErrorCodeKeychain:
		return fmt.Errorf("%w: %s", errKeychain, rest)
	default:
		if fallbackSentinel != nil {
			return fmt.Errorf("%w: %w", fallbackSentinel, err)
		}
		return err
	}
}

func errorCode(err error) string {
	// Check session errors first because they may wrap an *api.Error
	for _, s := range sentinelCodes {
		if errors.Is(err, s.err) {
			return s.code
		}
	}

	_, ok := errors.AsType[*session.StoredKeysError](err)
	if ok {
		return ErrorCodeStoredKeysMismatch
	}

	status := api.StatusCode(err)
	switch {
	case status == http.StatusUnauthorized:
		return ErrorCodeUnauthorized
	case status == http.StatusTooManyRequests:
		return ErrorCodeRateLimited
	case status != 0:
		return ErrorCodeServer
	default:
		return ErrorCodeOther
	}
}

// ErrorCode extracts the leading error code from message, or returns "" if none is present
func ErrorCode(message string) string {
	code, _, ok := strings.Cut(message, ": ")
	if !ok || !isErrorCode(code) {
		return ""
	}

	return code
}

// ErrorMessage strips any leading error code prefix from message
func ErrorMessage(message string) string {
	code, rest, ok := strings.Cut(message, ": ")
	if !ok || !isErrorCode(code) {
		return message
	}

	return rest
}

func isErrorCode(code string) bool {
	if code == ErrorCodeStoredKeysMismatch || code == ErrorCodeUnauthorized || code == ErrorCodeRateLimited || code == ErrorCodeServer || code == ErrorCodeOther {
		return true
	}

	for _, s := range sentinelCodes {
		if s.code == code {
			return true
		}
	}

	return false
}
