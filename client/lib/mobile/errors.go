package mobile

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/clientlib/session"
)

// Errors returned by this package are prefixed with "<code>: " so Swift callers can branch on ErrorCode and display ErrorMessage
const (
	ErrorCodePasswordRequired        = "password_required"
	ErrorCodeWrongPassword           = "wrong_password"
	ErrorCodeLocked                  = "locked"
	ErrorCodeSignedOut               = "signed_out"
	ErrorCodeNoAccount               = "no_account"
	ErrorCodeAccountExists           = "account_exists"
	ErrorCodeDeviceLoginFailed       = "device_login_failed"
	ErrorCodeNotPinned               = "not_pinned"
	ErrorCodeAnchorMismatch          = "anchor_mismatch"
	ErrorCodeStoredKeysMismatch      = "stored_keys_mismatch"
	ErrorCodeLastPasskey             = "last_passkey"
	ErrorCodeOwnCredential           = "own_credential" // #nosec G101 -- error code identifier, not a credential
	ErrorCodePairingCanceled         = "pairing_canceled"
	ErrorCodePairingExpired          = "pairing_expired"
	ErrorCodeRequestMismatch         = "request_mismatch"
	ErrorCodeRequestUndecryptable    = "request_undecryptable"
	ErrorCodeInvalidVerificationCode = "invalid_verification_code"
	ErrorCodeCanceled                = "canceled"
	ErrorCodeTimeout                 = "timeout"
	ErrorCodeUnauthorized            = "unauthorized"
	ErrorCodeRateLimited             = "rate_limited"
	ErrorCodeServer                  = "server"
	ErrorCodeOther                   = "other"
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
	{cryptocore.ErrRequestMismatch, ErrorCodeRequestMismatch},
	{cryptocore.ErrRequestUndecryptable, ErrorCodeRequestUndecryptable},
	{cryptocore.ErrInvalidVerificationCode, ErrorCodeInvalidVerificationCode},
	{context.Canceled, ErrorCodeCanceled},
	{context.DeadlineExceeded, ErrorCodeTimeout},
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

	switch status := api.StatusCode(err); {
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
