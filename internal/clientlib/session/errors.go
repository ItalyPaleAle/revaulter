package session

import (
	"errors"
	"strings"
)

var (
	ErrNoAccount         = errors.New("account is not paired on this device")
	ErrAccountExists     = errors.New("account is already paired on this device")
	ErrLocked            = errors.New("account is locked")
	ErrSignedOut         = errors.New("not signed in: unlock the account to sign in")
	ErrPasswordRequired  = errors.New("password is required")
	ErrWrongPassword     = errors.New("incorrect password")
	ErrDeviceLoginFailed = errors.New("device login rejected by server")
	ErrNotPinned         = errors.New("no pinned anchor fingerprint for this account")
	ErrAnchorMismatch    = errors.New("account anchor does not match pinned fingerprint")
	ErrLastPasskey       = errors.New("an account must keep at least one passkey")
	// ErrOwnCredential is returned by DeleteCredential for the current device; use RemoveAccount instead
	ErrOwnCredential   = errors.New("cannot delete this device's credential directly; remove the account instead")
	ErrPairingCanceled = errors.New("pairing was canceled")
	ErrPairingExpired  = errors.New("pairing session expired")
)

// StoredKeysError is returned when the server's public key bundle does not match the unlocked account keys
type StoredKeysError struct {
	Problems []string
}

func (e *StoredKeysError) Error() string {
	return "stored server keys do not match account keys: " + strings.Join(e.Problems, ", ")
}
