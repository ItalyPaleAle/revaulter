package cryptocore

import (
	"bytes"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// Unlocker returns the secret that a credential's wrapping key is derived from, given the credential's wrapped primary key
// Each unlock mechanism implements it for its own envelope kind: a device decapsulates the envelope's kemCt, and a passkey returns its PRF output
// Unlocking doesn't depend on the mechanism, so another one (such as a TPM) can be added without changing the callers
type Unlocker interface {
	UnlockSecret(env *protocolv2.WrappedPrimaryKeyEnvelope) ([]byte, error)
}

// PRFUnlocker unlocks a passkey's envelopes with the passkey's PRF output
type PRFUnlocker struct {
	secret []byte
}

// NewPRFUnlocker returns an Unlocker for a passkey's envelopes, holding a copy of its PRF output
func NewPRFUnlocker(prfSecret []byte) (*PRFUnlocker, error) {
	if len(prfSecret) != SecretSize {
		return nil, fmt.Errorf("the PRF output must be %d bytes, got %d", SecretSize, len(prfSecret))
	}

	return &PRFUnlocker{secret: bytes.Clone(prfSecret)}, nil
}

// UnlockSecret implements Unlocker
func (u *PRFUnlocker) UnlockSecret(env *protocolv2.WrappedPrimaryKeyEnvelope) ([]byte, error) {
	if u == nil || len(u.secret) == 0 {
		return nil, errors.New("the PRF output is missing")
	}
	if env == nil || env.Kind != "" {
		return nil, errors.New("the wrapped primary key is not a passkey envelope")
	}

	return bytes.Clone(u.secret), nil
}

// Destroy zeroes the PRF output
func (u *PRFUnlocker) Destroy() {
	if u == nil {
		return
	}

	clear(u.secret)
	u.secret = nil
}

// UnlockedKeys are the user's keys after a credential's wrappers are opened
type UnlockedKeys struct {
	PrimaryKey []byte
	Anchor     *Anchor
}

// Destroy zeroes the primary key and the anchor secret
func (k *UnlockedKeys) Destroy() {
	if k == nil {
		return
	}

	clear(k.PrimaryKey)
	k.PrimaryKey = nil
	k.Anchor.Destroy()
	k.Anchor = nil
}

// PasswordRequired reports whether a credential's wrapped primary key needs the password to unlock
func PasswordRequired(wrappedPrimaryKey string) (bool, error) {
	env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrappedPrimaryKey)
	if err != nil {
		return false, err
	}

	return env.PasswordRequired, nil
}

// UnlockKeys opens a credential's wrapped primary key and wrapped anchor key
// The unlocker provides the credential's secret, and password is empty when the wrappers don't use one
func UnlockKeys(unlocker Unlocker, userID string, password string, wrappedPrimaryKey string, wrappedAnchorKey string) (*UnlockedKeys, error) {
	if unlocker == nil {
		return nil, errors.New("the unlocker is missing")
	}

	env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrappedPrimaryKey)
	if err != nil {
		return nil, err
	}

	secret, err := unlocker.UnlockSecret(env)
	if err != nil {
		return nil, err
	}
	defer clear(secret)

	wrappingKey, err := DeriveWrappingKey(secret, userID, password, env.Argon2id)
	if err != nil {
		return nil, err
	}
	defer clear(wrappingKey)

	primaryKey, err := UnwrapPrimaryKey(env, wrappingKey, userID)
	if err != nil {
		return nil, err
	}

	// Both wrappers use the same wrapping key
	anchor, err := UnwrapAnchor(wrappedAnchorKey, wrappingKey, userID)
	if err != nil {
		clear(primaryKey)
		return nil, err
	}

	return &UnlockedKeys{
		PrimaryKey: primaryKey,
		Anchor:     anchor,
	}, nil
}
