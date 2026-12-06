package session

import (
	"bytes"
	"errors"
	"strings"
	"sync"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// PinStore persists pinned anchor fingerprints per server and user
type PinStore interface {
	// GetPin returns the pinned fingerprint, or "" if none is stored
	GetPin(server string, userID string) (string, error)
	// SetPin stores a fingerprint, replacing any existing pin
	SetPin(server string, userID string, fingerprint string) error
	// DeletePin removes any pinned fingerprint for the account
	DeletePin(server string, userID string) error
}

// AccountState holds the persistent device credential state for a paired account
// Session tokens and wrapped keys are kept in memory only
type AccountState struct {
	CredentialID string `json:"credentialId"`
	// Opaque handles passed to devicekeys.KeyFactory
	KeyHandles          []byte `json:"keyHandles"`
	DeviceName          string `json:"deviceName,omitempty"`
	DisplayName         string `json:"displayName,omitempty"`
	PasswordRequired    *bool  `json:"passwordRequired,omitempty"`
	AttestationVerified bool   `json:"attestationVerified,omitempty"`
	PendingRemoval      bool   `json:"pendingRemoval,omitempty"`
}

func canonicalStoreKey(server string, userID string) string {
	canonical, err := protocolv2.CanonicalizePairingServer(server)
	if err == nil {
		server = canonical
	} else {
		server = strings.TrimRight(strings.TrimSpace(server), "/")
	}

	return clientcore.TrustStoreKey(server, userID)
}

// AccountStore persists paired account state across launches
type AccountStore interface {
	// Load returns the stored state, or nil if the account is not paired
	Load(server string, userID string) (*AccountState, error)
	// Save stores state, replacing any existing entry
	Save(server string, userID string, state *AccountState) error
	// Delete removes any stored state for the account
	Delete(server string, userID string) error
}

// MemoryAccountStore is an in-memory AccountStore for tests and ephemeral clients
type MemoryAccountStore struct {
	lock     sync.Mutex
	accounts map[string]AccountState
}

func NewMemoryAccountStore() *MemoryAccountStore {
	return &MemoryAccountStore{
		accounts: make(map[string]AccountState),
	}
}

func (s *MemoryAccountStore) Load(server string, userID string) (*AccountState, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	state, ok := s.accounts[canonicalStoreKey(server, userID)]
	if !ok {
		return nil, nil
	}

	state.KeyHandles = bytes.Clone(state.KeyHandles)
	if state.PasswordRequired != nil {
		req := *state.PasswordRequired
		state.PasswordRequired = &req
	}
	return &state, nil
}

func (s *MemoryAccountStore) Save(server string, userID string, state *AccountState) error {
	if state == nil {
		return errors.New("missing account state")
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	stored := *state
	stored.KeyHandles = bytes.Clone(state.KeyHandles)
	if state.PasswordRequired != nil {
		req := *state.PasswordRequired
		stored.PasswordRequired = &req
	}
	s.accounts[canonicalStoreKey(server, userID)] = stored
	return nil
}

func (s *MemoryAccountStore) Delete(server string, userID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	delete(s.accounts, canonicalStoreKey(server, userID))
	return nil
}

// MemoryPinStore is an in-memory PinStore for tests and ephemeral clients
type MemoryPinStore struct {
	lock sync.Mutex
	pins map[string]string
}

func NewMemoryPinStore() *MemoryPinStore {
	return &MemoryPinStore{
		pins: make(map[string]string),
	}
}

func (s *MemoryPinStore) GetPin(server string, userID string) (string, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	return s.pins[canonicalStoreKey(server, userID)], nil
}

func (s *MemoryPinStore) SetPin(server string, userID string, fingerprint string) error {
	fp, err := clientcore.NormalizeAnchorFingerprint(fingerprint)
	if err != nil {
		return err
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	s.pins[canonicalStoreKey(server, userID)] = fp
	return nil
}

func (s *MemoryPinStore) DeletePin(server string, userID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	delete(s.pins, canonicalStoreKey(server, userID))
	return nil
}

// TrustStorePinStore is a PinStore backed by the CLI trust store file
type TrustStorePinStore struct {
	lock sync.Mutex
	path string
}

// NewTrustStorePinStore opens the trust store at path, or the default CLI path if empty
func NewTrustStorePinStore(path string) (*TrustStorePinStore, error) {
	resolved, err := clientcore.ResolveTrustStorePath(path)
	if err != nil {
		return nil, err
	}

	return &TrustStorePinStore{path: resolved}, nil
}

func (s *TrustStorePinStore) GetPin(server string, userID string) (string, error) {
	s.lock.Lock()
	defer s.lock.Unlock()

	ts, err := clientcore.LoadTrustStore(s.path)
	if err != nil {
		return "", err
	}

	return ts.Entries[canonicalStoreKey(server, userID)].Fingerprint, nil
}

func (s *TrustStorePinStore) SetPin(server string, userID string, fingerprint string) error {
	canonical, err := protocolv2.CanonicalizePairingServer(server)
	if err == nil {
		server = canonical
	} else {
		server = strings.TrimRight(strings.TrimSpace(server), "/")
	}

	s.lock.Lock()
	defer s.lock.Unlock()

	ts, err := clientcore.LoadTrustStore(s.path)
	if err != nil {
		return err
	}

	changed, err := ts.PinFingerprint(server, userID, fingerprint, true)
	if err != nil {
		return err
	}
	if !changed {
		return nil
	}

	return clientcore.SaveTrustStore(nil, s.path, ts)
}

func (s *TrustStorePinStore) DeletePin(server string, userID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()

	ts, err := clientcore.LoadTrustStore(s.path)
	if err != nil {
		return err
	}

	key := canonicalStoreKey(server, userID)
	_, ok := ts.Entries[key]
	if !ok {
		return nil
	}
	delete(ts.Entries, key)

	return clientcore.SaveTrustStore(nil, s.path, ts)
}
