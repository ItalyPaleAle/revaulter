package clientcore

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// ErrDifferentAnchorPinned is returned when pinning a fingerprint for a user that already has a different anchor pinned
var ErrDifferentAnchorPinned = errors.New("a different anchor is already pinned")

// TrustStore persists pinned anchor public keys per (server, userId) tuple
// An anchor is pinned either from a fingerprint the user copied from the web UI, or with TOFU: on first contact the client records both halves of the user's hybrid anchor
// On every subsequent contact the client refuses to proceed if either half does not match the pinned value
// A mismatch is always surfaced as an explicit rotation prompt — the client never silently re-pins
type TrustStore struct {
	Entries map[string]TrustStoreEntry `json:"entries"`
	Path    string                     `json:"-"`
}

// TrustStoreEntry is the per-target record
// The fingerprint is what humans compare when verifying a pin
// An entry pinned from a fingerprint alone has no public keys yet: they're recorded the first time the server presents an anchor that matches the fingerprint
type TrustStoreEntry struct {
	AnchorEs384PublicKey   string `json:"anchorEs384PublicKey,omitempty"`
	AnchorMldsa87PublicKey string `json:"anchorMldsa87PublicKey,omitempty"`
	Fingerprint            string `json:"fingerprint"`
	// Hash of the request public keys signed by the anchor, recorded the first time the anchor is verified
	// Those keys are derived from the user's primary key and never change, so different keys signed by the same anchor mean the anchor's private key was misused
	RequestKeysHash string    `json:"requestKeysHash,omitempty"`
	FirstSeen       time.Time `json:"firstSeen"`
}

// TrustStoreKey returns the canonical map key for a (server, userId) pair
// Anchor identity belongs to the user, not to any particular request key that routes traffic to them, so pins survive request-key rotations
func TrustStoreKey(server, userID string) string {
	return server + "|" + userID
}

// PinnedUserIDs returns the IDs of the users with an anchor pinned for the server, sorted
func (ts *TrustStore) PinnedUserIDs(server string) []string {
	prefix := TrustStoreKey(server, "")

	ids := make([]string, 0, len(ts.Entries))
	for key := range ts.Entries {
		// A user ID never contains the separator, so a key that does belongs to another server whose address starts with this one
		userID, ok := strings.CutPrefix(key, prefix)
		if ok && userID != "" && !strings.Contains(userID, "|") {
			ids = append(ids, userID)
		}
	}

	slices.Sort(ids)

	return ids
}

// DefaultTrustStorePath returns the default path for the trust store
func DefaultTrustStorePath() (string, error) {
	// If we have an env var "TRUST_STORE_PATH", use that
	env := os.Getenv("TRUST_STORE_PATH")
	if env != "" {
		return env, nil
	}

	// Get the user config dir as default
	base, err := os.UserConfigDir()
	if err != nil {
		return "", fmt.Errorf("failed to locate user config dir: %w", err)
	}

	return filepath.Join(base, "revaulter-cli", "trust.json"), nil
}

// ResolveTrustStorePath returns path when it's not empty, or the default trust store path otherwise
func ResolveTrustStorePath(path string) (string, error) {
	if path != "" {
		return path, nil
	}

	return DefaultTrustStorePath()
}

// LoadTrustStore reads the trust store from disk
// A missing file returns an empty store
func LoadTrustStore(path string) (*TrustStore, error) {
	ts := &TrustStore{
		Entries: make(map[string]TrustStoreEntry),
		Path:    path,
	}

	// #nosec G304 -- path is controlled by the user via configuration or DefaultTrustStorePath
	b, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return ts, nil
		}
		return nil, fmt.Errorf("failed to read trust store %q: %w", path, err)
	}

	err = json.Unmarshal(b, ts)
	if err != nil {
		return nil, fmt.Errorf("failed to parse trust store %q: %w", path, err)
	}

	if ts.Entries == nil {
		ts.Entries = make(map[string]TrustStoreEntry)
	}
	ts.Path = path

	return ts, nil
}

// SaveTrustStore writes the trust store to disk with 0600 permissions
func SaveTrustStore(path string, ts *TrustStore) error {
	// Create the directory with 0700 if missing
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return fmt.Errorf("failed to create trust store dir %q: %w", dir, err)
	}

	// os.MkdirAll only applies the permission bits to directories it newly creates
	// Explicitly chmod the leaf dir so an already-existing directory with looser perms gets tightened
	err = os.Chmod(dir, 0o700)
	if err != nil {
		return fmt.Errorf("failed to tighten trust store dir %q permissions: %w", dir, err)
	}

	b, err := json.MarshalIndent(ts, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to serialize trust store: %w", err)
	}

	// Write atomically via rename to avoid partial writes on crash
	tmp, err := os.CreateTemp(dir, "trust-*.json")
	if err != nil {
		return fmt.Errorf("failed to create temp file: %w", err)
	}

	tmpPath := tmp.Name()
	defer func() {
		_ = os.RemoveAll(tmpPath)
	}()

	err = tmp.Chmod(0o600)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to chmod trust store: %w", err)
	}

	_, err = tmp.Write(b)
	if err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write trust store: %w", err)
	}

	err = tmp.Close()
	if err != nil {
		return fmt.Errorf("failed to close temp file: %w", err)
	}

	err = os.Rename(tmpPath, path)
	if err != nil {
		return fmt.Errorf("failed to rename trust store: %w", err)
	}

	return nil
}

// NormalizeAnchorFingerprint parses an anchor fingerprint entered by a user, and returns it as lowercase hex
// It accepts the grouped format that the CLI and the web UI display, ignoring whitespace and colons
func NormalizeAnchorFingerprint(fingerprint string) (string, error) {
	var b strings.Builder
	b.Grow(len(fingerprint))
	for _, r := range fingerprint {
		switch {
		case r == ':' || unicode.IsSpace(r):
			continue
		case (r >= '0' && r <= '9') || (r >= 'a' && r <= 'f'):
			b.WriteRune(r)
		case r >= 'A' && r <= 'F':
			b.WriteRune(r - 'A' + 'a')
		default:
			return "", fmt.Errorf("invalid character %q in anchor fingerprint", r)
		}
	}

	fp := b.String()
	if len(fp) != 2*sha256.Size {
		return "", fmt.Errorf("anchor fingerprint must have %d hexadecimal characters, but it has %d", 2*sha256.Size, len(fp))
	}

	return fp, nil
}

// PinFingerprint pins an anchor fingerprint for a (server, userId) pair, without contacting the server
// The anchor public keys are recorded the first time the server presents an anchor that matches the fingerprint
// If a different fingerprint is already pinned, it fails with ErrDifferentAnchorPinned unless replace is true
// Returns changed=true when the trust store was modified, in which case the caller must save it
func (ts *TrustStore) PinFingerprint(server, userID, fingerprint string, replace bool) (changed bool, err error) {
	fp, err := NormalizeAnchorFingerprint(fingerprint)
	if err != nil {
		return false, err
	}

	key := TrustStoreKey(server, userID)
	entry, ok := ts.Entries[key]
	if ok {
		if entry.Fingerprint == fp {
			return false, nil
		}
		if !replace {
			return false, fmt.Errorf("%w for %s (user %s): pinned=%s, requested=%s%s", ErrDifferentAnchorPinned, server, userID, entry.Fingerprint, fp, ts.trustStorePathHint())
		}
	}

	ts.Entries[key] = TrustStoreEntry{
		Fingerprint: fp,
		FirstSeen:   time.Now().UTC(),
	}
	return true, nil
}

// CheckOrPinAnchor matches the fetched anchor pubkey pair against the trust store
//
// - On first contact it invokes confirm to accept the pin
// - On mismatch it refuses
// - On match it returns nil
// - On a match with an entry pinned from a fingerprint alone, it records the anchor public keys
//
// If confirm is nil, the function never prompts and fails closed on first contact
// Callers pass a confirmer in interactive mode only
// Returns changed=true when the trust store was modified, in which case the caller must save it
func (ts *TrustStore) CheckOrPinAnchor(
	server, userID string,
	es384Pub *ecdsa.PublicKey,
	es384Canonical string,
	mldsa87PubB64 string,
	mldsa87PubBytes []byte,
	confirm ConfirmAnchorFunc,
) (changed bool, err error) {
	fp, err := protocolv2.AnchorFingerprint(es384Pub, mldsa87PubBytes)
	if err != nil {
		return false, fmt.Errorf("compute anchor fingerprint: %w", err)
	}

	key := TrustStoreKey(server, userID)
	entry, ok := ts.Entries[key]
	if ok {
		// Constant-time comparison on the fingerprint hex (same length on both sides)
		if subtle.ConstantTimeCompare([]byte(entry.Fingerprint), []byte(fp)) != 1 {
			return false, fmt.Errorf(
				"anchor fingerprint mismatch for %s (user %s); pinned=%s, server=%s; refusing to re-pin without explicit operator approval%s",
				server, userID, entry.Fingerprint, fp, ts.trustStorePathHint(),
			)
		}

		// An entry pinned from a fingerprint alone doesn't have the public keys yet, so record the ones that just matched the fingerprint
		if entry.AnchorEs384PublicKey == "" && entry.AnchorMldsa87PublicKey == "" {
			entry.AnchorEs384PublicKey = es384Canonical
			entry.AnchorMldsa87PublicKey = mldsa87PubB64
			ts.Entries[key] = entry
			return true, nil
		}

		// Also check the pubkey components directly
		if entry.AnchorMldsa87PublicKey != mldsa87PubB64 {
			return false, fmt.Errorf("anchor ML-DSA-87 pubkey does not match pin for %s (user %s)%s", server, userID, ts.trustStorePathHint())
		}

		if subtle.ConstantTimeCompare([]byte(entry.AnchorEs384PublicKey), []byte(es384Canonical)) != 1 {
			return false, fmt.Errorf("anchor ES384 pubkey does not match pin for %s (user %s)%s", server, userID, ts.trustStorePathHint())
		}

		return false, nil
	}

	// First contact
	if confirm == nil {
		return false, fmt.Errorf(
			"anchor for %s (user %s) is not pinned yet (fingerprint %s), rerun with a TTY or --no-trust-store",
			server, userID, fp,
		)
	}
	accepted, err := confirm(server, userID, fp)
	if err != nil {
		return false, err
	}
	if !accepted {
		return false, errors.New("anchor pin declined by user")
	}
	ts.Entries[key] = TrustStoreEntry{
		AnchorEs384PublicKey:   es384Canonical,
		AnchorMldsa87PublicKey: mldsa87PubB64,
		Fingerprint:            fp,
		FirstSeen:              time.Now().UTC(),
	}
	return true, nil
}

// checkOrRecordRequestKeys checks the user's request public keys against the ones recorded with the pinned anchor, and records them if the pin doesn't have them yet
// It must be called after CheckOrPinAnchor accepted the anchor, once the bundle signature over these keys has been verified
// Returns changed=true when the trust store was modified, in which case the caller must save it
func (ts *TrustStore) checkOrRecordRequestKeys(server, userID, keysHash string) (changed bool, err error) {
	key := TrustStoreKey(server, userID)
	entry, ok := ts.Entries[key]
	if !ok {
		return false, fmt.Errorf("anchor for %s (user %s) is not pinned", server, userID)
	}

	if entry.RequestKeysHash == "" {
		entry.RequestKeysHash = keysHash
		ts.Entries[key] = entry
		return true, nil
	}

	if entry.RequestKeysHash != keysHash {
		return false, fmt.Errorf(
			"the request public keys for %s (user %s) changed, even though they're signed by the pinned anchor - this should never happen, and may mean the anchor's private key was compromised%s",
			server, userID, ts.trustStorePathHint(),
		)
	}

	return false, nil
}

// requestKeysHash returns the hash of the user's request public keys that is recorded in the trust store
// It covers the exact strings the anchor signs in the pubkey bundle, each prefixed with its length so the encoding is unambiguous
func requestKeysHash(ecdhPubkey string, mlkemPubkey string) string {
	h := sha256.New()
	h.Write([]byte("revaulter/truststore/request-keys\nv=1\n"))
	for _, v := range []string{ecdhPubkey, mlkemPubkey} {
		var l [4]byte
		binary.BigEndian.PutUint32(l[:], uint32(len(v))) // #nosec G115 -- public keys are far shorter than 4 GiB
		h.Write(l[:])
		h.Write([]byte(v))
	}

	return hex.EncodeToString(h.Sum(nil))
}

// trustStorePathHint returns an operator hint for anchor rotation errors
func (ts *TrustStore) trustStorePathHint() string {
	if ts.Path == "" {
		return ""
	}

	return "; trust store: " + ts.Path
}

// FormatFingerprint formats a hex fingerprint for display with spaces every 4 chars, newlines every 4 groups of 4, all uppercase
func FormatFingerprint(fp string, prefixSpaces int) string {
	fp = strings.ToUpper(fp)
	var b strings.Builder
	linePrefix := strings.Repeat(" ", prefixSpaces)
	b.WriteString(linePrefix)
	for i, c := range fp {
		if i > 0 && i%4 == 0 {
			if i%16 == 0 {
				b.WriteByte('\n')
				b.WriteString(linePrefix)
			} else {
				b.WriteByte(' ')
			}
		}
		b.WriteRune(c)
	}
	return b.String()
}
