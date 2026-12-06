package clientcore

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const testUserIDServer = "https://revaulter.example.com"

// writeTestTrustStore saves a trust store with a pin for each of the keys, and returns its path
func writeTestTrustStore(t *testing.T, keys ...string) string {
	t.Helper()

	ts := &TrustStore{
		Entries: make(map[string]TrustStoreEntry, len(keys)),
	}
	for _, key := range keys {
		ts.Entries[key] = TrustStoreEntry{
			Fingerprint: "00",
			FirstSeen:   time.Now().UTC(),
		}
	}

	path := filepath.Join(t.TempDir(), "trust.json")
	err := SaveTrustStore(nil, path, ts)
	require.NoError(t, err)

	return path
}

func TestTrustStorePinnedUserIDs(t *testing.T) {
	ts := &TrustStore{
		Entries: map[string]TrustStoreEntry{
			TrustStoreKey(testUserIDServer, "user-b"): {},
			TrustStoreKey(testUserIDServer, "user-a"): {},
			// Pins for other servers, including one whose address starts with this server's
			TrustStoreKey("https://other.example.com", "user-c"): {},
			TrustStoreKey(testUserIDServer+"|extra", "user-d"):   {},
			TrustStoreKey(testUserIDServer+".example", "user-e"): {},
		},
	}

	assert.Equal(t, []string{"user-a", "user-b"}, ts.PinnedUserIDs(testUserIDServer))
	assert.Empty(t, ts.PinnedUserIDs("https://unknown.example.com"))
}

func TestNewClientUserIDFromTrustStore(t *testing.T) {
	const fingerprint = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("no pin for the server requires the user ID", func(t *testing.T) {
		path := writeTestTrustStore(t, TrustStoreKey("https://other.example.com", "user-1"))
		_, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", TrustStorePath: path})
		require.ErrorIs(t, err, ErrUserIDRequired)
		require.ErrorContains(t, err, "no anchor is pinned for "+testUserIDServer)
	})

	t.Run("a missing trust store requires the user ID", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "trust.json")
		_, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", TrustStorePath: path})
		require.ErrorIs(t, err, ErrUserIDRequired)
	})

	t.Run("several pins for the server require the user ID", func(t *testing.T) {
		path := writeTestTrustStore(t, TrustStoreKey(testUserIDServer, "user-1"), TrustStoreKey(testUserIDServer, "user-2"))
		_, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", TrustStorePath: path})
		require.ErrorIs(t, err, ErrUserIDRequired)
		require.ErrorContains(t, err, "several users")
	})

	t.Run("a single pin for the server is the expected user", func(t *testing.T) {
		path := writeTestTrustStore(t, TrustStoreKey(testUserIDServer, "user-1"), TrustStoreKey("https://other.example.com", "user-2"))
		client, err := NewClient(Config{Server: testUserIDServer + "/", RequestKey: "rvk_abc", TrustStorePath: path})
		require.NoError(t, err)
		assert.Equal(t, "user-1", client.pinnedUserID)
		assert.Empty(t, client.userID)
	})

	// The trust store is unreadable, so these only succeed if the client doesn't read it
	unreadable := filepath.Join(t.TempDir(), "trust.json")
	err := os.WriteFile(unreadable, []byte("not json"), 0o600)
	require.NoError(t, err)

	t.Run("a configured user ID doesn't read the trust store", func(t *testing.T) {
		client, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", UserID: "user-1", TrustStorePath: unreadable})
		require.NoError(t, err)
		assert.Empty(t, client.pinnedUserID)
	})

	t.Run("an anchor fingerprint doesn't need the user ID", func(t *testing.T) {
		t.Setenv("TRUST_STORE_PATH", unreadable)
		_, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", AnchorFingerprint: fingerprint})
		require.NoError(t, err)
	})

	t.Run("no trust store doesn't need the user ID", func(t *testing.T) {
		_, err := NewClient(Config{Server: testUserIDServer, RequestKey: "rvk_abc", NoTrustStore: true, TrustStorePath: unreadable})
		require.NoError(t, err)
	})
}

func TestFetchPubkeyBundleChecksPinnedUser(t *testing.T) {
	var gotUserHeader atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotUserHeader.Store(r.Header.Get(protocolv2.UserIDHeader))
		err := json.NewEncoder(w).Encode(PubkeyResponse{UserID: "server-chosen-user"})
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
	}))
	defer srv.Close()

	path := writeTestTrustStore(t, TrustStoreKey(srv.URL, "pinned-user"))
	client, err := NewClient(Config{
		Server:         srv.URL,
		RequestKey:     "rvk_abc",
		HTTPClient:     srv.Client(),
		TrustStorePath: path,
	})
	require.NoError(t, err)

	// A server that answers for another user is refused, without a first-contact prompt
	_, err = client.FetchPubkeyBundle(t.Context())
	require.ErrorIs(t, err, ErrUserIDRequired)
	require.ErrorContains(t, err, `isn't for user "pinned-user"`)

	// The error must not offer the user ID the server chose, which a user could copy into the configuration
	assert.NotContains(t, err.Error(), "server-chosen-user")

	// The user ID from the trust store isn't sent to the server, which would reject a request key for another user with a less helpful error
	assert.Empty(t, gotUserHeader.Load())
}
