package mobile

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/session"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestInspectPairing(t *testing.T) {
	store := &memoryAccountStore{accounts: map[string]string{}}
	client, err := NewClient(&blockingTransport{}, keyFactoryAdapterTest{}, session.NewMemoryPinStore(), store)
	require.NoError(t, err)

	payload := protocolv2.PairingPayload{
		Server:            "https://Vault.Example.com:443",
		UserID:            "user-1",
		SessionID:         base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.PairingSessionIDSize)),
		Secret:            base64.RawURLEncoding.EncodeToString(make([]byte, protocolv2.PairingSecretSize)),
		AnchorFingerprint: strings.Repeat("ab", 32),
		V:                 protocolv2.PairingVersion,
	}

	t.Run("text payload", func(t *testing.T) {
		info, err := client.InspectPairing(payload.String())
		require.NoError(t, err)
		assert.Equal(t, "https://vault.example.com", info.Server)
		assert.Equal(t, "user-1", info.UserID)
		assert.Equal(t, strings.Repeat("ab", 32), info.AnchorFingerprint)
		assert.False(t, info.AlreadyPaired)
	})

	t.Run("link of a paired account", func(t *testing.T) {
		store.accounts["https://vault.example.com|user-1"] = `{"credentialId":"c1","keyHandles":"AQI="}`
		t.Cleanup(func() {
			delete(store.accounts, "https://vault.example.com|user-1")
		})

		info, err := client.InspectPairing(payload.Link())
		require.NoError(t, err)
		assert.True(t, info.AlreadyPaired)
	})

	t.Run("invalid payload", func(t *testing.T) {
		_, err := client.InspectPairing("revaulter-pair:not-base64!")
		require.Error(t, err)
		assert.Equal(t, ErrorCodeInvalidPairingPayload, ErrorCode(err.Error()))

		_, err = client.InspectPairing("https://vault.example.com")
		require.Error(t, err)
		assert.Equal(t, ErrorCodeInvalidPairingPayload, ErrorCode(err.Error()))
		require.ErrorContains(t, err, "not a Revaulter pairing payload")
	})

	t.Run("keychain load failure preserves keychain error code", func(t *testing.T) {
		failingClient, cErr := NewClient(&blockingTransport{}, keyFactoryAdapterTest{}, session.NewMemoryPinStore(), failingAccountStore{})
		require.NoError(t, cErr)

		_, err := failingClient.InspectPairing(payload.String())
		require.Error(t, err)
		assert.Equal(t, ErrorCodeKeychain, ErrorCode(err.Error()))
	})
}

type failingAccountStore struct{}

func (failingAccountStore) Load(string, string) (string, error) {
	return "", assert.AnError
}

func (failingAccountStore) Save(string, string, string) error {
	return assert.AnError
}

func (failingAccountStore) Delete(string, string) error {
	return assert.AnError
}
