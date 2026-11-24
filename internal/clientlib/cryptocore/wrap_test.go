package cryptocore

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// testArgon2idCost keeps the tests fast
var testArgon2idCost = Argon2idCost{M: 8, T: 1, P: 1}

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()

	b := make([]byte, n)
	_, err := rand.Read(b)
	require.NoError(t, err)
	return b
}

// wrapForPasskey wraps a primary key the way the web client does for a passkey
func wrapForPasskey(t *testing.T, primaryKey []byte, secret []byte, userID string, password string) string {
	t.Helper()

	var params *protocolv2.Argon2idParams
	if password != "" {
		var err error
		params, err = NewArgon2idParams(testArgon2idCost)
		require.NoError(t, err)
	}

	wrappingKey, err := DeriveWrappingKey(secret, userID, password, params)
	require.NoError(t, err)

	wrapped, err := WrapPrimaryKey(primaryKey, wrappingKey, userID, params)
	require.NoError(t, err)
	return wrapped
}

// unwrapForPasskey opens a passkey's wrapped primary key
func unwrapForPasskey(secret []byte, userID string, password string, wrapped string) ([]byte, error) {
	env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrapped)
	if err != nil {
		return nil, err
	}

	wrappingKey, err := DeriveWrappingKey(secret, userID, password, env.Argon2id)
	if err != nil {
		return nil, err
	}

	return UnwrapPrimaryKey(env, wrappingKey, userID)
}

// mutateEnvelope decodes a wrapped primary key, changes it, and encodes it again without validation
func mutateEnvelope(t *testing.T, wrapped string, mutate func(env *protocolv2.WrappedPrimaryKeyEnvelope)) string {
	t.Helper()

	env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrapped)
	require.NoError(t, err)
	mutate(env)

	out, err := env.Encode()
	require.NoError(t, err)
	return out
}

// flipByte returns the base64url value with one bit of byte i flipped
func flipByte(t *testing.T, b64 string, i int) string {
	t.Helper()

	b, err := base64.RawURLEncoding.DecodeString(b64)
	require.NoError(t, err)
	b[i] ^= 0x01
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestWrapPrimaryKey(t *testing.T) {
	const userID = "user-1"
	primaryKey, err := GeneratePrimaryKey()
	require.NoError(t, err)
	secret := randomBytes(t, SecretSize)

	for _, password := range []string{"", "correct horse battery staple"} {
		name := "without a password"
		if password != "" {
			name = "with a password"
		}

		t.Run(name, func(t *testing.T) {
			wrapped := wrapForPasskey(t, primaryKey, secret, userID, password)

			required, err := PasswordRequired(wrapped)
			require.NoError(t, err)
			assert.Equal(t, password != "", required)

			got, err := unwrapForPasskey(secret, userID, password, wrapped)
			require.NoError(t, err)
			assert.Equal(t, primaryKey, got)

			t.Run("wrong secret", func(t *testing.T) {
				_, err := unwrapForPasskey(randomBytes(t, SecretSize), userID, password, wrapped)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("wrong user", func(t *testing.T) {
				_, err := unwrapForPasskey(secret, "user-2", password, wrapped)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("flipped bytes", func(t *testing.T) {
				for i := range 12 {
					tampered := mutateEnvelope(t, wrapped, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
						env.Nonce = flipByte(t, env.Nonce, i)
					})
					_, err := unwrapForPasskey(secret, userID, password, tampered)
					require.ErrorIs(t, err, ErrUnwrapFailed, "nonce byte %d", i)
				}

				for i := range PrimaryKeySize + aeadTagSize {
					tampered := mutateEnvelope(t, wrapped, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
						env.Ciphertext = flipByte(t, env.Ciphertext, i)
					})
					_, err := unwrapForPasskey(secret, userID, password, tampered)
					require.ErrorIs(t, err, ErrUnwrapFailed, "ciphertext byte %d", i)
				}
			})
		})
	}

	t.Run("wrong password", func(t *testing.T) {
		wrapped := wrapForPasskey(t, primaryKey, secret, userID, "password")

		_, err := unwrapForPasskey(secret, userID, "Password", wrapped)
		require.ErrorIs(t, err, ErrUnwrapFailed)

		_, err = unwrapForPasskey(secret, userID, "", wrapped)
		require.ErrorIs(t, err, ErrPasswordRequired)
	})

	t.Run("changed Argon2id salt", func(t *testing.T) {
		wrapped := wrapForPasskey(t, primaryKey, secret, userID, "password")
		tampered := mutateEnvelope(t, wrapped, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
			env.Argon2id.Salt = flipByte(t, env.Argon2id.Salt, 0)
		})

		_, err := unwrapForPasskey(secret, userID, "password", tampered)
		require.ErrorIs(t, err, ErrUnwrapFailed)
	})

	t.Run("password given for an envelope without one", func(t *testing.T) {
		wrapped := wrapForPasskey(t, primaryKey, secret, userID, "")

		_, err := unwrapForPasskey(secret, userID, "password", wrapped)
		require.ErrorIs(t, err, ErrPasswordNotUsed)
	})

	t.Run("wrong primary key size", func(t *testing.T) {
		wrappingKey, err := DeriveWrappingKey(secret, userID, "", nil)
		require.NoError(t, err)

		_, err = WrapPrimaryKey(primaryKey[:16], wrappingKey, userID, nil)
		require.Error(t, err)
	})
}

func TestDeriveWrappingKey(t *testing.T) {
	secret := randomBytes(t, SecretSize)

	t.Run("secret size", func(t *testing.T) {
		_, err := DeriveWrappingKey(secret[:16], "user-1", "", nil)
		require.Error(t, err)
	})

	t.Run("Argon2id bounds", func(t *testing.T) {
		// A malicious server could otherwise make the client do unbounded work
		tests := map[string]Argon2idCost{
			"memory above 256 MiB":  {M: 256<<10 + 1, T: 1, P: 1},
			"memory below 8 KiB":    {M: 4, T: 1, P: 1},
			"iterations above 8":    {M: 8, T: 9, P: 1},
			"no iterations":         {M: 8, T: 0, P: 1},
			"parallelism above 4":   {M: 64, T: 1, P: 5},
			"no parallelism":        {M: 8, T: 1, P: 0},
			"memory below 8 KiB/p2": {M: 8, T: 1, P: 2},
		}
		for name, cost := range tests {
			t.Run(name, func(t *testing.T) {
				params := &protocolv2.Argon2idParams{
					M:    cost.M,
					T:    cost.T,
					P:    cost.P,
					Salt: base64.RawURLEncoding.EncodeToString(randomBytes(t, 16)),
				}
				_, err := DeriveWrappingKey(secret, "user-1", "password", params)
				require.Error(t, err)

				_, err = NewArgon2idParams(cost)
				require.Error(t, err)
			})
		}
	})

	t.Run("Argon2id salt size", func(t *testing.T) {
		params := &protocolv2.Argon2idParams{M: 8, T: 1, P: 1, Salt: base64.RawURLEncoding.EncodeToString(randomBytes(t, 8))}
		_, err := DeriveWrappingKey(secret, "user-1", "password", params)
		require.Error(t, err)
	})

	t.Run("fresh salts give different keys", func(t *testing.T) {
		a, err := NewArgon2idParams(testArgon2idCost)
		require.NoError(t, err)
		b, err := NewArgon2idParams(testArgon2idCost)
		require.NoError(t, err)
		require.NotEqual(t, a.Salt, b.Salt)

		keyA, err := DeriveWrappingKey(secret, "user-1", "password", a)
		require.NoError(t, err)
		keyB, err := DeriveWrappingKey(secret, "user-1", "password", b)
		require.NoError(t, err)
		assert.NotEqual(t, keyA, keyB)
	})
}

func TestDeriveOperationKey(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)

	t.Run("spellings of an algorithm give the same key", func(t *testing.T) {
		a, err := DeriveOperationKey(primaryKey, "user-1", "default", "A256GCM")
		require.NoError(t, err)
		b, err := DeriveOperationKey(primaryKey, "user-1", "default", "AES-256-GCM")
		require.NoError(t, err)
		assert.Equal(t, a, b)

		c, err := DeriveOperationKey(primaryKey, "user-1", "default", "C20P")
		require.NoError(t, err)
		assert.NotEqual(t, a, c)
	})

	t.Run("key label must be canonical", func(t *testing.T) {
		_, err := DeriveOperationKey(primaryKey, "user-1", "Default", "A256GCM")
		require.Error(t, err)

		_, err = DeriveOperationKey(primaryKey, "user-1", "bad label", "A256GCM")
		require.Error(t, err)
	})

	t.Run("primary key size", func(t *testing.T) {
		_, err := DeriveOperationKey(primaryKey[:31], "user-1", "default", "A256GCM")
		require.Error(t, err)
	})
}

func TestDeriveSigningKey(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)

	t.Run("algorithm must be canonical", func(t *testing.T) {
		for _, alg := range []string{"es256", "ED25519", "RS256", ""} {
			_, err := DeriveSigningKey(primaryKey, "user-1", "default", alg)
			require.Error(t, err, alg)
		}
	})

	t.Run("each algorithm has its own key", func(t *testing.T) {
		ed, err := DeriveSigningKey(primaryKey, "user-1", "default", protocolv2.SigningAlgEd25519)
		require.NoError(t, err)
		edph, err := DeriveSigningKey(primaryKey, "user-1", "default", protocolv2.SigningAlgEd25519ph)
		require.NoError(t, err)

		a, err := ed.Thumbprint()
		require.NoError(t, err)
		b, err := edph.Thumbprint()
		require.NoError(t, err)
		assert.NotEqual(t, a, b)
	})

	t.Run("destroy zeroes the Ed25519 key", func(t *testing.T) {
		key, err := DeriveSigningKey(primaryKey, "user-1", "default", protocolv2.SigningAlgEd25519)
		require.NoError(t, err)
		priv := key.ed25519Key

		key.Destroy()
		assert.True(t, bytes.Equal(priv, make([]byte, len(priv))))

		_, err = key.Sign([]byte("message"))
		require.Error(t, err)
	})
}
