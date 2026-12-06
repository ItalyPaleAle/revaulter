package cryptocore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"encoding/asn1"
	"encoding/base64"
	"math/big"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ssh"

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

	t.Run("ECDSA keys", func(t *testing.T) {
		message := []byte("the message to sign")
		thumbprints := map[string]bool{}
		for _, alg := range []string{protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512} {
			t.Run(alg, func(t *testing.T) {
				params, _ := protocolv2.ECDSAParameters(alg)

				key, err := DeriveSigningKey(primaryKey, "user-1", "default", alg)
				require.NoError(t, err)
				require.Equal(t, params.Curve, key.ecdsaKey.Curve)

				again, err := DeriveSigningKey(primaryKey, "user-1", "default", alg)
				require.NoError(t, err)
				assert.True(t, key.ecdsaKey.Equal(again.ecdsaKey))

				thumbprint, err := key.Thumbprint()
				require.NoError(t, err)
				assert.False(t, thumbprints[thumbprint], "each algorithm must have its own key")
				thumbprints[thumbprint] = true

				// Signatures are raw r||s of the curve's size, deterministic, and low-S, like noble's
				h := params.Hash.New()
				_, _ = h.Write(message)
				digest := h.Sum(nil)
				sig, err := key.Sign(digest)
				require.NoError(t, err)
				require.Len(t, sig, params.SignatureSize())
				sigAgain, err := again.Sign(digest)
				require.NoError(t, err)
				assert.Equal(t, sig, sigAgain)

				r := new(big.Int).SetBytes(sig[:params.CoordinateSize])
				s := new(big.Int).SetBytes(sig[params.CoordinateSize:])
				halfOrder := new(big.Int).Rsh(params.Curve.Params().N, 1)
				assert.LessOrEqual(t, s.Cmp(halfOrder), 0, "s must be in the lower half of the order")
				assert.True(t, ecdsa.Verify(&key.ecdsaKey.PublicKey, digest, r, s))

				_, err = key.Sign(make([]byte, params.Hash.Size()+1))
				require.ErrorContains(t, err, "digest must be exactly")

				sshKey, err := key.SSHPublicKey("comment")
				require.NoError(t, err)
				assert.True(t, strings.HasPrefix(sshKey, "ecdsa-sha2-"+params.SSHCurve+" "), sshKey)
				parsed, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(sshKey))
				require.NoError(t, err)
				assert.Equal(t, "comment", comment)
				assert.Equal(t, "ecdsa-sha2-"+params.SSHCurve, parsed.Type())
			})
		}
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

func TestECDSADERToRaw(t *testing.T) {
	type derSig struct {
		R *big.Int
		S *big.Int
	}

	// R = 1 (65 leading zero bytes on P-521) and S with top bit of byte 1 set (0x01ff...)
	maxP521 := new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 521), big.NewInt(1))
	der, err := asn1.Marshal(derSig{R: big.NewInt(1), S: maxP521})
	require.NoError(t, err)

	raw, err := ecdsaDERToRaw(der, 66)
	require.NoError(t, err)
	require.Len(t, raw, 132)
	assert.Equal(t, append(make([]byte, 65), 1), raw[:66])
	assert.Equal(t, byte(0x01), raw[66])
	for _, b := range raw[67:] {
		assert.Equal(t, byte(0xff), b)
	}

	// Trailing bytes, non-positive values, and values exceeding CoordinateSize*8 bits are rejected
	_, err = ecdsaDERToRaw(append(bytes.Clone(der), 0x00), 66)
	require.Error(t, err)

	zeroDER, err := asn1.Marshal(derSig{R: big.NewInt(0), S: big.NewInt(1)})
	require.NoError(t, err)
	_, err = ecdsaDERToRaw(zeroDER, 66)
	require.Error(t, err)

	tooWide := new(big.Int).Lsh(big.NewInt(1), 66*8)
	wideDER, err := asn1.Marshal(derSig{R: tooWide, S: big.NewInt(1)})
	require.NoError(t, err)
	_, err = ecdsaDERToRaw(wideDER, 66)
	require.Error(t, err)
}
