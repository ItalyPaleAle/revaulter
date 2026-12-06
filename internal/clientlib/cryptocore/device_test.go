package cryptocore

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha3"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// newTestDevice returns software device keys and a fresh credential ID
func newTestDevice(t *testing.T) (*devicekeys.SoftwareKeys, string) {
	t.Helper()

	keys, err := devicekeys.GenerateSoftwareKeys()
	require.NoError(t, err)
	credentialID, err := NewDeviceCredentialID()
	require.NoError(t, err)
	return keys, credentialID
}

func devicePublicKeys(t *testing.T, keys devicekeys.DeviceKeys) *protocolv2.DevicePublicKeys {
	t.Helper()

	public, err := keys.PublicKeys()
	require.NoError(t, err)
	return public
}

func TestDeviceWrapper(t *testing.T) {
	primaryKey, err := GeneratePrimaryKey()
	require.NoError(t, err)
	anchor, err := GenerateAnchor()
	require.NoError(t, err)
	fingerprint, err := anchor.Fingerprint()
	require.NoError(t, err)

	keysA, credentialID := newTestDevice(t)
	keysB, _ := newTestDevice(t)

	for _, password := range []string{"", "pässwörd"} {
		name := "without a password"
		if password != "" {
			name = "with a password"
		}

		t.Run(name, func(t *testing.T) {
			wrapped, err := WrapForDevice(primaryKey, anchor, testUserID, credentialID, devicePublicKeys(t, keysA), password, testArgon2idCost)
			require.NoError(t, err)

			unlock := func(keys devicekeys.DeviceKeys, userID string, credentialID string, wrappedPrimaryKey string, wrappedAnchorKey string) (*UnlockedKeys, error) {
				return UnlockKeys(NewDeviceUnlocker(keys, userID, credentialID), userID, password, wrappedPrimaryKey, wrappedAnchorKey)
			}

			t.Run("envelope", func(t *testing.T) {
				env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrapped.WrappedPrimaryKey)
				require.NoError(t, err)
				assert.True(t, env.IsDevice())
				assert.Equal(t, password != "", env.PasswordRequired)
				assert.Len(t, mustB64(t, env.KemCt), protocolv2.DeviceKEMCiphertextSize)
			})

			t.Run("round trip", func(t *testing.T) {
				keys, err := unlock(keysA, testUserID, credentialID, wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
				require.NoError(t, err)
				assert.Equal(t, primaryKey, keys.PrimaryKey)

				got, err := keys.Anchor.Fingerprint()
				require.NoError(t, err)
				assert.Equal(t, fingerprint, got)
			})

			t.Run("keys loaded from their handles", func(t *testing.T) {
				handles, err := keysA.Handles()
				require.NoError(t, err)
				loaded, err := devicekeys.SoftwareFactory{}.Load(handles)
				require.NoError(t, err)

				keys, err := unlock(loaded, testUserID, credentialID, wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
				require.NoError(t, err)
				assert.Equal(t, primaryKey, keys.PrimaryKey)
			})

			t.Run("moved to another credential", func(t *testing.T) {
				otherID, err := NewDeviceCredentialID()
				require.NoError(t, err)

				_, err = unlock(keysA, testUserID, otherID, wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("another user", func(t *testing.T) {
				_, err := unlock(keysA, "user-2", credentialID, wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("another device's keys", func(t *testing.T) {
				_, err := unlock(keysB, testUserID, credentialID, wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("swapped kemCt", func(t *testing.T) {
				// A second wrapper for the same device has its own encapsulated secret
				other, err := WrapForDevice(primaryKey, anchor, testUserID, credentialID, devicePublicKeys(t, keysA), password, testArgon2idCost)
				require.NoError(t, err)
				otherEnv, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(other.WrappedPrimaryKey)
				require.NoError(t, err)

				swapped := mutateEnvelope(t, wrapped.WrappedPrimaryKey, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
					env.KemCt = otherEnv.KemCt
				})
				_, err = unlock(keysA, testUserID, credentialID, swapped, wrapped.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})

			t.Run("flipped bytes", func(t *testing.T) {
				env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(wrapped.WrappedPrimaryKey)
				require.NoError(t, err)

				// A flipped byte in the ephemeral P-384 key usually makes it invalid, which parsing rejects before the device is used
				for i := range protocolv2.DeviceKEMCiphertextSize {
					kemCt := flipByte(t, env.KemCt, i)
					tampered := *env
					tampered.KemCt = kemCt
					raw, err := json.Marshal(&tampered)
					require.NoError(t, err)

					_, err = unlock(keysA, testUserID, credentialID, base64.RawURLEncoding.EncodeToString(raw), wrapped.WrappedAnchorKey)
					require.Error(t, err, "kemCt byte %d", i)
				}

				for i := range 12 {
					tampered := mutateEnvelope(t, wrapped.WrappedPrimaryKey, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
						env.Nonce = flipByte(t, env.Nonce, i)
					})
					_, err := unlock(keysA, testUserID, credentialID, tampered, wrapped.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrUnwrapFailed, "nonce byte %d", i)
				}

				for i := range PrimaryKeySize + aeadTagSize {
					tampered := mutateEnvelope(t, wrapped.WrappedPrimaryKey, func(env *protocolv2.WrappedPrimaryKeyEnvelope) {
						env.Ciphertext = flipByte(t, env.Ciphertext, i)
					})
					_, err := unlock(keysA, testUserID, credentialID, tampered, wrapped.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrUnwrapFailed, "ciphertext byte %d", i)
				}

				nonce, ciphertext, err := parseWrappedAnchor(wrapped.WrappedAnchorKey)
				require.NoError(t, err)
				for i := range len(nonce) + len(ciphertext) {
					n := append([]byte(nil), nonce...)
					c := append([]byte(nil), ciphertext...)
					if i < len(n) {
						n[i] ^= 1
					} else {
						c[i-len(n)] ^= 1
					}
					body := "ciphertext=" + b64(c) + "\nnonce=" + b64(n) + "\nv=1"

					_, err := unlock(keysA, testUserID, credentialID, wrapped.WrappedPrimaryKey, base64.RawURLEncoding.EncodeToString([]byte(body)))
					require.ErrorIs(t, err, ErrUnwrapFailed, "wrapped anchor byte %d", i)
				}
			})
		})
	}

	t.Run("unlockers only take their own envelopes", func(t *testing.T) {
		wrapped, err := WrapForDevice(primaryKey, anchor, testUserID, credentialID, devicePublicKeys(t, keysA), "", testArgon2idCost)
		require.NoError(t, err)

		prf, err := NewPRFUnlocker(randomBytes(t, SecretSize))
		require.NoError(t, err)
		_, err = UnlockKeys(prf, testUserID, "", wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
		require.ErrorContains(t, err, "not a passkey envelope")

		passkeyWrapped := wrapForPasskey(t, primaryKey, randomBytes(t, SecretSize), testUserID, "")
		_, err = UnlockKeys(NewDeviceUnlocker(keysA, testUserID, credentialID), testUserID, "", passkeyWrapped, wrapped.WrappedAnchorKey)
		require.ErrorContains(t, err, "not a device envelope")
	})

	t.Run("invalid device public keys", func(t *testing.T) {
		public := *devicePublicKeys(t, keysA)
		public.KaP384 = public.SignEs384

		_, err := WrapForDevice(primaryKey, anchor, testUserID, credentialID, &public, "", testArgon2idCost)
		require.Error(t, err)
	})
}

// componentDeviceKeys is a device whose key-agreement keys come from an MLKEM1024-P384 seed, and whose signing keys are random
type componentDeviceKeys struct {
	ka     *ecdh.PrivateKey
	kem    *mlkem.DecapsulationKey1024
	public protocolv2.DevicePublicKeys

	// Replace the results of the device operations
	ecdhResult        []byte
	decapsulateResult []byte
	signResult        []byte
}

// newComponentDeviceKeys expands an MLKEM1024-P384 seed as draft-irtf-cfrg-hybrid-kems does, into the two keys a device holds separately
func newComponentDeviceKeys(t *testing.T, seed []byte) *componentDeviceKeys {
	t.Helper()

	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed)

	mlkemSeed := make([]byte, mlkem.SeedSize)
	_, _ = h.Read(mlkemSeed)
	kem, err := mlkem.NewDecapsulationKey1024(mlkemSeed)
	require.NoError(t, err)

	var ka *ecdh.PrivateKey
	candidate := make([]byte, 48)
	for ka == nil {
		_, _ = h.Read(candidate)
		ka, _ = ecdh.P384().NewPrivateKey(candidate)
	}

	signEs384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	signEs384Bytes, err := signEs384.PublicKey.Bytes()
	require.NoError(t, err)
	signMldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	return &componentDeviceKeys{
		ka:  ka,
		kem: kem,
		public: protocolv2.DevicePublicKeys{
			SignEs384:    b64(signEs384Bytes),
			KaP384:       b64(ka.PublicKey().Bytes()),
			SignMldsa87:  b64(signMldsa87.PublicKey().Bytes()),
			KemMlkem1024: b64(kem.EncapsulationKey().Bytes()),
		},
	}
}

func (k *componentDeviceKeys) PublicKeys() (*protocolv2.DevicePublicKeys, error) {
	public := k.public
	return &public, nil
}

func (k *componentDeviceKeys) SignES384(message []byte) ([]byte, error) {
	if k.signResult != nil {
		return k.signResult, nil
	}
	return nil, errors.New("not implemented")
}

func (k *componentDeviceKeys) SignMLDSA87(message []byte) ([]byte, error) {
	return nil, errors.New("not implemented")
}

func (k *componentDeviceKeys) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	if k.ecdhResult != nil {
		return k.ecdhResult, nil
	}

	peer, err := ecdh.P384().NewPublicKey(ephemeralPublicKey)
	if err != nil {
		return nil, err
	}
	return k.ka.ECDH(peer)
}

func (k *componentDeviceKeys) DecapsulateMLKEM1024(mlkemCiphertext []byte) ([]byte, error) {
	if k.decapsulateResult != nil {
		return k.decapsulateResult, nil
	}

	return k.kem.Decapsulate(mlkemCiphertext)
}

// TestDeviceUnlockKeyVectors runs the MLKEM1024-P384 vectors through a device's two separate keys
func TestDeviceUnlockKeyVectors(t *testing.T) {
	data, err := os.ReadFile("../../../testdata/mlkem1024-p384-vectors.json")
	require.NoError(t, err)

	var vectors struct {
		Vectors []struct {
			Name         string `json:"name"`
			Seed         string `json:"seed"`
			PublicKey    string `json:"publicKey"`
			Ciphertext   string `json:"ciphertext"`
			SharedSecret string `json:"sharedSecret"`
		} `json:"vectors"`
	}
	err = json.Unmarshal(data, &vectors)
	require.NoError(t, err)
	require.NotEmpty(t, vectors.Vectors)

	mustHex := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := hex.DecodeString(s)
		require.NoError(t, err)
		return b
	}

	for _, tc := range vectors.Vectors {
		t.Run(tc.Name, func(t *testing.T) {
			keys := newComponentDeviceKeys(t, mustHex(t, tc.Seed))

			unlockKey, err := deviceUnlockKey(keys)
			require.NoError(t, err)
			assert.Equal(t, mustHex(t, tc.PublicKey), unlockKey.PublicKey().Bytes())

			ss, err := unlockKey.Decapsulate(mustHex(t, tc.Ciphertext))
			require.NoError(t, err)
			assert.Equal(t, mustHex(t, tc.SharedSecret), ss)
		})
	}

	t.Run("results of the wrong size", func(t *testing.T) {
		keys := newComponentDeviceKeys(t, randomBytes(t, 32))
		unlockKey, err := deviceUnlockKey(keys)
		require.NoError(t, err)
		_, ct, err := unlockKey.PublicKey().Encapsulate()
		require.NoError(t, err)

		keys.ecdhResult = make([]byte, 32)
		_, err = unlockKey.Decapsulate(ct)
		require.ErrorContains(t, err, "P-384 shared secret")

		keys.ecdhResult = nil
		keys.decapsulateResult = make([]byte, 16)
		_, err = unlockKey.Decapsulate(ct)
		require.ErrorContains(t, err, "ML-KEM-1024 shared secret")
	})
}

func TestDeviceSignatures(t *testing.T) {
	keys, credentialID := newTestDevice(t)
	parsed, err := devicePublicKeys(t, keys).Parse()
	require.NoError(t, err)

	decode := func(t *testing.T, sigs *DeviceSignatures) ([]byte, []byte) {
		t.Helper()
		return mustB64(t, sigs.ES384), mustB64(t, sigs.MLDSA87)
	}

	t.Run("login", func(t *testing.T) {
		sigs, err := SignDeviceLogin(keys, testUserID, credentialID, "challenge")
		require.NoError(t, err)
		sigEs384, sigMldsa87 := decode(t, sigs)

		payload := protocolv2.DeviceLoginPayload{
			Challenge:    "challenge",
			CredentialID: credentialID,
			UserID:       testUserID,
			V:            protocolv2.DeviceLoginVersion,
		}
		err = protocolv2.VerifyDeviceLogin(parsed, &payload, sigEs384, sigMldsa87)
		require.NoError(t, err)

		payload.Challenge = "another challenge"
		err = protocolv2.VerifyDeviceLogin(parsed, &payload, sigEs384, sigMldsa87)
		require.Error(t, err)
	})

	t.Run("confirmation", func(t *testing.T) {
		sigs, err := SignDeviceReauth(keys, testUserID, credentialID, "deleteCredential", "challenge")
		require.NoError(t, err)
		sigEs384, sigMldsa87 := decode(t, sigs)

		payload := protocolv2.DeviceReauthPayload{
			Action:       "deleteCredential",
			Challenge:    "challenge",
			CredentialID: credentialID,
			UserID:       testUserID,
			V:            protocolv2.DeviceReauthVersion,
		}
		err = protocolv2.VerifyDeviceReauth(parsed, &payload, sigEs384, sigMldsa87)
		require.NoError(t, err)

		// A confirmation is bound to its action
		payload.Action = "updateWrappedKey"
		err = protocolv2.VerifyDeviceReauth(parsed, &payload, sigEs384, sigMldsa87)
		require.Error(t, err)
	})

	t.Run("signature of the wrong size", func(t *testing.T) {
		fake := newComponentDeviceKeys(t, randomBytes(t, 32))
		fake.signResult = make([]byte, 64)

		_, err := SignDeviceLogin(fake, testUserID, credentialID, "challenge")
		require.ErrorContains(t, err, "ES384 signature must be")
	})
}
