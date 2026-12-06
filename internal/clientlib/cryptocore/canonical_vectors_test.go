package cryptocore

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/testdata"
)

func mustB64(t *testing.T, s string) []byte {
	t.Helper()

	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

// TestCanonicalKeyHierarchyVectors checks the derivations and wrappers against the bytes the web client produced
func TestCanonicalKeyHierarchyVectors(t *testing.T) {
	v, err := testdata.LoadCanonicalVectors()
	require.NoError(t, err)

	t.Run("wrappingKey", func(t *testing.T) {
		require.NotEmpty(t, v.WrappingKey)
		for _, tc := range v.WrappingKey {
			t.Run(tc.Name, func(t *testing.T) {
				key, err := DeriveWrappingKey(mustB64(t, tc.Secret), tc.UserID, tc.Password, tc.Argon2id)
				require.NoError(t, err)
				assert.Equal(t, tc.WrappingKey, base64.RawURLEncoding.EncodeToString(key))
			})
		}
	})

	t.Run("derivation", func(t *testing.T) {
		require.NotEmpty(t, v.Derivation)
		for _, tc := range v.Derivation {
			t.Run(tc.Name, func(t *testing.T) {
				primaryKey := mustB64(t, tc.PrimaryKey)

				pub, err := RequestEncPublicKey(primaryKey, tc.UserID)
				require.NoError(t, err)
				assert.Equal(t, tc.RequestEncPublicKey, pub)

				require.NotEmpty(t, tc.OperationKeys)
				for _, op := range tc.OperationKeys {
					key, err := DeriveOperationKey(primaryKey, tc.UserID, op.KeyLabel, op.Algorithm)
					require.NoError(t, err)
					assert.Equal(t, op.Key, base64.RawURLEncoding.EncodeToString(key), "%s %s", op.KeyLabel, op.Algorithm)
				}

				require.NotEmpty(t, tc.SigningKeys)
				for _, sk := range tc.SigningKeys {
					key, err := DeriveSigningKey(primaryKey, tc.UserID, sk.KeyLabel, sk.Algorithm)
					require.NoError(t, err)

					jwk, err := key.PublicJWK()
					require.NoError(t, err)
					assert.JSONEq(t, string(sk.JWK), string(jwk), "%s %s", sk.KeyLabel, sk.Algorithm)

					thumbprint, err := key.Thumbprint()
					require.NoError(t, err)
					assert.Equal(t, sk.Thumbprint, thumbprint, "%s %s", sk.KeyLabel, sk.Algorithm)

					// The web client builds the PEM by hand for keys WebCrypto doesn't support, so it must match Go's encoding
					pub, err := key.PublicKey()
					require.NoError(t, err)
					assert.Equal(t, sk.PEM, pub.PEM, "%s %s", sk.KeyLabel, sk.Algorithm)
				}
			})
		}
	})

	t.Run("wrappedKeys", func(t *testing.T) {
		require.NotEmpty(t, v.WrappedKeys)
		for _, tc := range v.WrappedKeys {
			t.Run(tc.Name, func(t *testing.T) {
				unlocker, err := NewPRFUnlocker(mustB64(t, tc.PRFSecret))
				require.NoError(t, err)

				keys, err := UnlockKeys(unlocker, tc.UserID, tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.NoError(t, err)
				assert.Equal(t, mustB64(t, tc.PrimaryKey), keys.PrimaryKey)

				fingerprint, err := keys.Anchor.Fingerprint()
				require.NoError(t, err)
				assert.Equal(t, tc.AnchorFingerprint, fingerprint)

				// Re-wrapping keeps the anchor secret the web client serialized
				wrappingKey, err := DeriveWrappingKey(mustB64(t, tc.PRFSecret), tc.UserID, "", nil)
				require.NoError(t, err)
				rewrapped, err := WrapAnchor(keys.Anchor, wrappingKey, tc.UserID)
				require.NoError(t, err)
				reopened, err := UnwrapAnchor(rewrapped, wrappingKey, tc.UserID)
				require.NoError(t, err)
				assert.Equal(t, keys.Anchor.Secret(), reopened.Secret())

				// The password is checked before anything is decrypted
				if tc.Password != "" {
					_, err = UnlockKeys(unlocker, tc.UserID, "", tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrPasswordRequired)

					_, err = UnlockKeys(unlocker, tc.UserID, tc.Password+"x", tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrUnwrapFailed)
				} else {
					_, err = UnlockKeys(unlocker, tc.UserID, "password", tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrPasswordNotUsed)
				}

				// The AAD binds the wrappers to the user
				_, err = UnlockKeys(unlocker, tc.UserID+"x", tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
			})
		}
	})

	t.Run("deviceWrappedKeys", func(t *testing.T) {
		require.NotEmpty(t, v.DeviceWrappedKeys)
		for _, tc := range v.DeviceWrappedKeys {
			t.Run(tc.Name, func(t *testing.T) {
				// The web client derived the public keys from the same seeds that Go loads
				keys, err := devicekeys.LoadSoftwareKeys(mustB64(t, tc.SoftwareKeyHandles))
				require.NoError(t, err)
				publicKeys, err := keys.PublicKeys()
				require.NoError(t, err)
				assert.Equal(t, tc.PublicKeys, *publicKeys)

				unlocked, err := UnlockKeys(NewDeviceUnlocker(keys, tc.UserID, tc.CredentialID), tc.UserID, tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.NoError(t, err)
				assert.Equal(t, mustB64(t, tc.PrimaryKey), unlocked.PrimaryKey)

				fingerprint, err := unlocked.Anchor.Fingerprint()
				require.NoError(t, err)
				assert.Equal(t, tc.AnchorFingerprint, fingerprint)

				// The device's v2 attestation, signed by the web client, verifies with the anchor it unwrapped
				payload, err := protocolv2.ParseAttestationPayloadV2(tc.AttestationPayload)
				require.NoError(t, err)
				assert.Equal(t, protocolv2.CredentialTypeDevice, payload.CredentialType)
				assert.Equal(t, tc.CredentialID, payload.CredentialID)
				assert.Equal(t, tc.PublicKeys.Hash(), payload.CredentialPublicKeyHash)
				sigEs, sigMl, err := clientcore.DecodeHybridSignatures(tc.AttestationSignatureEs384, tc.AttestationSignatureMldsa87)
				require.NoError(t, err)
				err = protocolv2.VerifyHybridAttestationV2(unlocked.Anchor.ES384PublicKey(), unlocked.Anchor.MLDSA87PublicKey(), &payload, sigEs, sigMl)
				require.NoError(t, err)

				// The wrapper is bound to the credential and the user
				otherCredentialID, err := NewDeviceCredentialID()
				require.NoError(t, err)
				_, err = UnlockKeys(NewDeviceUnlocker(keys, tc.UserID, otherCredentialID), tc.UserID, tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)
				_, err = UnlockKeys(NewDeviceUnlocker(keys, tc.UserID+"x", tc.CredentialID), tc.UserID+"x", tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)

				// Another device's keys can't open it
				otherKeys, err := devicekeys.GenerateSoftwareKeys()
				require.NoError(t, err)
				_, err = UnlockKeys(NewDeviceUnlocker(otherKeys, tc.UserID, tc.CredentialID), tc.UserID, tc.Password, tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
				require.ErrorIs(t, err, ErrUnwrapFailed)

				if tc.Password != "" {
					_, err = UnlockKeys(NewDeviceUnlocker(keys, tc.UserID, tc.CredentialID), tc.UserID, tc.Password+"x", tc.WrappedPrimaryKey, tc.WrappedAnchorKey)
					require.ErrorIs(t, err, ErrUnwrapFailed)
				}
			})
		}
	})

	t.Run("requestEncKey", func(t *testing.T) {
		require.NotEmpty(t, v.RequestEncKey)
		for _, tc := range v.RequestEncKey {
			t.Run(tc.Name, func(t *testing.T) {
				key, err := DeriveRequestEncKey(mustB64(t, tc.PrimaryKey), tc.UserID)
				require.NoError(t, err)
				assert.Equal(t, tc.Seed, base64.RawURLEncoding.EncodeToString(key.Bytes()))
				assert.Equal(t, tc.PublicKey, base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()))
			})
		}
	})

	t.Run("requestEnvelope", func(t *testing.T) {
		require.NotEmpty(t, v.RequestEnvelope)
		for _, tc := range v.RequestEnvelope {
			t.Run(tc.Name, func(t *testing.T) {
				req := &Request{
					UserID:    tc.UserID,
					Operation: tc.Operation,
					KeyLabel:  tc.KeyLabel,
					Algorithm: tc.Algorithm,
					EncryptedRequest: protocolv2.RequestEncEnvelope{
						KemCiphertext: tc.KemCiphertext,
						Nonce:         tc.Nonce,
						Ciphertext:    tc.Ciphertext,
					},
				}
				payload, err := decryptRequestPayload(req, tc.UserID, mustB64(t, tc.PrimaryKey))
				require.NoError(t, err)

				var expected requestPayload
				err = json.Unmarshal([]byte(tc.Plaintext), &expected)
				require.NoError(t, err)
				assert.Equal(t, expected, *payload)
			})
		}
	})

	t.Run("signingKeyPossession", func(t *testing.T) {
		require.NotEmpty(t, v.SigningKeyPossession)
		for _, tc := range v.SigningKeyPossession {
			t.Run(tc.Name, func(t *testing.T) {
				key := signingKeyFromSecret(t, tc.Payload.Algorithm, mustB64(t, tc.SecretKey))

				jwk, err := key.PublicJWK()
				require.NoError(t, err)
				assert.JSONEq(t, string(tc.JWK), string(jwk))

				// Both ECDSA (RFC 6979 low-S) and Ed25519 signatures are deterministic, so every vector matches byte for byte
				sig, err := key.SignPossession(&tc.Payload)
				require.NoError(t, err)
				assert.Equal(t, tc.Signature, base64.RawURLEncoding.EncodeToString(sig))
			})
		}
	})
}

// signingKeyFromSecret builds a signing key from a vector's raw ECDSA scalar or Ed25519 seed
func signingKeyFromSecret(t *testing.T, algorithm string, secret []byte) *SigningKey {
	t.Helper()

	params, ok := protocolv2.ECDSAParameters(algorithm)
	if ok {
		key, err := ecdsa.ParseRawPrivateKey(params.Curve, secret)
		require.NoError(t, err)
		return &SigningKey{Algorithm: algorithm, ecdsaKey: key}
	}

	return &SigningKey{Algorithm: algorithm, ed25519Key: ed25519.NewKeyFromSeed(secret)}
}
