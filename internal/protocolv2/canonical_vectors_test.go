// This file is an external test package because it imports the shared fixtures under testdata/, which themselves import protocolv2
package protocolv2_test

import (
	"crypto"
	"crypto/ed25519"
	"crypto/sha512"
	"encoding/base64"
	"fmt"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/testdata"
)

// TestCanonicalVectorsMatchGoImplementation asserts every shared vector against the Go implementation
// The TypeScript suite asserts the same vectors against its own implementation, which is what keeps the two in agreement
func TestCanonicalVectorsMatchGoImplementation(t *testing.T) {
	v, err := testdata.LoadCanonicalVectors()
	require.NoError(t, err)

	t.Run("es384JwkCanonicalBody", func(t *testing.T) {
		require.NotEmpty(t, v.ES384JwkCanonicalBody)
		for _, tc := range v.ES384JwkCanonicalBody {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.JWK.CanonicalBody())

				// The body must also parse back into the same JWK, so the format stays round-trippable
				parsed, err := protocolv2.ParseECP384PublicJWKCanonicalBody(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.JWK, parsed)
			})
		}
	})

	t.Run("attestation", func(t *testing.T) {
		require.NotEmpty(t, v.Attestation)
		for _, tc := range v.Attestation {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalAttestationMessage(&tc.Payload)))

				parsed, err := protocolv2.ParseAttestationPayload(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, parsed)
			})
		}
	})

	t.Run("pubkeyBundle", func(t *testing.T) {
		require.NotEmpty(t, v.PubkeyBundle)
		for _, tc := range v.PubkeyBundle {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalPubkeyBundleMessage(&tc.Payload)))

				parsed, err := protocolv2.ParsePubkeyBundlePayload(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, parsed)
			})
		}
	})

	t.Run("signingKeyPublication", func(t *testing.T) {
		require.NotEmpty(t, v.SigningKeyPublication)
		for _, tc := range v.SigningKeyPublication {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalSigningKeyPublicationMessage(&tc.Payload)))

				parsed, err := protocolv2.ParseSigningKeyPublicationPayload(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, parsed)
			})
		}
	})

	t.Run("signingKeyPossession", func(t *testing.T) {
		require.Len(t, v.SigningKeyPossession, 5)
		for _, tc := range v.SigningKeyPossession {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalSigningKeyPossessionMessage(&tc.Payload)))

				sig, err := base64.RawURLEncoding.DecodeString(tc.Signature)
				require.NoError(t, err)
				err = protocolv2.VerifySigningKeyPossession(tc.Payload.Algorithm, tc.JWK, &tc.Payload, sig)
				require.NoError(t, err)

				// Ed25519 and Ed25519ph are deterministic, so re-signing must match the vector
				if tc.Payload.Algorithm == protocolv2.SigningAlgEd25519 || tc.Payload.Algorithm == protocolv2.SigningAlgEd25519ph {
					var (
						seed []byte
						got  []byte
					)
					seed, err = base64.RawURLEncoding.DecodeString(tc.SecretKey)
					require.NoError(t, err)
					priv := ed25519.NewKeyFromSeed(seed)
					msg := []byte(tc.Message)
					opts := &ed25519.Options{}
					if tc.Payload.Algorithm == protocolv2.SigningAlgEd25519ph {
						digest := sha512.Sum512(msg)
						msg = digest[:]
						opts.Hash = crypto.SHA512
					}
					got, err = priv.Sign(nil, msg, opts)
					require.NoError(t, err)
					require.Equal(t, sig, got)
				}
			})
		}
	})

	t.Run("wrappedKeyUpdate", func(t *testing.T) {
		require.NotEmpty(t, v.WrappedKeyUpdate)
		for _, tc := range v.WrappedKeyUpdate {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Payload.WrappedPrimaryKeyHash, protocolv2.WrappedKeyHash(tc.WrappedPrimaryKey))
				require.Equal(t, tc.Payload.WrappedAnchorKeyHash, protocolv2.WrappedKeyHash(tc.WrappedAnchorKey))
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalWrappedKeyUpdateMessage(&tc.Payload)))

				parsed, err := protocolv2.ParseWrappedKeyUpdatePayload(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, parsed)
			})
		}
	})

	t.Run("jwkThumbprint", func(t *testing.T) {
		require.NotEmpty(t, v.JwkThumbprint)
		for _, tc := range v.JwkThumbprint {
			t.Run(tc.Name, func(t *testing.T) {
				var (
					got string
					err error
				)
				switch tc.JWK.Kty {
				case "EC":
					jwk := protocolv2.ECSigningJWK{Kty: tc.JWK.Kty, Crv: tc.JWK.Crv, X: tc.JWK.X, Y: tc.JWK.Y}
					got, err = jwk.Thumbprint()
				case "OKP":
					jwk := protocolv2.Ed25519SigningJWK{Kty: tc.JWK.Kty, Crv: tc.JWK.Crv, X: tc.JWK.X}
					got, err = jwk.Thumbprint()
				default:
					t.Fatalf("unsupported kty %q in vector", tc.JWK.Kty)
				}
				require.NoError(t, err)
				require.Equal(t, tc.Thumbprint, got)
			})
		}
	})

	t.Run("keyLabel", func(t *testing.T) {
		require.NotEmpty(t, v.KeyLabel)
		for _, tc := range v.KeyLabel {
			t.Run(tc.Name, func(t *testing.T) {
				got, ok := protocolv2.NormalizeAndValidateKeyLabel(tc.Input)
				if tc.Canonical == nil {
					require.False(t, ok, "label %q must be rejected", tc.Input)
					return
				}
				require.True(t, ok, "label %q must be accepted", tc.Input)
				require.Equal(t, *tc.Canonical, got)
			})
		}
	})

	t.Run("verificationCode", func(t *testing.T) {
		require.NotEmpty(t, v.VerificationCode)
		for _, tc := range v.VerificationCode {
			t.Run(tc.Name, func(t *testing.T) {
				code, err := protocolv2.ParseVerificationCode(tc.Input)
				if tc.Text == nil {
					require.Error(t, err, "code %q must be rejected", tc.Input)
					assert.Empty(t, protocolv2.VerificationCode(tc.Input).Text())
					assert.Empty(t, protocolv2.VerificationCode(tc.Input).Emoji())
					return
				}
				require.NoError(t, err, "code %q must be accepted", tc.Input)
				assert.Equal(t, *tc.Text, code.Text())
				assert.Equal(t, *tc.Emoji, code.Emoji())

				// Text and Emoji also normalize raw unparsed values
				assert.Equal(t, *tc.Text, protocolv2.VerificationCode(tc.Input).Text())
				assert.Equal(t, *tc.Emoji, protocolv2.VerificationCode(tc.Input).Emoji())
			})
		}
	})

	t.Run("verificationCodeEmojis", func(t *testing.T) {
		emojis := strings.Split(v.VerificationCodeEmojis, " ")
		require.Len(t, emojis, 64)

		// The lowest 6 bits of a code pick its first emoji, so the codes from 0 to 63 go through the whole list
		const alphabet = "0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ"
		for i, want := range emojis {
			code := protocolv2.VerificationCode("0000" + string(alphabet[i/len(alphabet)]) + string(alphabet[i%len(alphabet)]))
			got, _, _ := strings.Cut(code.Emoji(), " ")
			assert.Equal(t, want, got, "emoji %d", i)
		}
	})

	t.Run("devicePublicKeys", func(t *testing.T) {
		require.NotEmpty(t, v.DevicePublicKeys)
		for _, tc := range v.DevicePublicKeys {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Keys.CanonicalBody())
				require.Equal(t, tc.Hash, tc.Keys.Hash())
			})
		}
	})

	t.Run("attestationV2", func(t *testing.T) {
		require.NotEmpty(t, v.AttestationV2)
		for _, tc := range v.AttestationV2 {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalAttestationMessageV2(&tc.Payload)))

				parsed, err := protocolv2.ParseAttestationPayloadV2(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, parsed)

				version, err := protocolv2.AttestationPayloadVersion(tc.CanonicalBody)
				require.NoError(t, err)
				require.Equal(t, protocolv2.AttestationVersion2, version)
			})
		}

		// The v1 vectors must still be detected as v1
		for _, tc := range v.Attestation {
			version, err := protocolv2.AttestationPayloadVersion(tc.CanonicalBody)
			require.NoError(t, err)
			require.Equal(t, protocolv2.AttestationVersion1, version)
		}
	})

	t.Run("deviceLogin", func(t *testing.T) {
		require.NotEmpty(t, v.DeviceLogin)
		for _, tc := range v.DeviceLogin {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalDeviceLoginMessage(&tc.Payload)))
			})
		}
	})

	t.Run("deviceReauth", func(t *testing.T) {
		require.NotEmpty(t, v.DeviceReauth)
		for _, tc := range v.DeviceReauth {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Message, string(protocolv2.CanonicalDeviceReauthMessage(&tc.Payload)))
			})
		}
	})

	t.Run("deviceUnlockInfo", func(t *testing.T) {
		require.NotEmpty(t, v.DeviceUnlockInfo)
		for _, tc := range v.DeviceUnlockInfo {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Info, protocolv2.DeviceUnlockInfo(tc.UserID, tc.CredentialID))
			})
		}
	})

	t.Run("pairingPayload", func(t *testing.T) {
		require.NotEmpty(t, v.PairingPayload)
		for _, tc := range v.PairingPayload {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.CanonicalBody, tc.Payload.CanonicalBody())
				require.Equal(t, tc.Text, tc.Payload.String())
				require.Equal(t, tc.Link, tc.Payload.Link())

				fromText, err := protocolv2.ParsePairingPayload(tc.Text)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, fromText)

				fromLink, err := protocolv2.ParsePairingPayload(tc.Link)
				require.NoError(t, err)
				require.Equal(t, tc.Payload, fromLink)
			})
		}
	})

	t.Run("pairingMacKey", func(t *testing.T) {
		require.NotEmpty(t, v.PairingMACKey)
		for _, tc := range v.PairingMACKey {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Info, fmt.Sprintf(protocolv2.PairingMACKeyInfoFmt, tc.SessionID))

				macKey, err := protocolv2.PairingMACKey(mustDecodeBase64URL(t, tc.Secret), tc.SessionID)
				require.NoError(t, err)
				require.Equal(t, tc.MACKey, base64.RawURLEncoding.EncodeToString(macKey))
			})
		}
	})

	t.Run("pairingTranscript", func(t *testing.T) {
		require.NotEmpty(t, v.PairingTranscript)
		for _, tc := range v.PairingTranscript {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Message, string(protocolv2.CanonicalPairingHelloMessage(&tc.Transcript)))

				macKey := mustDecodeBase64URL(t, tc.MACKey)
				require.Equal(t, tc.MAC, base64.RawURLEncoding.EncodeToString(protocolv2.PairingHelloMAC(macKey, &tc.Transcript)))

				err := protocolv2.VerifyPairingHelloMAC(macKey, &tc.Transcript, mustDecodeBase64URL(t, tc.MAC))
				require.NoError(t, err)
			})
		}
	})

	t.Run("pairingNonce", func(t *testing.T) {
		require.NotEmpty(t, v.PairingNonce)
		for _, tc := range v.PairingNonce {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Message, string(protocolv2.CanonicalPairingNonceMessage(&tc.Payload)))

				macKey := mustDecodeBase64URL(t, tc.MACKey)
				require.Equal(t, tc.MAC, base64.RawURLEncoding.EncodeToString(protocolv2.PairingNonceMAC(macKey, &tc.Payload)))
				require.Equal(t, tc.Code, protocolv2.PairingCode(macKey, &tc.Payload))

				err := protocolv2.VerifyPairingNonceMAC(macKey, &tc.Payload, mustDecodeBase64URL(t, tc.MAC))
				require.NoError(t, err)
			})
		}
	})

	t.Run("pairingNonceSignature", func(t *testing.T) {
		require.NotEmpty(t, v.PairingNonceSignature)
		for _, tc := range v.PairingNonceSignature {
			t.Run(tc.Name, func(t *testing.T) {
				require.Equal(t, tc.Message, string(protocolv2.CanonicalPairingNonceSignatureMessage(&tc.Payload)))
			})
		}
	})
}

func TestCanonicalVectorsPrefixesAreStable(t *testing.T) {
	require.Equal(t, "revaulter/v2/cred-attest\n", protocolv2.CredAttestPrefix)
	require.Equal(t, "revaulter/v2/pubkey-bundle\n", protocolv2.PubkeyBundlePrefix)
	require.Equal(t, "revaulter/v2/signing-key-publication\n", protocolv2.SigningKeyPublicationPrefix)
	require.Equal(t, "revaulter/v2/signing-key-possession\n", protocolv2.SigningKeyPossessionPrefix)
	require.Equal(t, "revaulter/v2/wrapped-key-update\n", protocolv2.WrappedKeyUpdatePrefix)
	require.Equal(t, "revaulter/v2/device-public-keys\n", protocolv2.DevicePublicKeysPrefix)
	require.Equal(t, "revaulter/v2/device-login\n", protocolv2.DeviceLoginPrefix)
	require.Equal(t, "revaulter/v2/device-reauth\n", protocolv2.DeviceReauthPrefix)
	require.Equal(t, "revaulter/v2/deviceUnlock\n", protocolv2.DeviceUnlockInfoPrefix)
	require.Equal(t, "revaulter/v2/pair/hello\n", protocolv2.PairingHelloPrefix)
	require.Equal(t, "revaulter/v2/pair/nonce\n", protocolv2.PairingNoncePrefix)
	require.Equal(t, "revaulter/v2/pair/nonce-sig\n", protocolv2.PairingNonceSignaturePrefix)
	require.Equal(t, "revaulter/v2/pair/code\n", protocolv2.PairingCodePrefix)
	require.Equal(t, "revaulter/v2/pair/mac\nsessionId=%s\nv=1", protocolv2.PairingMACKeyInfoFmt)
	require.Equal(t, "revaulter-pair:", protocolv2.PairingPayloadPrefix)
	require.Equal(t, "revaulter://pair/", protocolv2.PairingLinkPrefix)
}

func mustDecodeBase64URL(t *testing.T, s string) []byte {
	t.Helper()

	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)

	return b
}
