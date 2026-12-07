package cryptocore

import (
	"encoding/json"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const testPairingServer = "https://revaulter.example"

// pairingTest is an unlocked existing client and a new device, with the server's relay replaced by JSON round trips
type pairingTest struct {
	keys        *UnlockedKeys
	fingerprint string
	invite      *PairingInvite
	join        *PairingJoin
	device      *devicekeys.SoftwareKeys
	credential  string
}

func newPairingTest(t *testing.T) *pairingTest {
	t.Helper()

	primaryKey, err := GeneratePrimaryKey()
	require.NoError(t, err)
	anchor, err := GenerateAnchor()
	require.NoError(t, err)
	fingerprint, err := anchor.Fingerprint()
	require.NoError(t, err)

	sessionID := b64(randomBytes(t, protocolv2.PairingSessionIDSize))
	invite, err := NewPairingInvite(testPairingServer, testUserID, sessionID, fingerprint)
	require.NoError(t, err)

	// The device scans the QR code
	join, err := NewPairingJoin(invite.Payload().String())
	require.NoError(t, err)

	device, credentialID := newTestDevice(t)

	return &pairingTest{
		keys:        &UnlockedKeys{PrimaryKey: primaryKey, Anchor: anchor},
		fingerprint: fingerprint,
		invite:      invite,
		join:        join,
		device:      device,
		credential:  credentialID,
	}
}

// anchorWire returns the anchor's public keys in the form the server relays them to the device
func anchorWire(t *testing.T, anchor *Anchor) (string, string) {
	t.Helper()

	jwk, err := anchor.ES384PublicJWK()
	require.NoError(t, err)
	return jwk.CanonicalBody(), b64(anchor.MLDSA87PublicKey())
}

// verifyNonce checks a nonce on the device with the test's anchor public keys, as the server relays them
func (pt *pairingTest) verifyNonce(t *testing.T, nonce *PairingNonce) (string, error) {
	t.Helper()

	es384, mldsa87 := anchorWire(t, pt.keys.Anchor)
	return pt.join.VerifyNonce(relay(t, nonce), es384, mldsa87)
}

// relay sends a value through JSON, as the server stores and returns it
func relay[T any](t *testing.T, in *T) *T {
	t.Helper()

	data, err := json.Marshal(in)
	require.NoError(t, err)
	var out T
	err = json.Unmarshal(data, &out)
	require.NoError(t, err)
	return &out
}

func TestPairing(t *testing.T) {
	for _, password := range []string{"", "pässwörd"} {
		name := "without a password"
		if password != "" {
			name = "with a password"
		}

		t.Run(name, func(t *testing.T) {
			pt := newPairingTest(t)

			// The device pins the anchor from the payload
			assert.Equal(t, pt.fingerprint, pt.join.Payload().AnchorFingerprint)
			assert.Equal(t, testPairingServer, pt.join.Payload().Server)

			// The device sends its hello
			hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
			require.NoError(t, err)

			// The existing client verifies it and sends the nonce
			err = pt.invite.AcceptHello(relay(t, hello))
			require.NoError(t, err)
			assert.Equal(t, hello, pt.invite.Hello())

			nonce, inviteCode, err := pt.invite.NewNonce(pt.keys.Anchor)
			require.NoError(t, err)

			// The device checks the nonce, and both screens show the same code
			deviceCode, err := pt.verifyNonce(t, nonce)
			require.NoError(t, err)
			assert.Equal(t, inviteCode, deviceCode)
			assert.Len(t, deviceCode, 6)

			// The user confirms, and the existing client wraps the keys for the device
			now := time.Now()
			complete, err := pt.invite.Complete(pt.keys, "Test iPhone", password, testArgon2idCost, 4, now)
			require.NoError(t, err)
			complete = relay(t, complete)

			// The server's checks of the completion
			payload, err := protocolv2.ParseAttestationPayloadV2(complete.AttestationPayload)
			require.NoError(t, err)
			sigEs, sigMl := decodeHybrid(t, HybridSignature{ES384: complete.AttestationSignatureEs384, MLDSA87: complete.AttestationSignatureMldsa87})
			jwk, err := pt.keys.Anchor.ES384PublicJWK()
			require.NoError(t, err)
			es384Pub, err := jwk.ToECDSAPublicKey()
			require.NoError(t, err)
			err = protocolv2.VerifyHybridAttestationV2(es384Pub, pt.keys.Anchor.MLDSA87PublicKey(), &payload, sigEs, sigMl)
			require.NoError(t, err)
			err = payload.ValidateCreatedAt(now, time.Minute)
			require.NoError(t, err)
			assert.Equal(t, testUserID, payload.UserID)
			assert.Equal(t, protocolv2.CredentialTypeDevice, payload.CredentialType)
			assert.Equal(t, pt.credential, payload.CredentialID)
			assert.Equal(t, hello.PublicKeys.Hash(), payload.CredentialPublicKeyHash)
			assert.Equal(t, int64(4), payload.WrappedKeyEpoch)
			assert.Equal(t, hello.CredentialID, payload.CredentialID)

			env, err := protocolv2.ParseWrappedPrimaryKeyEnvelope(complete.WrappedPrimaryKey)
			require.NoError(t, err)
			assert.True(t, env.IsDevice())

			// The device logs in, gets its wrappers, and unlocks them
			unlocked, err := UnlockKeys(NewDeviceUnlocker(pt.device, testUserID, pt.credential), testUserID, password, complete.WrappedPrimaryKey, complete.WrappedAnchorKey)
			require.NoError(t, err)
			assert.Equal(t, pt.keys.PrimaryKey, unlocked.PrimaryKey)
			fingerprint, err := unlocked.Anchor.Fingerprint()
			require.NoError(t, err)
			assert.Equal(t, pt.fingerprint, fingerprint)
		})
	}

	t.Run("link form", func(t *testing.T) {
		pt := newPairingTest(t)

		join, err := NewPairingJoin(pt.invite.Payload().Link())
		require.NoError(t, err)
		assert.Equal(t, pt.invite.Payload(), join.Payload())
	})
}

func TestPairingTampering(t *testing.T) {
	t.Run("hello", func(t *testing.T) {
		otherDevice, _ := newTestDevice(t)

		mutations := map[string]func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello){
			"device name": func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello) {
				hello.DeviceName = "Attacker's iPhone"
			},
			"credential ID": func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello) {
				id, err := NewDeviceCredentialID()
				require.NoError(t, err)
				hello.CredentialID = id
			},
			"public keys replaced by the server": func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello) {
				hello.PublicKeys = *devicePublicKeys(t, otherDevice)
			},
			"MAC": func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello) {
				hello.MAC = flipByte(t, hello.MAC, 0)
			},
			"public keys replaced by someone who saw the payload": func(t *testing.T, pt *pairingTest, hello *protocolv2.PairingHello) {
				// The MAC is valid, but the signatures are from keys that aren't in the hello
				hello.PublicKeys = *devicePublicKeys(t, otherDevice)
				transcript := pt.invite.transcript(hello)
				hello.MAC = b64(protocolv2.PairingHelloMAC(pt.invite.macKey, &transcript))
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				pt := newPairingTest(t)
				hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
				require.NoError(t, err)

				mutate(t, pt, hello)
				err = pt.invite.AcceptHello(hello)
				require.Error(t, err)

				// The session stays open for the real hello
				assert.Nil(t, pt.invite.Hello())
			})
		}

		t.Run("hello for another session", func(t *testing.T) {
			pt := newPairingTest(t)
			other := newPairingTest(t)

			hello, err := other.join.Hello(other.device, other.credential, "Test iPhone")
			require.NoError(t, err)
			err = pt.invite.AcceptHello(hello)
			require.ErrorContains(t, err, "MAC")
		})

		t.Run("only one hello is accepted", func(t *testing.T) {
			pt := newPairingTest(t)
			hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
			require.NoError(t, err)

			err = pt.invite.AcceptHello(hello)
			require.NoError(t, err)
			err = pt.invite.AcceptHello(hello)
			require.Error(t, err)
		})
	})

	t.Run("nonce", func(t *testing.T) {
		pt := newPairingTest(t)

		_, err := pt.verifyNonce(t, &PairingNonce{Nonce: b64(randomBytes(t, protocolv2.PairingNonceSize)), NonceMAC: b64(randomBytes(t, protocolv2.PairingMACSize))})
		require.ErrorContains(t, err, "no hello")

		hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
		require.NoError(t, err)

		_, _, err = pt.invite.NewNonce(pt.keys.Anchor)
		require.ErrorContains(t, err, "no hello")

		err = pt.invite.AcceptHello(hello)
		require.NoError(t, err)

		// Only the anchor the payload pins can sign the nonce
		otherAnchor, err := GenerateAnchor()
		require.NoError(t, err)
		_, _, err = pt.invite.NewNonce(otherAnchor)
		require.ErrorContains(t, err, "doesn't match")

		nonce, code, err := pt.invite.NewNonce(pt.keys.Anchor)
		require.NoError(t, err)

		_, _, err = pt.invite.NewNonce(pt.keys.Anchor)
		require.Error(t, err)

		tampered := *nonce
		tampered.Nonce = flipByte(t, nonce.Nonce, 0)
		_, err = pt.verifyNonce(t, &tampered)
		require.ErrorContains(t, err, "MAC")
		tampered = *nonce
		tampered.NonceMAC = flipByte(t, nonce.NonceMAC, 0)
		_, err = pt.verifyNonce(t, &tampered)
		require.ErrorContains(t, err, "MAC")
		tampered = *nonce
		tampered.NonceMAC += "="
		_, err = pt.verifyNonce(t, &tampered)
		require.Error(t, err)
		tampered = *nonce
		tampered.SignatureEs384 = flipByte(t, nonce.SignatureEs384, 0)
		_, err = pt.verifyNonce(t, &tampered)
		require.ErrorContains(t, err, "pinned anchor")
		tampered = *nonce
		tampered.SignatureMldsa87 = flipByte(t, nonce.SignatureMldsa87, 0)
		_, err = pt.verifyNonce(t, &tampered)
		require.ErrorContains(t, err, "pinned anchor")
		tampered = *nonce
		tampered.SignatureMldsa87 = ""
		_, err = pt.verifyNonce(t, &tampered)
		require.ErrorContains(t, err, "signature")

		// Anchor public keys that don't match the pinned fingerprint are rejected, even with valid signatures from that anchor
		otherES384, otherMLDSA87 := anchorWire(t, otherAnchor)
		_, err = pt.join.VerifyNonce(nonce, otherES384, otherMLDSA87)
		require.ErrorContains(t, err, "don't match")
		_, err = pt.join.VerifyNonce(nonce, "", "")
		require.ErrorContains(t, err, "anchor public key")

		got, err := pt.verifyNonce(t, nonce)
		require.NoError(t, err)
		assert.Equal(t, code, got)
	})

	t.Run("relay that knows the payload secret", func(t *testing.T) {
		pt := newPairingTest(t)

		// The device sends its hello, which the relay keeps
		_, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
		require.NoError(t, err)

		// The relay learned the secret from the payload, so it answers the existing client with a hello for its own device keys
		attacker, err := NewPairingJoin(pt.invite.Payload().String())
		require.NoError(t, err)
		attackerDevice, attackerCredential := newTestDevice(t)
		attackerHello, err := attacker.Hello(attackerDevice, attackerCredential, "Test iPhone")
		require.NoError(t, err)
		err = pt.invite.AcceptHello(relay(t, attackerHello))
		require.NoError(t, err)

		// The existing client signs a nonce for the relay's hello
		nonce, inviteCode, err := pt.invite.NewNonce(pt.keys.Anchor)
		require.NoError(t, err)

		// Passing that nonce on fails on the device, since the signature covers another hello
		_, err = pt.verifyNonce(t, nonce)
		require.Error(t, err)

		// With the secret, the relay can MAC any nonce it picks for the device's hello, but can't sign it
		// Without a signature check, trying nonces until the device's code matches inviteCode would take about a million MACs
		forged := *nonce
		forged.Nonce = b64(randomBytes(t, protocolv2.PairingNonceSize))
		macKey, err := pt.invite.Payload().MACKey()
		require.NoError(t, err)
		deviceHelloMAC := pt.join.hello.MAC
		forged.NonceMAC = b64(protocolv2.PairingNonceMAC(macKey, &protocolv2.PairingNoncePayload{
			HelloMAC: deviceHelloMAC,
			Nonce:    forged.Nonce,
			V:        protocolv2.PairingVersion,
		}))
		_, err = pt.verifyNonce(t, &forged)
		require.ErrorContains(t, err, "pinned anchor")
		assert.False(t, pt.join.NonceVerified())
		assert.NotEmpty(t, inviteCode)
	})

	t.Run("code changes with the nonce", func(t *testing.T) {
		pt := newPairingTest(t)
		hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
		require.NoError(t, err)

		codes := map[string]struct{}{}
		for range 10 {
			payload := protocolv2.PairingNoncePayload{
				HelloMAC: hello.MAC,
				Nonce:    b64(randomBytes(t, protocolv2.PairingNonceSize)),
				V:        protocolv2.PairingVersion,
			}
			codes[protocolv2.PairingCode(pt.join.macKey, &payload)] = struct{}{}
		}
		assert.Greater(t, len(codes), 1)
	})

	t.Run("complete before the codes are shown", func(t *testing.T) {
		pt := newPairingTest(t)
		hello, err := pt.join.Hello(pt.device, pt.credential, "Test iPhone")
		require.NoError(t, err)
		err = pt.invite.AcceptHello(hello)
		require.NoError(t, err)

		_, err = pt.invite.Complete(pt.keys, "", "", testArgon2idCost, 1, time.Now())
		require.Error(t, err)
	})
}

func TestPairingInputs(t *testing.T) {
	anchor, err := GenerateAnchor()
	require.NoError(t, err)
	fingerprint, err := anchor.Fingerprint()
	require.NoError(t, err)
	sessionID := b64(randomBytes(t, protocolv2.PairingSessionIDSize))

	t.Run("invalid invites", func(t *testing.T) {
		tests := map[string][4]string{
			"http on a public host": {"http://revaulter.example", testUserID, sessionID, fingerprint},
			"server with a query":   {testPairingServer + "/?a=b", testUserID, sessionID, fingerprint},
			"short session ID":      {testPairingServer, testUserID, b64(randomBytes(t, 8)), fingerprint},
			"invalid fingerprint":   {testPairingServer, testUserID, sessionID, "ABCDEF"},
			"user ID with newline":  {testPairingServer, "user\n1", sessionID, fingerprint},
		}
		for name, args := range tests {
			t.Run(name, func(t *testing.T) {
				_, err := NewPairingInvite(args[0], args[1], args[2], args[3])
				require.Error(t, err)
			})
		}

		_, err := NewPairingInvite("http://127.0.0.1:8080", testUserID, sessionID, fingerprint)
		require.NoError(t, err)
	})

	t.Run("invalid payloads", func(t *testing.T) {
		for _, payload := range []string{"", "revaulter-pair:", "revaulter-pair:!!!", "https://revaulter.example"} {
			_, err := NewPairingJoin(payload)
			require.Error(t, err, payload)
		}
	})

	t.Run("invalid hellos", func(t *testing.T) {
		invite, err := NewPairingInvite(testPairingServer, testUserID, sessionID, fingerprint)
		require.NoError(t, err)
		device, credentialID := newTestDevice(t)

		tests := map[string][2]string{
			"empty device name":             {credentialID, ""},
			"device name with a newline":    {credentialID, "Test\niPhone"},
			"credential ID of a wrong size": {b64(randomBytes(t, 8)), "Test iPhone"},
		}
		for name, args := range tests {
			t.Run(name, func(t *testing.T) {
				join, err := NewPairingJoin(invite.Payload().String())
				require.NoError(t, err)

				_, err = join.Hello(device, args[0], args[1])
				require.Error(t, err)
			})
		}
	})
}
