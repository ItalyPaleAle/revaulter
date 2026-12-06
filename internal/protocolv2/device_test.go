package protocolv2

import (
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
)

// testDevice holds the four private keys of a device credential
type testDevice struct {
	signEs384   *ecdsa.PrivateKey
	kaP384      *ecdh.PrivateKey
	signMldsa87 *mldsa.PrivateKey
	kem         *mlkem.DecapsulationKey1024
	public      DevicePublicKeys
}

func newTestDevice(t testing.TB) *testDevice {
	t.Helper()

	signEs384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	kaP384, err := ecdh.P384().GenerateKey(rand.Reader)
	require.NoError(t, err)
	signMldsa87, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	kem, err := mlkem.GenerateKey1024()
	require.NoError(t, err)

	signEs384Bytes, err := signEs384.PublicKey.Bytes()
	require.NoError(t, err)

	return &testDevice{
		signEs384:   signEs384,
		kaP384:      kaP384,
		signMldsa87: signMldsa87,
		kem:         kem,
		public: DevicePublicKeys{
			SignEs384:    base64.RawURLEncoding.EncodeToString(signEs384Bytes),
			KaP384:       base64.RawURLEncoding.EncodeToString(kaP384.PublicKey().Bytes()),
			SignMldsa87:  base64.RawURLEncoding.EncodeToString(signMldsa87.PublicKey().Bytes()),
			KemMlkem1024: base64.RawURLEncoding.EncodeToString(kem.EncapsulationKey().Bytes()),
		},
	}
}

// sign returns the raw r||s ES384 signature and the ML-DSA-87 signature of msg, in the formats CryptoKit produces
func (d *testDevice) sign(t *testing.T, msg []byte) (sigEs384 []byte, sigMldsa87 []byte) {
	t.Helper()

	digest := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, d.signEs384, digest[:])
	require.NoError(t, err)
	sigEs384 = make([]byte, ES384SignatureSize)
	r.FillBytes(sigEs384[:ES384SignatureSize/2])
	s.FillBytes(sigEs384[ES384SignatureSize/2:])

	sigMldsa87, err = d.signMldsa87.Sign(rand.Reader, msg, nil)
	require.NoError(t, err)

	return sigEs384, sigMldsa87
}

func (d *testDevice) parsed(t *testing.T) *ParsedDevicePublicKeys {
	t.Helper()

	keys, err := d.public.Parse()
	require.NoError(t, err)

	return keys
}

func testDeviceLoginPayload() *DeviceLoginPayload {
	return &DeviceLoginPayload{
		Challenge:    base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		CredentialID: base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		UserID:       "user-123",
		V:            DeviceLoginVersion,
	}
}

func TestDevicePublicKeysParse(t *testing.T) {
	d := newTestDevice(t)

	t.Run("accepts valid keys", func(t *testing.T) {
		keys, err := d.public.Parse()
		require.NoError(t, err)
		require.True(t, keys.SignEs384.Equal(&d.signEs384.PublicKey))
		require.True(t, keys.KaP384.Equal(d.kaP384.PublicKey()))
		require.True(t, keys.SignMldsa87.Equal(d.signMldsa87.PublicKey()))
		require.Equal(t, d.kem.EncapsulationKey().Bytes(), keys.KemMlkem1024.Bytes())
	})

	notOnCurve := make([]byte, P384PublicKeySize)
	notOnCurve[0] = 0x04
	notOnCurve[1] = 0x01

	compressed := make([]byte, P384PublicKeySize)
	compressed[0] = 0x02

	tests := []struct {
		name   string
		mutate func(k *DevicePublicKeys)
		errMsg string
	}{
		{"empty signEs384", func(k *DevicePublicKeys) { k.SignEs384 = "" }, "signEs384 is empty"},
		{"signEs384 not base64url", func(k *DevicePublicKeys) { k.SignEs384 = "not base64!" }, "signEs384 is not valid base64url"},
		{"signEs384 wrong size", func(k *DevicePublicKeys) { k.SignEs384 = base64.RawURLEncoding.EncodeToString(make([]byte, 65)) }, "signEs384 must be 97 bytes"},
		{"signEs384 not on the curve", func(k *DevicePublicKeys) { k.SignEs384 = base64.RawURLEncoding.EncodeToString(notOnCurve) }, "signEs384 is not a valid P-384 public key"},
		{"kaP384 not uncompressed", func(k *DevicePublicKeys) { k.KaP384 = base64.RawURLEncoding.EncodeToString(compressed) }, "kaP384 is not a valid P-384 public key"},
		{"same key for signing and key agreement", func(k *DevicePublicKeys) { k.KaP384 = k.SignEs384 }, "must be different keys"},
		{"signMldsa87 wrong size", func(k *DevicePublicKeys) {
			k.SignMldsa87 = base64.RawURLEncoding.EncodeToString(make([]byte, 1952))
		}, "signMldsa87 must be 2592 bytes"},
		{"kemMlkem1024 wrong size", func(k *DevicePublicKeys) { k.KemMlkem1024 = base64.RawURLEncoding.EncodeToString(make([]byte, 1184)) }, "kemMlkem1024 must be 1568 bytes"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			k := d.public
			tc.mutate(&k)
			_, err := k.Parse()
			require.Error(t, err)
			require.ErrorContains(t, err, tc.errMsg)
		})
	}
}

func TestDevicePublicKeysHash(t *testing.T) {
	d := newTestDevice(t)
	base := d.public.Hash()

	// The hash is stable for the same keys
	require.Equal(t, base, d.public.Hash())

	// Changing any one key changes the hash
	other := newTestDevice(t)
	mutations := map[string]func(k *DevicePublicKeys){
		"signEs384":    func(k *DevicePublicKeys) { k.SignEs384 = other.public.SignEs384 },
		"kaP384":       func(k *DevicePublicKeys) { k.KaP384 = other.public.KaP384 },
		"signMldsa87":  func(k *DevicePublicKeys) { k.SignMldsa87 = other.public.SignMldsa87 },
		"kemMlkem1024": func(k *DevicePublicKeys) { k.KemMlkem1024 = other.public.KemMlkem1024 },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			k := d.public
			mutate(&k)
			require.NotEqual(t, base, k.Hash())
		})
	}

	// Swapping the two P-384 keys must not produce the same hash
	swapped := d.public
	swapped.SignEs384, swapped.KaP384 = swapped.KaP384, swapped.SignEs384
	require.NotEqual(t, base, swapped.Hash())
}

func TestVerifyDeviceLogin(t *testing.T) {
	d := newTestDevice(t)
	keys := d.parsed(t)
	payload := testDeviceLoginPayload()
	sigEs384, sigMldsa87 := d.sign(t, CanonicalDeviceLoginMessage(payload))

	t.Run("accepts both signatures", func(t *testing.T) {
		err := VerifyDeviceLogin(keys, payload, sigEs384, sigMldsa87)
		require.NoError(t, err)
	})

	t.Run("rejects a wrong ES384 signature", func(t *testing.T) {
		bad := append([]byte(nil), sigEs384...)
		bad[10] ^= 0x01
		err := VerifyDeviceLogin(keys, payload, bad, sigMldsa87)
		require.Error(t, err)
		require.ErrorContains(t, err, "ES384")
		require.NotContains(t, err.Error(), "ML-DSA-87")
	})

	t.Run("rejects a wrong ML-DSA-87 signature", func(t *testing.T) {
		bad := append([]byte(nil), sigMldsa87...)
		bad[10] ^= 0x01
		err := VerifyDeviceLogin(keys, payload, sigEs384, bad)
		require.Error(t, err)
		require.ErrorContains(t, err, "ML-DSA-87")
		require.NotContains(t, err.Error(), "ES384")
	})

	t.Run("rejects a DER-encoded ES384 signature", func(t *testing.T) {
		digest := sha512.Sum384(CanonicalDeviceLoginMessage(payload))
		der, err := ecdsa.SignASN1(rand.Reader, d.signEs384, digest[:])
		require.NoError(t, err)

		err = VerifyDeviceLogin(keys, payload, der, sigMldsa87)
		require.Error(t, err)
		require.ErrorContains(t, err, "wrong length")
	})

	t.Run("rejects signatures over a different challenge", func(t *testing.T) {
		other := *payload
		other.Challenge = base64.RawURLEncoding.EncodeToString([]byte("another challenge of 32 bytes!!!"))
		err := VerifyDeviceLogin(keys, &other, sigEs384, sigMldsa87)
		require.Error(t, err)
		require.ErrorContains(t, err, "ES384")
		require.ErrorContains(t, err, "ML-DSA-87")
	})

	t.Run("rejects another device's keys", func(t *testing.T) {
		err := VerifyDeviceLogin(newTestDevice(t).parsed(t), payload, sigEs384, sigMldsa87)
		require.Error(t, err)
	})

	t.Run("rejects an unknown version", func(t *testing.T) {
		other := *payload
		other.V = 2
		err := VerifyDeviceLogin(keys, &other, sigEs384, sigMldsa87)
		require.Error(t, err)
		require.ErrorContains(t, err, "unsupported device login version")
	})

	t.Run("rejects nil keys", func(t *testing.T) {
		err := VerifyDeviceLogin(nil, payload, sigEs384, sigMldsa87)
		require.Error(t, err)
	})
}

func TestCanonicalDeviceLoginMessage(t *testing.T) {
	msg := string(CanonicalDeviceLoginMessage(testDeviceLoginPayload()))
	require.True(t, strings.HasPrefix(msg, DeviceLoginPrefix))
	require.True(t, strings.HasSuffix(msg, "\nuserId=user-123\nv=1"))
}

func TestDeviceUnlockInfo(t *testing.T) {
	base := DeviceUnlockInfo("user-123", "cred-1")
	require.True(t, strings.HasPrefix(base, DeviceUnlockInfoPrefix))

	// Every input is bound into the info string
	require.NotEqual(t, base, DeviceUnlockInfo("user-456", "cred-1"))
	require.NotEqual(t, base, DeviceUnlockInfo("user-123", "cred-2"))
}

func TestDeviceUnlockKey(t *testing.T) {
	d := newTestDevice(t)
	pub, err := d.parsed(t).UnlockKey()
	require.NoError(t, err)

	// A wrapper encapsulated to the unlock key opens with the device's two separate keys
	priv, err := mlkem1024p384.NewPrivateKeyFromKeys(d.kem, d.kaP384)
	require.NoError(t, err)
	require.Equal(t, priv.PublicKey().Bytes(), pub.Bytes())

	ss, ct, err := pub.Encapsulate()
	require.NoError(t, err)
	got, err := priv.Decapsulate(ct)
	require.NoError(t, err)
	require.Equal(t, ss, got)
}

func TestVerifyDeviceReauth(t *testing.T) {
	d := newTestDevice(t)
	keys := d.parsed(t)
	payload := &DeviceReauthPayload{
		Action:       "update-wrapped-key",
		Challenge:    base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef")),
		CredentialID: base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef")),
		UserID:       "user-123",
		V:            DeviceReauthVersion,
	}
	sigEs384, sigMldsa87 := d.sign(t, CanonicalDeviceReauthMessage(payload))

	t.Run("accepts both signatures", func(t *testing.T) {
		err := VerifyDeviceReauth(keys, payload, sigEs384, sigMldsa87)
		require.NoError(t, err)
	})

	t.Run("rejects signatures for another action", func(t *testing.T) {
		other := *payload
		other.Action = "delete-credential"
		err := VerifyDeviceReauth(keys, &other, sigEs384, sigMldsa87)
		require.Error(t, err)
	})

	t.Run("rejects a login signature", func(t *testing.T) {
		loginEs384, loginMldsa87 := d.sign(t, CanonicalDeviceLoginMessage(&DeviceLoginPayload{
			Challenge:    payload.Challenge,
			CredentialID: payload.CredentialID,
			UserID:       payload.UserID,
			V:            DeviceLoginVersion,
		}))
		err := VerifyDeviceReauth(keys, payload, loginEs384, loginMldsa87)
		require.Error(t, err)
	})

	t.Run("rejects an unknown version", func(t *testing.T) {
		other := *payload
		other.V = 2
		err := VerifyDeviceReauth(keys, &other, sigEs384, sigMldsa87)
		require.ErrorContains(t, err, "unsupported device reauth version")
	})
}

func TestDecodeBase64FieldIsStrict(t *testing.T) {
	canonical := base64.RawURLEncoding.EncodeToString(make([]byte, DeviceCredentialIDSize))
	require.Equal(t, "AAAAAAAAAAAAAAAAAAAAAA", canonical)

	_, err := decodeBase64Field("credentialId", canonical, DeviceCredentialIDSize)
	require.NoError(t, err)

	// The last character's 4 unused bits must be zero, since the default decoder ignores them
	_, err = decodeBase64Field("credentialId", "AAAAAAAAAAAAAAAAAAAAAB", DeviceCredentialIDSize)
	require.Error(t, err)

	// Padding is not allowed either
	_, err = decodeBase64Field("credentialId", canonical+"==", DeviceCredentialIDSize)
	require.Error(t, err)
}

func TestIsValidCredentialType(t *testing.T) {
	require.True(t, IsValidCredentialType(CredentialTypePasskey))
	require.True(t, IsValidCredentialType(CredentialTypeDevice))
	require.False(t, IsValidCredentialType(""))
	require.False(t, IsValidCredentialType("Passkey"))
}
