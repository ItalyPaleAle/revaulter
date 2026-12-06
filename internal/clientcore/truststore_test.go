package clientcore

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func newTestAnchorPubkeys(t *testing.T) (*ecdsa.PublicKey, string, []byte, string) {
	t.Helper()

	priv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	jwk, err := protocolv2.ECP384PublicJWKFromECDSA(&priv.PublicKey)
	require.NoError(t, err)
	jwkBody := jwk.CanonicalBody()

	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	mlPubBytes := mlPriv.PublicKey().Bytes()
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPubBytes)

	return &priv.PublicKey, jwkBody, mlPubBytes, mlPubB64
}

func TestTrustStorePinAndReload(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)
	require.Empty(t, ts.Entries)

	es384Pub, es384Raw, mlPubBytes, mlPubB64 := newTestAnchorPubkeys(t)

	// First contact — accept
	pinned, err := ts.CheckOrPinAnchor("https://example.test", "user-1", es384Pub, es384Raw, mlPubB64, mlPubBytes,
		func(_, _, fp string) (bool, error) {
			require.NotEmpty(t, fp)
			return true, nil
		})
	require.NoError(t, err)
	require.True(t, pinned)

	err = SaveTrustStore(nil, path, ts)
	require.NoError(t, err)

	// Reload — subsequent match must not re-prompt
	ts2, err := LoadTrustStore(path)
	require.NoError(t, err)
	prompted := false
	pinned, err = ts2.CheckOrPinAnchor("https://example.test", "user-1", es384Pub, es384Raw, mlPubB64, mlPubBytes,
		func(_, _, _ string) (bool, error) {
			prompted = true
			return false, nil
		})
	require.NoError(t, err)
	require.False(t, pinned)
	require.False(t, prompted, "confirm must not be invoked for a matching pin")
}

func TestTrustStoreRejectsMismatch(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	es384PubA, es384RawA, mlPubBytesA, mlPubB64A := newTestAnchorPubkeys(t)
	es384PubB, es384RawB, mlPubBytesB, mlPubB64B := newTestAnchorPubkeys(t)

	_, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.NoError(t, err)
	err = SaveTrustStore(nil, path, ts)
	require.NoError(t, err)

	// Mismatch in ML-DSA-87 half must be caught
	ts2, err := LoadTrustStore(path)
	require.NoError(t, err)
	_, err = ts2.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64B, mlPubBytesB,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.Error(t, err)

	// Mismatch in ES384 half must also be caught
	ts3, err := LoadTrustStore(path)
	require.NoError(t, err)
	_, err = ts3.CheckOrPinAnchor("https://example.test", "user-1", es384PubB, es384RawB, mlPubB64A, mlPubBytesA,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.Error(t, err)
}

func TestTrustStoreAnchorMismatchRefusesSilentRepin(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	es384PubA, es384RawA, mlPubBytesA, mlPubB64A := newTestAnchorPubkeys(t)
	es384PubB, es384RawB, mlPubBytesB, mlPubB64B := newTestAnchorPubkeys(t)

	// Pin anchor A for user-1
	_, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.NoError(t, err)
	err = SaveTrustStore(nil, path, ts)
	require.NoError(t, err)

	// Server now presents anchor B — even if a confirm handler would say "yes", the trust store must refuse rather than silently re-pin
	ts2, err := LoadTrustStore(path)
	require.NoError(t, err)
	_, err = ts2.CheckOrPinAnchor("https://example.test", "user-1", es384PubB, es384RawB, mlPubB64B, mlPubBytesB,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.Error(t, err)
	require.ErrorContains(t, err, "fingerprint mismatch")
	require.ErrorContains(t, err, path)

	// Disk state must still contain the ORIGINAL pin, not the presented one
	ts3, err := LoadTrustStore(path)
	require.NoError(t, err)
	entry, ok := ts3.Entries[TrustStoreKey("https://example.test", "user-1")]
	require.True(t, ok)
	require.Equal(t, mlPubB64A, entry.AnchorMldsa87PublicKey, "pin must not have been silently rewritten")
}

func TestTrustStoreDistinctPinsPerUserID(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	es384PubA, es384RawA, mlPubBytesA, mlPubB64A := newTestAnchorPubkeys(t)
	es384PubB, es384RawB, mlPubBytesB, mlPubB64B := newTestAnchorPubkeys(t)

	// Different userIds on the same server must get independent pins
	pinned, err := ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.NoError(t, err)
	require.True(t, pinned)

	pinned, err = ts.CheckOrPinAnchor("https://example.test", "user-2", es384PubB, es384RawB, mlPubB64B, mlPubBytesB,
		func(_, _, _ string) (bool, error) { return true, nil })
	require.NoError(t, err)
	require.True(t, pinned, "a second user on the same server must pin separately, not match user-1's pin")

	require.Len(t, ts.Entries, 2)

	// Each user must see its own anchor when re-checked
	_, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA, nil)
	require.NoError(t, err)
	_, err = ts.CheckOrPinAnchor("https://example.test", "user-2", es384PubB, es384RawB, mlPubB64B, mlPubBytesB, nil)
	require.NoError(t, err)
}

func TestTrustStoreFailsClosedOnNoConfirm(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	es384Pub, es384Raw, mlPubBytes, mlPubB64 := newTestAnchorPubkeys(t)

	_, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384Pub, es384Raw, mlPubB64, mlPubBytes, nil)
	require.Error(t, err, "first contact with nil confirmer must refuse")
}

func signTestBundle(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, payload *protocolv2.PubkeyBundlePayload) (sigEsB64, sigMlB64 string) {
	t.Helper()

	return signTestBundleMessage(t, esPriv, mlPriv, protocolv2.CanonicalPubkeyBundleMessage(payload))
}

func signTestBundleMessage(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, msg []byte) (sigEsB64, sigMlB64 string) {
	t.Helper()

	digest := sha512.Sum384(msg)
	r, s, err := ecdsa.Sign(rand.Reader, esPriv, digest[:])
	require.NoError(t, err)
	sig := make([]byte, protocolv2.ES384SignatureSize)
	const half = protocolv2.ES384SignatureSize / 2
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	copy(sig[half-len(rBytes):half], rBytes)
	copy(sig[protocolv2.ES384SignatureSize-len(sBytes):], sBytes)

	mlSig, err := mlPriv.Sign(rand.Reader, msg, nil)
	require.NoError(t, err)

	return base64.RawURLEncoding.EncodeToString(sig), base64.RawURLEncoding.EncodeToString(mlSig)
}

func TestVerifyAndPinAnchorBundleVersions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")
	acceptAll := func(_, _, _ string) (bool, error) {
		return true, nil
	}

	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	t.Run("verifies and pins a v3 bundle", func(t *testing.T) {
		ts, rErr := LoadTrustStore(path)
		require.NoError(t, rErr)
		pinned, rErr := VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1)), ts, acceptAll)
		require.NoError(t, rErr)
		require.True(t, pinned)
	})

	t.Run("bundle from an older release is refused", func(t *testing.T) {
		for _, version := range []int64{0, 1, 2} {
			resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))
			resp.PubkeyBundleVersion = version
			ts, rErr := LoadTrustStore(path)
			require.NoError(t, rErr)
			_, rErr = VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
			require.ErrorContains(t, rErr, "older Revaulter release")
			require.Empty(t, ts.Entries)
		}
	})

	t.Run("bundle from a newer release is refused", func(t *testing.T) {
		resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))
		resp.PubkeyBundleVersion = protocolv2.PubkeyBundleVersion + 1
		ts, rErr := LoadTrustStore(path)
		require.NoError(t, rErr)
		_, rErr = VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
		require.ErrorContains(t, rErr, "upgrade the client")
	})

	t.Run("unsupported requestEncAlg is refused", func(t *testing.T) {
		resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))
		resp.RequestEncAlg = "xwing+a256gcm"
		ts, rErr := LoadTrustStore(path)
		require.NoError(t, rErr)
		_, rErr = VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
		require.ErrorContains(t, rErr, "unsupported requestEncAlg")
	})

	t.Run("request key that isn't the signed one is refused", func(t *testing.T) {
		resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))
		resp.RequestEncPubkey = testRequestEncPubkey(t, 2)
		ts, rErr := LoadTrustStore(path)
		require.NoError(t, rErr)
		_, rErr = VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
		require.ErrorContains(t, rErr, "signature verification failed")
	})
}

func TestTrustStorePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deep", "trust.json")

	ts := &TrustStore{Entries: map[string]TrustStoreEntry{}}
	err := SaveTrustStore(nil, path, ts)
	require.NoError(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "trust store must be 0600")

	info, err = os.Stat(filepath.Dir(path))
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "trust store dir must be 0700")

	loaded, err := LoadTrustStore(path)
	require.NoError(t, err)
	require.Equal(t, path, loaded.Path)

	t.Run("tightens an existing directory", func(t *testing.T) {
		existing := filepath.Join(t.TempDir(), "existing")
		err := os.Mkdir(existing, 0o700)
		require.NoError(t, err)
		err = os.Chmod(existing, 0o755)
		require.NoError(t, err)

		err = SaveTrustStore(nil, filepath.Join(existing, "trust.json"), ts)
		require.NoError(t, err)

		info, err := os.Stat(existing)
		require.NoError(t, err)
		require.Equal(t, os.FileMode(0o700), info.Mode().Perm(), "trust store dir must be 0700")
	})
}

func TestNormalizeAnchorFingerprint(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	t.Run("accepts lowercase hex", func(t *testing.T) {
		got, err := NormalizeAnchorFingerprint(fp)
		require.NoError(t, err)
		require.Equal(t, fp, got)
	})

	t.Run("accepts the grouped display format", func(t *testing.T) {
		got, err := NormalizeAnchorFingerprint(FormatFingerprint(fp, 2))
		require.NoError(t, err)
		require.Equal(t, fp, got)
	})

	t.Run("accepts colon-separated uppercase hex", func(t *testing.T) {
		var parts []string
		for i := 0; i < len(fp); i += 2 {
			parts = append(parts, strings.ToUpper(fp[i:i+2]))
		}
		got, err := NormalizeAnchorFingerprint(strings.Join(parts, ":"))
		require.NoError(t, err)
		require.Equal(t, fp, got)
	})

	t.Run("rejects a fingerprint that is too short", func(t *testing.T) {
		_, err := NormalizeAnchorFingerprint(fp[:62])
		require.ErrorContains(t, err, "must have 64 hexadecimal characters")
	})

	t.Run("rejects non-hex characters", func(t *testing.T) {
		_, err := NormalizeAnchorFingerprint("g" + fp[1:])
		require.ErrorContains(t, err, "invalid character")
	})
}

func TestTrustStorePinFingerprint(t *testing.T) {
	const (
		fpA = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		fpB = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
	)
	key := TrustStoreKey("https://example.test", "user-1")

	ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	require.NoError(t, err)

	// A new pin records the fingerprint only
	changed, err := ts.PinFingerprint("https://example.test", "user-1", strings.ToUpper(fpA), false)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, fpA, ts.Entries[key].Fingerprint)
	require.Empty(t, ts.Entries[key].AnchorEs384PublicKey)
	require.Empty(t, ts.Entries[key].AnchorMldsa87PublicKey)

	// Pinning the same fingerprint again changes nothing
	changed, err = ts.PinFingerprint("https://example.test", "user-1", FormatFingerprint(fpA, 0), false)
	require.NoError(t, err)
	require.False(t, changed)

	// A different fingerprint is refused without replace
	_, err = ts.PinFingerprint("https://example.test", "user-1", fpB, false)
	require.ErrorIs(t, err, ErrDifferentAnchorPinned)
	require.Equal(t, fpA, ts.Entries[key].Fingerprint)

	// With replace, the pin is replaced
	changed, err = ts.PinFingerprint("https://example.test", "user-1", fpB, true)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, fpB, ts.Entries[key].Fingerprint)

	// An invalid fingerprint is refused
	_, err = ts.PinFingerprint("https://example.test", "user-2", "not-a-fingerprint", false)
	require.Error(t, err)
	require.NotContains(t, ts.Entries, TrustStoreKey("https://example.test", "user-2"))
}

func TestCheckOrPinAnchorCompletesFingerprintPin(t *testing.T) {
	es384PubA, es384RawA, mlPubBytesA, mlPubB64A := newTestAnchorPubkeys(t)
	es384PubB, es384RawB, mlPubBytesB, mlPubB64B := newTestAnchorPubkeys(t)
	fpA, err := protocolv2.AnchorFingerprint(es384PubA, mlPubBytesA)
	require.NoError(t, err)

	neverConfirm := func(_, _, _ string) (bool, error) {
		return false, errors.New("confirm must not be invoked when a fingerprint is pinned")
	}

	t.Run("matching anchor records the public keys", func(t *testing.T) {
		ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
		require.NoError(t, err)
		_, err = ts.PinFingerprint("https://example.test", "user-1", fpA, false)
		require.NoError(t, err)

		changed, err := ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA, neverConfirm)
		require.NoError(t, err)
		require.True(t, changed)

		entry := ts.Entries[TrustStoreKey("https://example.test", "user-1")]
		require.Equal(t, es384RawA, entry.AnchorEs384PublicKey)
		require.Equal(t, mlPubB64A, entry.AnchorMldsa87PublicKey)

		// Once the keys are recorded, a matching anchor changes nothing
		changed, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubA, es384RawA, mlPubB64A, mlPubBytesA, neverConfirm)
		require.NoError(t, err)
		require.False(t, changed)
	})

	t.Run("different anchor is refused", func(t *testing.T) {
		ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
		require.NoError(t, err)
		_, err = ts.PinFingerprint("https://example.test", "user-1", fpA, false)
		require.NoError(t, err)

		_, err = ts.CheckOrPinAnchor("https://example.test", "user-1", es384PubB, es384RawB, mlPubB64B, mlPubBytesB, neverConfirm)
		require.ErrorContains(t, err, "fingerprint mismatch")

		entry := ts.Entries[TrustStoreKey("https://example.test", "user-1")]
		require.Empty(t, entry.AnchorEs384PublicKey, "a refused anchor must not be recorded")
	})
}

func testRequestEncPubkey(t *testing.T, b byte) string {
	t.Helper()

	priv, err := mlkem1024p384.NewPrivateKey(bytes.Repeat([]byte{b}, mlkem1024p384.SeedSize))
	require.NoError(t, err)
	return base64.RawURLEncoding.EncodeToString(priv.PublicKey().Bytes())
}

// invalidRequestEncPubkeys returns malformed or invalid base64url MLKEM1024-P384 public keys keyed by test case
func invalidRequestEncPubkeys(t *testing.T) map[string]string {
	t.Helper()

	valid := testRequestEncPubkey(t, 1)
	validBytes, err := base64.RawURLEncoding.DecodeString(valid)
	require.NoError(t, err)

	// Unreduced 12-bit ML-KEM-1024 coefficient (0xFFF >= q)
	unreduced := bytes.Clone(validBytes)
	unreduced[0] = 0xFF
	unreduced[1] |= 0x0F

	// P-384 point at infinity
	infinity := bytes.Clone(validBytes)
	clear(infinity[mlkem1024p384.PublicKeySize-mlkem1024p384.P384PointSize:])

	// Off-curve P-384 point (y set to 0)
	offCurve := bytes.Clone(validBytes)
	clear(offCurve[mlkem1024p384.PublicKeySize-48:])

	// Compressed P-384 point
	compressed := bytes.Clone(validBytes)
	compressed[mlkem1024p384.PublicKeySize-mlkem1024p384.P384PointSize] = 0x02

	return map[string]string{
		"empty":                  "",
		"wrong length":           base64.RawURLEncoding.EncodeToString(validBytes[:mlkem1024p384.PublicKeySize-1]),
		"unreduced ML-KEM key":   base64.RawURLEncoding.EncodeToString(unreduced),
		"P-384 infinity":         base64.RawURLEncoding.EncodeToString(infinity),
		"off-curve P-384 key":    base64.RawURLEncoding.EncodeToString(offCurve),
		"compressed P-384 key":   base64.RawURLEncoding.EncodeToString(compressed),
		"line feed":              valid[:100] + "\n" + valid[100:],
		"carriage return":        valid[:100] + "\r" + valid[100:],
		"padding":                base64.URLEncoding.EncodeToString(validBytes) + "=",
		"standard alphabet":      base64.RawStdEncoding.EncodeToString(validBytes) + "+/",
		"non-zero trailing bits": "AB",
	}
}

func TestParseRequestEncPubkey(t *testing.T) {
	t.Run("valid", func(t *testing.T) {
		valid := testRequestEncPubkey(t, 1)
		pub, err := ParseRequestEncPubkey(valid)
		require.NoError(t, err)
		require.Equal(t, valid, base64.RawURLEncoding.EncodeToString(pub.Bytes()))
	})

	for name, key := range invalidRequestEncPubkeys(t) {
		t.Run(name, func(t *testing.T) {
			_, err := ParseRequestEncPubkey(key)
			require.Error(t, err)
		})
	}
}

func TestVerifyAndPinAnchorRefusesInvalidRequestKeys(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	acceptAll := func(_, _, _ string) (bool, error) { return true, nil }

	for name, key := range invalidRequestEncPubkeys(t) {
		t.Run(name, func(t *testing.T) {
			// Sign the invalid key with a valid anchor so signature verification alone would pass
			resp := newSignedTestBundle(t, esPriv, mlPriv, key)
			ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
			require.NoError(t, err)

			changed, err := VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
			require.ErrorContains(t, err, "request public key")
			require.False(t, changed)
			require.Empty(t, ts.Entries, "nothing must be pinned for a key requests can't be encrypted to")
		})
	}
}

func newSignedTestBundle(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, requestEncB64 string) *PubkeyResponse {
	t.Helper()

	jwk, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(t, err)
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPriv.PublicKey().Bytes())

	sigEs, sigMl := signTestBundle(t, esPriv, mlPriv, &protocolv2.PubkeyBundlePayload{
		UserID:                 "user-1",
		RequestEncAlg:          protocolv2.TransportAlg,
		RequestEncPubkey:       requestEncB64,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: mlPubB64,
		V:                      protocolv2.PubkeyBundleVersion,
	})

	return &PubkeyResponse{
		UserID:                       "user-1",
		RequestEncAlg:                protocolv2.TransportAlg,
		RequestEncPubkey:             requestEncB64,
		AnchorEs384PublicKey:         jwk.CanonicalBody(),
		AnchorMldsa87PublicKey:       mlPubB64,
		PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion,
		PubkeyBundleSignatureEs384:   sigEs,
		PubkeyBundleSignatureMldsa87: sigMl,
	}
}

func TestVerifyAndPinAnchorRequestKeys(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))
	key := TrustStoreKey("https://example.test", "user-1")
	acceptAll := func(_, _, _ string) (bool, error) { return true, nil }

	ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	require.NoError(t, err)

	// First contact records the request key along with the anchor
	changed, err := VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
	require.NoError(t, err)
	require.True(t, changed)
	recorded := ts.Entries[key].RequestKeyHash
	require.NotEmpty(t, recorded)

	// The same bundle changes nothing
	changed, err = VerifyAndPinAnchor("https://example.test", resp, ts, nil)
	require.NoError(t, err)
	require.False(t, changed)

	// A different request key signed by the pinned anchor is refused
	otherKey := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 2))
	_, err = VerifyAndPinAnchor("https://example.test", otherKey, ts, nil)
	require.ErrorContains(t, err, "request public key")
	require.Equal(t, recorded, ts.Entries[key].RequestKeyHash)

	// A pin saved by an older version, without the request key, gets it recorded
	entry := ts.Entries[key]
	entry.RequestKeyHash = ""
	ts.Entries[key] = entry
	changed, err = VerifyAndPinAnchor("https://example.test", resp, ts, nil)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, recorded, ts.Entries[key].RequestKeyHash)
}

func TestVerifyAndPinAnchorKeepsPinsFromEarlierReleases(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	resp := newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1))

	es384Pub, mlPubBytes, err := ParseAnchorPubkeysFromWire(resp.AnchorEs384PublicKey, resp.AnchorMldsa87PublicKey)
	require.NoError(t, err)
	fp, err := protocolv2.AnchorFingerprint(es384Pub, mlPubBytes)
	require.NoError(t, err)

	// Releases before v3 recorded the hash of the P-256 and ML-KEM-768 request keys in requestKeysHash
	path := filepath.Join(t.TempDir(), "trust.json")
	stored, err := json.Marshal(map[string]any{
		"entries": map[string]any{
			TrustStoreKey("https://example.test", "user-1"): map[string]any{
				"anchorEs384PublicKey":   resp.AnchorEs384PublicKey,
				"anchorMldsa87PublicKey": resp.AnchorMldsa87PublicKey,
				"fingerprint":            fp,
				"requestKeysHash":        "0f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a69788796a5b4c3d2e1f0",
				"firstSeen":              "2026-01-01T00:00:00Z",
			},
		},
	})
	require.NoError(t, err)
	err = os.WriteFile(path, stored, 0o600)
	require.NoError(t, err)

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	// The anchor pin still applies, and the new request key is recorded without asking
	changed, err := VerifyAndPinAnchor("https://example.test", resp, ts, nil)
	require.NoError(t, err)
	require.True(t, changed)
	require.NotEmpty(t, ts.Entries[TrustStoreKey("https://example.test", "user-1")].RequestKeyHash)

	// Another anchor is still refused
	otherEsPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	_, err = VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, otherEsPriv, mlPriv, testRequestEncPubkey(t, 1)), ts, nil)
	require.ErrorContains(t, err, "fingerprint mismatch")
}

func TestVerifyAndPinAnchorWithFingerprintPin(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	fp, err := protocolv2.AnchorFingerprint(&esPriv.PublicKey, mlPriv.PublicKey().Bytes())
	require.NoError(t, err)

	t.Run("bundle signed by the pinned anchor completes the pin", func(t *testing.T) {
		ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
		require.NoError(t, err)
		_, err = ts.PinFingerprint("https://example.test", "user-1", fp, false)
		require.NoError(t, err)

		changed, err := VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, esPriv, mlPriv, testRequestEncPubkey(t, 1)), ts, nil)
		require.NoError(t, err)
		require.True(t, changed)

		entry := ts.Entries[TrustStoreKey("https://example.test", "user-1")]
		require.NotEmpty(t, entry.AnchorEs384PublicKey)
		require.NotEmpty(t, entry.AnchorMldsa87PublicKey)
		require.NotEmpty(t, entry.RequestKeyHash)
	})

	t.Run("bundle signed by another anchor is refused", func(t *testing.T) {
		otherEsPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		require.NoError(t, err)
		otherMlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
		require.NoError(t, err)

		ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
		require.NoError(t, err)
		_, err = ts.PinFingerprint("https://example.test", "user-1", fp, false)
		require.NoError(t, err)

		_, err = VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, otherEsPriv, otherMlPriv, testRequestEncPubkey(t, 1)), ts, nil)
		require.ErrorContains(t, err, "fingerprint mismatch")
	})
}
