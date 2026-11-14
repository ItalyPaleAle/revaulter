package clientcore

import (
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

	err = SaveTrustStore(path, ts)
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
	require.NoError(t, SaveTrustStore(path, ts))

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
	require.NoError(t, SaveTrustStore(path, ts))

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

// signTestBundle signs a legacy (v1) pubkey-bundle payload with both anchor legs and returns base64url-encoded signatures, mirroring what the browser produces at signup
func signTestBundle(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, payload *protocolv2.PubkeyBundlePayload) (sigEsB64, sigMlB64 string) {
	t.Helper()

	return signTestBundleMessage(t, esPriv, mlPriv, protocolv2.CanonicalPubkeyBundleMessage(payload))
}

// signTestBundleV2 signs a v2 pubkey-bundle payload with both anchor legs and returns base64url-encoded signatures
func signTestBundleV2(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, payload *protocolv2.PubkeyBundlePayloadV2) (sigEsB64, sigMlB64 string) {
	t.Helper()

	return signTestBundleMessage(t, esPriv, mlPriv, protocolv2.CanonicalPubkeyBundleMessageV2(payload))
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

func TestVerifyAndPinAnchorIgnoresAdvertisedEpoch(t *testing.T) {
	// Regression test for https://github.com/ItalyPaleAle/revaulter/issues/23
	// The bundle signature is permanently bound to wrappedKeyEpoch=1 (it is created once at signup), but servers that predate the fix echo the user's live epoch in /v2/request/pubkey, which advances on password changes
	// Verification must therefore ignore the advertised epoch and reconstruct the payload with the protocol constant

	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	ts, err := LoadTrustStore(path)
	require.NoError(t, err)

	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	jwk, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(t, err)
	es384Body := jwk.CanonicalBody()

	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPriv.PublicKey().Bytes())

	ecdhJSON := `{"kty":"EC","crv":"P-256","x":"xxx","y":"yyy"}`
	mlkemB64 := base64.RawURLEncoding.EncodeToString([]byte("mlkem-pub-bytes"))

	sigEs, sigMl := signTestBundle(t, esPriv, mlPriv, &protocolv2.PubkeyBundlePayload{
		UserID:                 "user-1",
		RequestEncEcdhPubkey:   ecdhJSON,
		RequestEncMlkemPubkey:  mlkemB64,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: mlPubB64,
		WrappedKeyEpoch:        protocolv2.PubkeyBundleWrappedKeyEpoch,
	})

	// A server that predates the fix reports the user's live epoch in WrappedKeyEpoch, but this field is ignored
	resp := &PubkeyResponse{
		UserID:                       "user-1",
		EcdhP256:                     json.RawMessage(ecdhJSON),
		Mlkem768:                     mlkemB64,
		AnchorEs384PublicKey:         es384Body,
		AnchorMldsa87PublicKey:       mlPubB64,
		PubkeyBundleSignatureEs384:   sigEs,
		PubkeyBundleSignatureMldsa87: sigMl,
	}

	pinned, err := VerifyAndPinAnchor("https://example.test", resp, ts, func(_, _, _ string) (bool, error) { return true, nil })
	require.NoError(t, err)
	require.True(t, pinned)
}

func TestVerifyAndPinAnchorBundleV2(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "trust.json")

	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	jwk, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(t, err)
	es384Body := jwk.CanonicalBody()

	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPriv.PublicKey().Bytes())

	ecdhJSON := `{"kty":"EC","crv":"P-256","x":"xxx","y":"yyy"}`
	mlkemB64 := base64.RawURLEncoding.EncodeToString([]byte("mlkem-pub-bytes"))

	sigEs, sigMl := signTestBundleV2(t, esPriv, mlPriv, &protocolv2.PubkeyBundlePayloadV2{
		UserID:                 "user-1",
		RequestEncEcdhPubkey:   ecdhJSON,
		RequestEncMlkemPubkey:  mlkemB64,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: mlPubB64,
		V:                      protocolv2.PubkeyBundleVersion2,
	})

	newResp := func(version int64) *PubkeyResponse {
		return &PubkeyResponse{
			UserID:                       "user-1",
			EcdhP256:                     json.RawMessage(ecdhJSON),
			Mlkem768:                     mlkemB64,
			AnchorEs384PublicKey:         es384Body,
			AnchorMldsa87PublicKey:       mlPubB64,
			PubkeyBundleVersion:          version,
			PubkeyBundleSignatureEs384:   sigEs,
			PubkeyBundleSignatureMldsa87: sigMl,
		}
	}

	t.Run("verifies and pins a v2 bundle", func(t *testing.T) {
		ts, tsErr := LoadTrustStore(path)
		require.NoError(t, tsErr)
		pinned, vErr := VerifyAndPinAnchor("https://example.test", newResp(2), ts, func(_, _, _ string) (bool, error) { return true, nil })
		require.NoError(t, vErr)
		require.True(t, pinned)
	})

	t.Run("v2 signature advertised as v1 fails closed", func(t *testing.T) {
		ts, tsErr := LoadTrustStore(path)
		require.NoError(t, tsErr)
		_, vErr := VerifyAndPinAnchor("https://example.test", newResp(0), ts, func(_, _, _ string) (bool, error) { return true, nil })
		require.ErrorContains(t, vErr, "signature verification failed")
	})

	t.Run("unknown version fails closed", func(t *testing.T) {
		ts, tsErr := LoadTrustStore(path)
		require.NoError(t, tsErr)
		_, vErr := VerifyAndPinAnchor("https://example.test", newResp(3), ts, func(_, _, _ string) (bool, error) { return true, nil })
		require.ErrorContains(t, vErr, "unsupported pubkey bundle version")
	})
}

func TestTrustStorePermissions(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "deep", "trust.json")

	ts := &TrustStore{Entries: map[string]TrustStoreEntry{}}
	err := SaveTrustStore(path, ts)
	require.NoError(t, err)

	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm(), "trust store must be 0600")

	loaded, err := LoadTrustStore(path)
	require.NoError(t, err)
	require.Equal(t, path, loaded.Path)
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

// newSignedTestBundle returns a pubkey bundle for user-1 with the given request keys, signed (v2) by the given anchor
func newSignedTestBundle(t *testing.T, esPriv *ecdsa.PrivateKey, mlPriv *mldsa.PrivateKey, ecdhJSON string, mlkemB64 string) *PubkeyResponse {
	t.Helper()

	jwk, err := protocolv2.ECP384PublicJWKFromECDSA(&esPriv.PublicKey)
	require.NoError(t, err)
	mlPubB64 := base64.RawURLEncoding.EncodeToString(mlPriv.PublicKey().Bytes())

	sigEs, sigMl := signTestBundleV2(t, esPriv, mlPriv, &protocolv2.PubkeyBundlePayloadV2{
		UserID:                 "user-1",
		RequestEncEcdhPubkey:   ecdhJSON,
		RequestEncMlkemPubkey:  mlkemB64,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: mlPubB64,
		V:                      protocolv2.PubkeyBundleVersion2,
	})

	return &PubkeyResponse{
		UserID:                       "user-1",
		EcdhP256:                     json.RawMessage(ecdhJSON),
		Mlkem768:                     mlkemB64,
		AnchorEs384PublicKey:         jwk.CanonicalBody(),
		AnchorMldsa87PublicKey:       mlPubB64,
		PubkeyBundleVersion:          protocolv2.PubkeyBundleVersion2,
		PubkeyBundleSignatureEs384:   sigEs,
		PubkeyBundleSignatureMldsa87: sigMl,
	}
}

func TestVerifyAndPinAnchorRequestKeys(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)

	const ecdhJSON = `{"kty":"EC","crv":"P-256","x":"xxx","y":"yyy"}`
	mlkemB64 := base64.RawURLEncoding.EncodeToString([]byte("mlkem-pub-bytes"))
	resp := newSignedTestBundle(t, esPriv, mlPriv, ecdhJSON, mlkemB64)
	key := TrustStoreKey("https://example.test", "user-1")
	acceptAll := func(_, _, _ string) (bool, error) { return true, nil }

	ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
	require.NoError(t, err)

	// First contact records the request keys along with the anchor
	changed, err := VerifyAndPinAnchor("https://example.test", resp, ts, acceptAll)
	require.NoError(t, err)
	require.True(t, changed)
	recorded := ts.Entries[key].RequestKeysHash
	require.NotEmpty(t, recorded)

	// The same bundle changes nothing
	changed, err = VerifyAndPinAnchor("https://example.test", resp, ts, nil)
	require.NoError(t, err)
	require.False(t, changed)

	// Different request keys signed by the pinned anchor are refused
	otherKeys := newSignedTestBundle(t, esPriv, mlPriv, ecdhJSON, base64.RawURLEncoding.EncodeToString([]byte("other-mlkem-pub-bytes")))
	_, err = VerifyAndPinAnchor("https://example.test", otherKeys, ts, nil)
	require.ErrorContains(t, err, "request public keys")
	require.Equal(t, recorded, ts.Entries[key].RequestKeysHash)

	// A pin saved by an older version, without the request keys, gets them recorded
	entry := ts.Entries[key]
	entry.RequestKeysHash = ""
	ts.Entries[key] = entry
	changed, err = VerifyAndPinAnchor("https://example.test", resp, ts, nil)
	require.NoError(t, err)
	require.True(t, changed)
	require.Equal(t, recorded, ts.Entries[key].RequestKeysHash)
}

func TestVerifyAndPinAnchorWithFingerprintPin(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	fp, err := protocolv2.AnchorFingerprint(&esPriv.PublicKey, mlPriv.PublicKey().Bytes())
	require.NoError(t, err)

	const ecdhJSON = `{"kty":"EC","crv":"P-256","x":"xxx","y":"yyy"}`
	mlkemB64 := base64.RawURLEncoding.EncodeToString([]byte("mlkem-pub-bytes"))

	t.Run("bundle signed by the pinned anchor completes the pin", func(t *testing.T) {
		ts, err := LoadTrustStore(filepath.Join(t.TempDir(), "trust.json"))
		require.NoError(t, err)
		_, err = ts.PinFingerprint("https://example.test", "user-1", fp, false)
		require.NoError(t, err)

		changed, err := VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, esPriv, mlPriv, ecdhJSON, mlkemB64), ts, nil)
		require.NoError(t, err)
		require.True(t, changed)

		entry := ts.Entries[TrustStoreKey("https://example.test", "user-1")]
		require.NotEmpty(t, entry.AnchorEs384PublicKey)
		require.NotEmpty(t, entry.AnchorMldsa87PublicKey)
		require.NotEmpty(t, entry.RequestKeysHash)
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

		_, err = VerifyAndPinAnchor("https://example.test", newSignedTestBundle(t, otherEsPriv, otherMlPriv, ecdhJSON, mlkemB64), ts, nil)
		require.ErrorContains(t, err, "fingerprint mismatch")
	})
}
