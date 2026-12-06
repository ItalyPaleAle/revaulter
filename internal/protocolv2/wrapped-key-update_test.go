package protocolv2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func testWrappedKeyUpdatePayload() *WrappedKeyUpdatePayload {
	return &WrappedKeyUpdatePayload{
		UserID:                "user-123",
		CredentialID:          "cred-abc",
		WrappedPrimaryKeyHash: WrappedKeyHash("wrapped-primary-key"),
		WrappedAnchorKeyHash:  WrappedKeyHash("wrapped-anchor-key"),
		Challenge:             "Y2hhbGxlbmdlLWJ5dGVzLTEyMzQ1Ng",
		V:                     WrappedKeyUpdateVersion,
	}
}

func TestWrappedKeyHash(t *testing.T) {
	// SHA-256 of "abc", base64url-encoded without padding
	require.Equal(t, "ungWv48Bz-pBQUDeXa4iI7ADYaOWF3qctBD_YfIAFa0", WrappedKeyHash("abc"))
	require.NotEqual(t, WrappedKeyHash("abc"), WrappedKeyHash("abd"))
}

func TestWrappedKeyUpdateCanonicalBody(t *testing.T) {
	p := testWrappedKeyUpdatePayload()
	expected := "userId=user-123\n" +
		"credentialId=cred-abc\n" +
		"wrappedPrimaryKeyHash=" + p.WrappedPrimaryKeyHash + "\n" +
		"wrappedAnchorKeyHash=" + p.WrappedAnchorKeyHash + "\n" +
		"challenge=Y2hhbGxlbmdlLWJ5dGVzLTEyMzQ1Ng\n" +
		"v=1"
	require.Equal(t, expected, p.CanonicalBody())
	require.Equal(t, WrappedKeyUpdatePrefix+expected, string(CanonicalWrappedKeyUpdateMessage(p)))
}

func TestParseWrappedKeyUpdatePayloadRoundTrip(t *testing.T) {
	in := testWrappedKeyUpdatePayload()
	out, err := ParseWrappedKeyUpdatePayload(in.CanonicalBody())
	require.NoError(t, err)
	require.Equal(t, *in, out)
}

func TestParseWrappedKeyUpdatePayloadRejectsMalformed(t *testing.T) {
	good := testWrappedKeyUpdatePayload().CanonicalBody()
	tests := []struct {
		name string
		body string
	}{
		{"missing-line", strings.Join(strings.Split(good, "\n")[:5], "\n")},
		{"extra-line", good + "\nextra=x"},
		{"wrong-key-order", "credentialId=c\nuserId=u\nwrappedPrimaryKeyHash=a\nwrappedAnchorKeyHash=b\nchallenge=c\nv=1"},
		{"non-integer-v", "userId=u\ncredentialId=c\nwrappedPrimaryKeyHash=a\nwrappedAnchorKeyHash=b\nchallenge=c\nv=nope"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := ParseWrappedKeyUpdatePayload(tt.body)
			require.Error(t, err)
		})
	}
}

func TestHybridWrappedKeyUpdate(t *testing.T) {
	esPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	mlPubBytes := mlPriv.PublicKey().Bytes()

	payload := testWrappedKeyUpdatePayload()
	msg := CanonicalWrappedKeyUpdateMessage(payload)
	sigEs := signES384Raw(t, esPriv, msg)
	sigMl := signMLDSA87(t, mlPriv, msg)

	t.Run("valid signature", func(t *testing.T) {
		err := VerifyHybridWrappedKeyUpdate(&esPriv.PublicKey, mlPubBytes, payload, sigEs, sigMl)
		require.NoError(t, err)
	})

	t.Run("each field is covered by the signature", func(t *testing.T) {
		mutations := map[string]func(p *WrappedKeyUpdatePayload){
			"userId":                func(p *WrappedKeyUpdatePayload) { p.UserID = "user-other" },
			"credentialId":          func(p *WrappedKeyUpdatePayload) { p.CredentialID = "cred-other" },
			"wrappedPrimaryKeyHash": func(p *WrappedKeyUpdatePayload) { p.WrappedPrimaryKeyHash = WrappedKeyHash("other") },
			"wrappedAnchorKeyHash":  func(p *WrappedKeyUpdatePayload) { p.WrappedAnchorKeyHash = WrappedKeyHash("other") },
			"challenge":             func(p *WrappedKeyUpdatePayload) { p.Challenge = "b3RoZXI" },
			"v":                     func(p *WrappedKeyUpdatePayload) { p.V = 2 },
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				mutated := *payload
				mutate(&mutated)
				err := VerifyHybridWrappedKeyUpdate(&esPriv.PublicKey, mlPubBytes, &mutated, sigEs, sigMl)
				require.ErrorContains(t, err, "ES384")
				require.ErrorContains(t, err, "ML-DSA-87")
			})
		}
	})

	t.Run("wrong domain prefix breaks verification", func(t *testing.T) {
		// A signature over the same body with the credential-attestation prefix must not be accepted
		wrongMsg := append([]byte(CredAttestPrefix), payload.CanonicalBody()...)
		wrongEs := signES384Raw(t, esPriv, wrongMsg)
		wrongMl := signMLDSA87(t, mlPriv, wrongMsg)
		err := VerifyHybridWrappedKeyUpdate(&esPriv.PublicKey, mlPubBytes, payload, wrongEs, wrongMl)
		require.Error(t, err)
	})
}
