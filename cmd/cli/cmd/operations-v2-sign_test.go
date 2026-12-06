package cmd

import (
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/spf13/cobra"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clienttest"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// newSignFlagsWithRequired builds a v2OperationFlagsSign bound to a cobra command and populated with the required base flags
// Validate then only has to focus on sign-specific behavior
func newSignFlagsWithRequired(t *testing.T) *v2OperationFlagsSign {
	t.Helper()
	f := &v2OperationFlagsSign{}
	cmd := &cobra.Command{Use: "sign"}
	f.BindToCommand(cmd)
	f.Server = "https://example.invalid"
	f.RequestKey = "rk-test"
	f.KeyLabel = "label-test"
	f.Algorithm = protocolv2.SigningAlgES256
	return f
}

func TestSignValidateRejectsUnsupportedAlgorithm(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Algorithm = "RS256"
	f.Digest = strings.Repeat("aa", 32)

	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported signing algorithm")
}

func TestSignValidateAlgorithmCaseInsensitive(t *testing.T) {
	for _, alg := range []string{"es256", "Es256", "ES256", "eS256", "es384", "Es512", "ed25519", "ED25519PH"} {
		t.Run(alg, func(t *testing.T) {
			f := newSignFlagsWithRequired(t)
			f.Algorithm = alg
			if strings.EqualFold(alg, protocolv2.SigningAlgEd25519) {
				dir := t.TempDir()
				path := filepath.Join(dir, "msg.bin")
				err := os.WriteFile(path, []byte("case-test"), 0o600)
				require.NoError(t, err)
				f.Input = path
			} else {
				canonical, ok := protocolv2.NormalizeSigningAlgorithm(alg)
				require.True(t, ok)
				digestHash, ok := protocolv2.SigningDigestHash(canonical)
				require.True(t, ok)
				f.Digest = strings.Repeat("aa", digestHash.Size())
			}
			err := f.Validate()
			require.NoError(t, err)
		})
	}
}

func TestSignValidateRequiresExactlyOneInput(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		f := newSignFlagsWithRequired(t)
		err := f.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "one of --input")
	})

	t.Run("input and digest", func(t *testing.T) {
		f := newSignFlagsWithRequired(t)
		f.Input = "-"
		f.Digest = strings.Repeat("aa", 32)
		err := f.Validate()
		require.Error(t, err)
		require.Contains(t, err.Error(), "mutually exclusive")
	})
}

func TestSignValidateDigestAcceptsHexAndBase64url(t *testing.T) {
	raw := sha256.Sum256([]byte("hello"))

	t.Run("hex", func(t *testing.T) {
		f := newSignFlagsWithRequired(t)
		f.Digest = hex.EncodeToString(raw[:])
		err := f.Validate()
		require.NoError(t, err)
		require.Equal(t, base64.RawURLEncoding.EncodeToString(raw[:]), f.resolvedValueB64)
	})

	t.Run("base64url", func(t *testing.T) {
		f := newSignFlagsWithRequired(t)
		f.Digest = base64.RawURLEncoding.EncodeToString(raw[:])
		err := f.Validate()
		require.NoError(t, err)
		require.Equal(t, base64.RawURLEncoding.EncodeToString(raw[:]), f.resolvedValueB64)
	})
}

func TestSignValidateDigestRejectsWrongLength(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	// 31 bytes of hex — one short of 32
	f.Digest = strings.Repeat("aa", 31)
	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "digest length")
}

func TestSignValidateDigestRejectsInvalidEncoding(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = "not@hex@or@base64"
	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "not valid hex or base64url")
}

func TestSignValidateInputFileComputesDigest(t *testing.T) {
	dir := t.TempDir()
	msg := []byte("the quick brown fox")
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, msg, 0o600))

	f := newSignFlagsWithRequired(t)
	f.Input = path
	err := f.Validate()
	require.NoError(t, err)

	expected := sha256.Sum256(msg)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(expected[:]), f.resolvedValueB64)
	// No JWS requested, so the JWS segments must remain empty
	require.Empty(t, f.jwsHeaderSegment)
	require.Empty(t, f.jwsPayloadSegment)
}

func TestSignValidateInputFileKeepsRawBytesForEd25519(t *testing.T) {
	dir := t.TempDir()
	msg := []byte("pure-ed25519-message")
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, msg, 0o600))

	f := newSignFlagsWithRequired(t)
	f.Algorithm = protocolv2.SigningAlgEd25519
	f.Input = path
	err := f.Validate()
	require.NoError(t, err)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(msg), f.resolvedValueB64)
}

func TestSignValidateInputFileComputesSHA512ForEd25519ph(t *testing.T) {
	dir := t.TempDir()
	msg := []byte("prehash-message")
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, msg, 0o600))

	f := newSignFlagsWithRequired(t)
	f.Algorithm = protocolv2.SigningAlgEd25519ph
	f.Input = path
	err := f.Validate()
	require.NoError(t, err)

	expected := sha512.Sum512(msg)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(expected[:]), f.resolvedValueB64)
}

// Only Ed25519 sends the message itself to the browser, so only Ed25519 inputs are limited in size
func TestSignValidateInputSizeLimit(t *testing.T) {
	large := make([]byte, 3*maxInputBytes)
	for i := range large {
		large[i] = byte(i)
	}
	sha256Sum := sha256.Sum256(large)
	sha384Sum := sha512.Sum384(large)
	sha512Sum := sha512.Sum512(large)

	tests := []struct {
		name      string
		algorithm string
		format    string
		size      int
		wantValue string
		wantErr   string
	}{
		{name: "ES256 above the limit", algorithm: protocolv2.SigningAlgES256, size: len(large), wantValue: base64.RawURLEncoding.EncodeToString(sha256Sum[:])},
		{name: "ES384 above the limit", algorithm: protocolv2.SigningAlgES384, size: len(large), wantValue: base64.RawURLEncoding.EncodeToString(sha384Sum[:])},
		{name: "ES512 above the limit", algorithm: protocolv2.SigningAlgES512, size: len(large), wantValue: base64.RawURLEncoding.EncodeToString(sha512Sum[:])},
		{name: "Ed25519ph above the limit", algorithm: protocolv2.SigningAlgEd25519ph, size: len(large), wantValue: base64.RawURLEncoding.EncodeToString(sha512Sum[:])},
		{name: "ES256 JWS above the limit", algorithm: protocolv2.SigningAlgES256, format: "jws", size: len(large)},
		{name: "Ed25519 at the limit", algorithm: protocolv2.SigningAlgEd25519, size: maxInputBytes, wantValue: base64.RawURLEncoding.EncodeToString(large[:maxInputBytes])},
		{name: "Ed25519 above the limit", algorithm: protocolv2.SigningAlgEd25519, size: maxInputBytes + 1, wantErr: "maximum allowed size"},
		{name: "Ed25519 JWS above the limit", algorithm: protocolv2.SigningAlgEd25519, format: "jws", size: maxInputBytes + 1, wantErr: "maximum allowed size"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "msg.bin")
			err := os.WriteFile(path, large[:tt.size], 0o600)
			require.NoError(t, err)

			f := newSignFlagsWithRequired(t)
			f.Algorithm = tt.algorithm
			f.Input = path
			if tt.format != "" {
				f.Format = tt.format
			}

			err = f.Validate()
			if tt.wantErr != "" {
				require.ErrorContains(t, err, tt.wantErr)
				return
			}
			require.NoError(t, err)

			if tt.format == "jws" {
				require.Equal(t, base64.RawURLEncoding.EncodeToString(large[:tt.size]), f.jwsPayloadSegment)
				return
			}
			require.Equal(t, tt.wantValue, f.resolvedValueB64)
		})
	}
}

func TestSignValidateFormatJwsWithInputBuildsSegments(t *testing.T) {
	dir := t.TempDir()
	msg := []byte("jws-payload")
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, msg, 0o600))

	f := newSignFlagsWithRequired(t)
	f.Input = path
	f.Format = "jws"
	err := f.Validate()
	require.NoError(t, err)

	// Payload segment must be the base64url of the raw file bytes (no hash)
	require.Equal(t, base64.RawURLEncoding.EncodeToString(msg), f.jwsPayloadSegment)

	// Default header must be {"alg":"ES256"}
	hdrJSON, err := base64.RawURLEncoding.DecodeString(f.jwsHeaderSegment)
	require.NoError(t, err)
	var hdr map[string]any
	require.NoError(t, json.Unmarshal(hdrJSON, &hdr))
	require.Equal(t, "ES256", hdr["alg"])

	// Value must be SHA-256 of "<header>.<payload>"
	expected := sha256.Sum256([]byte(f.jwsHeaderSegment + "." + f.jwsPayloadSegment))
	require.Equal(t, base64.RawURLEncoding.EncodeToString(expected[:]), f.resolvedValueB64)
}

func TestSignValidateFormatJwsECDSA(t *testing.T) {
	msg := []byte("jws-payload")
	path := filepath.Join(t.TempDir(), "msg.bin")
	err := os.WriteFile(path, msg, 0o600)
	require.NoError(t, err)

	for _, alg := range []string{protocolv2.SigningAlgES384, protocolv2.SigningAlgES512} {
		t.Run(alg, func(t *testing.T) {
			f := newSignFlagsWithRequired(t)
			f.Algorithm = alg
			f.Input = path
			f.Format = "jws"
			err := f.Validate()
			require.NoError(t, err)

			// ES384 and ES512 use their canonical name as JOSE alg
			hdrJSON, err := base64.RawURLEncoding.DecodeString(f.jwsHeaderSegment)
			require.NoError(t, err)
			var hdr map[string]any
			err = json.Unmarshal(hdrJSON, &hdr)
			require.NoError(t, err)
			require.Equal(t, alg, hdr["alg"])

			digestHash, ok := protocolv2.SigningDigestHash(alg)
			require.True(t, ok)
			h := digestHash.New()
			_, _ = h.Write([]byte(f.jwsHeaderSegment + "." + f.jwsPayloadSegment))
			require.Equal(t, base64.RawURLEncoding.EncodeToString(h.Sum(nil)), f.resolvedValueB64)
		})
	}
}

func TestSignValidateDigestLengthECDSA(t *testing.T) {
	tests := []struct {
		algorithm string
		size      int
	}{
		{algorithm: protocolv2.SigningAlgES256, size: 32},
		{algorithm: protocolv2.SigningAlgES384, size: 48},
		{algorithm: protocolv2.SigningAlgES512, size: 64},
	}
	for _, tt := range tests {
		t.Run(tt.algorithm, func(t *testing.T) {
			f := newSignFlagsWithRequired(t)
			f.Algorithm = tt.algorithm
			f.Digest = strings.Repeat("ab", tt.size)
			err := f.Validate()
			require.NoError(t, err)

			// Base64url digests are accepted too, including an 86-char all-hex-digit SHA-512 base64url digest
			rawDigest := make([]byte, tt.size)
			if tt.size == 48 {
				// Include a non-hex byte so the 64-char base64url string is distinct from a 32-byte hex digest
				rawDigest[0] = 0xfb
			}
			b64Flags := newSignFlagsWithRequired(t)
			b64Flags.Algorithm = tt.algorithm
			b64Flags.Digest = base64.RawURLEncoding.EncodeToString(rawDigest)
			err = b64Flags.Validate()
			require.NoError(t, err)
			require.Equal(t, base64.RawURLEncoding.EncodeToString(rawDigest), b64Flags.resolvedValueB64)

			for _, size := range []int{32, 48, 64} {
				if size == tt.size {
					continue
				}
				f := newSignFlagsWithRequired(t)
				f.Algorithm = tt.algorithm
				f.Digest = strings.Repeat("ab", size)
				err := f.Validate()
				require.ErrorContains(t, err, "invalid --digest length")
			}
		})
	}
}

func TestSignValidateFormatJwsMergesUserHeader(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	f := newSignFlagsWithRequired(t)
	f.Input = path
	f.Format = "jws"
	f.JwsHeader = `{"kid":"my-kid","typ":"JWT","alg":"ES384"}`
	err := f.Validate()
	require.NoError(t, err)

	hdrJSON, err := base64.RawURLEncoding.DecodeString(f.jwsHeaderSegment)
	require.NoError(t, err)
	var hdr map[string]any
	require.NoError(t, json.Unmarshal(hdrJSON, &hdr))
	require.Equal(t, "my-kid", hdr["kid"])
	require.Equal(t, "JWT", hdr["typ"])
	// User-supplied alg must be ignored and forced back to ES256
	require.Equal(t, "ES256", hdr["alg"])
}

func TestSignValidateFormatJwsRejectsInvalidHeaderJSON(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	f := newSignFlagsWithRequired(t)
	f.Input = path
	f.Format = "jws"
	f.JwsHeader = `{not valid`
	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid --jws-header")
}

func TestSignValidateFormatJwsRejectsDigest(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("aa", 32)
	f.Format = "jws"
	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "requires --input")
}

func TestSignValidateFormatJwsUsesEdDSAForEd25519(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	f := newSignFlagsWithRequired(t)
	f.Algorithm = protocolv2.SigningAlgEd25519
	f.Input = path
	f.Format = "jws"
	err := f.Validate()
	require.NoError(t, err)

	hdrJSON, err := base64.RawURLEncoding.DecodeString(f.jwsHeaderSegment)
	require.NoError(t, err)
	var hdr map[string]any
	require.NoError(t, json.Unmarshal(hdrJSON, &hdr))
	require.Equal(t, "EdDSA", hdr["alg"])
}

func TestSignValidateRejectsDigestForEd25519(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Algorithm = protocolv2.SigningAlgEd25519
	f.Digest = strings.Repeat("aa", 32)

	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "--digest is not supported for Ed25519")
}

func TestSignValidateRejectsJWSForEd25519ph(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, []byte("x"), 0o600))

	f := newSignFlagsWithRequired(t)
	f.Algorithm = protocolv2.SigningAlgEd25519ph
	f.Input = path
	f.Format = "jws"

	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "not supported for Ed25519ph")
}

func TestSignValidateFormatUnknownRejected(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("aa", 32)
	f.Format = "bogus"
	err := f.Validate()
	require.Error(t, err)
	require.Contains(t, err.Error(), "invalid --format")
}

func TestSignInnerPayloadCarriesOnlyDigest(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("00", 32)
	require.NoError(t, f.Validate())

	inner := f.InnerPayload()

	require.Equal(t, f.resolvedValueB64, inner.Value)
	require.Empty(t, inner.Nonce, "sign payloads must leave nonce empty")
	require.Empty(t, inner.Tag, "sign payloads must leave tag empty")
	require.Empty(t, inner.AdditionalData, "sign payloads must leave additionalData empty")
}

// --- FormatResult ---

func newSignResponse(t *testing.T, state, keyLabel, algorithm string, sig []byte) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"state":     state,
		"operation": protocolv2.OperationSign,
		"algorithm": algorithm,
		"keyLabel":  keyLabel,
		"signature": base64.RawURLEncoding.EncodeToString(sig),
	})
	require.NoError(t, err)
	return b
}

func TestSignFormatResultRawEmitsRawBytes(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("00", 32)
	require.NoError(t, f.Validate())

	sig := make([]byte, 64)
	for i := range sig {
		sig[i] = byte(i)
	}
	plain := newSignResponse(t, "state-1", f.KeyLabel, f.Algorithm, sig)
	out, err := f.FormatResult("state-1", plain, "raw")
	require.NoError(t, err)
	require.Equal(t, sig, out, "--format raw must emit the 64 r||s bytes verbatim")
}

func TestSignFormatResultJSONEmitsIndentedEnvelope(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("00", 32)
	require.NoError(t, f.Validate())

	sig := make([]byte, 64)
	plain := newSignResponse(t, "state-1", f.KeyLabel, f.Algorithm, sig)
	out, err := f.FormatResult("state-1", plain, "json")
	require.NoError(t, err)
	require.Contains(t, string(out), "\n \"state\": \"state-1\"")
	require.True(t, strings.HasSuffix(string(out), "\n"), "default output must end with newline")
}

func TestSignFormatResultJwsEmitsCompactJWS(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "msg.bin")
	require.NoError(t, os.WriteFile(path, []byte("payload"), 0o600))

	f := newSignFlagsWithRequired(t)
	f.Input = path
	f.Format = "jws"
	require.NoError(t, f.Validate())
	origHeader := f.jwsHeaderSegment
	origPayload := f.jwsPayloadSegment

	sig := make([]byte, 64)
	for i := range sig {
		sig[i] = byte(i + 1)
	}
	plain := newSignResponse(t, "state-jws", f.KeyLabel, f.Algorithm, sig)
	out, err := f.FormatResult("state-jws", plain, "jws")
	require.NoError(t, err)

	line := strings.TrimRight(string(out), "\n")
	parts := strings.Split(line, ".")
	require.Len(t, parts, 3)
	require.Equal(t, origHeader, parts[0], "JWS header segment must be verbatim")
	require.Equal(t, origPayload, parts[1], "JWS payload segment must be verbatim")
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	require.NoError(t, err)
	require.Equal(t, sig, sigBytes)
}

func TestSignFormatResultUnknownFormat(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("00", 32)
	require.NoError(t, f.Validate())

	plain := newSignResponse(t, "state-x", f.KeyLabel, f.Algorithm, make([]byte, 64))
	_, err := f.FormatResult("state-x", plain, "bogus")
	require.Error(t, err)
	require.Contains(t, err.Error(), "unsupported format")
}

func TestSignFormatResultValidatesResponseFields(t *testing.T) {
	f := newSignFlagsWithRequired(t)
	f.Digest = strings.Repeat("00", 32)
	require.NoError(t, f.Validate())

	sig := make([]byte, 64)

	t.Run("state mismatch", func(t *testing.T) {
		plain := newSignResponse(t, "state-b", f.KeyLabel, f.Algorithm, sig)
		_, err := f.FormatResult("state-a", plain, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "state mismatch")
	})

	t.Run("operation mismatch", func(t *testing.T) {
		b, err := json.Marshal(map[string]any{
			"state":     "state-x",
			"operation": "encrypt",
			"algorithm": protocolv2.SigningAlgES256,
			"keyLabel":  f.KeyLabel,
			"signature": base64.RawURLEncoding.EncodeToString(sig),
		})
		require.NoError(t, err)
		_, err = f.FormatResult("state-x", b, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "unexpected operation")
	})

	t.Run("algorithm mismatch", func(t *testing.T) {
		b, err := json.Marshal(map[string]any{
			"state":     "state-x",
			"operation": protocolv2.OperationSign,
			"algorithm": "ES384",
			"keyLabel":  f.KeyLabel,
			"signature": base64.RawURLEncoding.EncodeToString(sig),
		})
		require.NoError(t, err)
		_, err = f.FormatResult("state-x", b, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "unexpected algorithm")
	})

	t.Run("keyLabel mismatch", func(t *testing.T) {
		plain := newSignResponse(t, "state-x", "other-label", f.Algorithm, sig)
		_, err := f.FormatResult("state-x", plain, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "keyLabel")
	})

	t.Run("signature wrong length", func(t *testing.T) {
		plain := newSignResponse(t, "state-x", f.KeyLabel, f.Algorithm, make([]byte, 63))
		_, err := f.FormatResult("state-x", plain, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "signature length")
	})

	t.Run("missing signature", func(t *testing.T) {
		b, err := json.Marshal(map[string]any{
			"state":     "state-x",
			"operation": protocolv2.OperationSign,
			"algorithm": protocolv2.SigningAlgES256,
			"keyLabel":  f.KeyLabel,
		})
		require.NoError(t, err)
		_, err = f.FormatResult("state-x", b, "json")
		require.Error(t, err)
		require.Contains(t, err.Error(), "missing signature")
	})
}

// TestParseAndValidateV2SignResponseSigningKeyID pins the signingKeyId passthrough
func TestParseAndValidateV2SignResponseSigningKeyID(t *testing.T) {
	sig := make([]byte, 64)

	// The field travels inside the E2EE envelope and is what the SSH agent compares against the key the server advertised, so it must survive parsing verbatim
	t.Run("parses the signing key id", func(t *testing.T) {
		b, err := json.Marshal(map[string]any{
			"state":        "state-1",
			"operation":    protocolv2.OperationSign,
			"algorithm":    protocolv2.SigningAlgES256,
			"keyLabel":     "label-test",
			"signingKeyId": "kid-abc",
			"signature":    base64.RawURLEncoding.EncodeToString(sig),
		})
		require.NoError(t, err)

		resp, gotSig, err := parseAndValidateV2SignResponse("state-1", "label-test", protocolv2.SigningAlgES256, b)
		require.NoError(t, err)
		require.Equal(t, "kid-abc", resp.SigningKeyID)
		require.Equal(t, sig, gotSig)
	})

	t.Run("leaves the signing key id empty when the web client omits it", func(t *testing.T) {
		// Callers that require the binding (the SSH agent) reject the empty value themselves, so parsing must not fail here
		plain := newSignResponse(t, "state-1", "label-test", protocolv2.SigningAlgES256, sig)

		resp, _, err := parseAndValidateV2SignResponse("state-1", "label-test", protocolv2.SigningAlgES256, plain)
		require.NoError(t, err)
		require.Empty(t, resp.SigningKeyID)
	})
}

// newMLDSASignFlags builds sign flags for a key on the simulated server, which sign input
func newMLDSASignFlags(t *testing.T, srv *clienttest.Server, algorithm string, input []byte) *v2OperationFlagsSign {
	t.Helper()

	path := filepath.Join(t.TempDir(), "msg.bin")
	err := os.WriteFile(path, input, 0o600)
	require.NoError(t, err)

	f := &v2OperationFlagsSign{}
	cmd := &cobra.Command{Use: "sign"}
	f.BindToCommand(cmd)
	f.Server = srv.URL
	f.RequestKey = clienttest.RequestKey
	f.NoTrustStore = true
	f.KeyLabel = "release"
	f.Algorithm = algorithm
	f.Input = path

	return f
}

// newMLDSAClient returns a client for the server the flags point to
func newMLDSAClient(t *testing.T, f *v2OperationFlagsSign) *clientcore.Client {
	t.Helper()

	client, err := newCoreClient(slog.New(slog.DiscardHandler), f, nil)
	require.NoError(t, err)

	return client
}

func TestSignValidateMLDSA(t *testing.T) {
	for _, alg := range []string{"ML-DSA-44", "ml-dsa-65", "ML-DSA-87", "MLDSA44", "mldsa65", "MlDsa87"} {
		t.Run(alg, func(t *testing.T) {
			srv := clienttest.NewServer(t)
			f := newMLDSASignFlags(t, srv, alg, []byte("message"))

			// The input is read in Prepare, once there's a client
			err := f.Validate()
			require.NoError(t, err)
			require.True(t, protocolv2.IsMLDSASigningAlgorithm(f.Algorithm))
			require.Empty(t, f.resolvedValueB64)
		})
	}

	t.Run("digest is rejected", func(t *testing.T) {
		f := newSignFlagsWithRequired(t)
		f.Algorithm = protocolv2.SigningAlgMLDSA65
		f.Digest = strings.Repeat("aa", 64)

		err := f.Validate()
		require.ErrorContains(t, err, "--digest is not supported for ML-DSA-65")
	})
}

func TestSignPrepareMLDSA(t *testing.T) {
	// Larger than the limit for the inputs the CLI sends whole, which doesn't apply to μ
	message := []byte(strings.Repeat("release manifest line\n", 6000))
	require.Greater(t, len(message), maxInputBytes)

	t.Run("sends μ", func(t *testing.T) {
		srv := clienttest.NewServer(t)
		f := newMLDSASignFlags(t, srv, protocolv2.SigningAlgMLDSA65, message)
		err := f.Validate()
		require.NoError(t, err)

		err = f.Prepare(t.Context(), newMLDSAClient(t, f))
		require.NoError(t, err)

		want, err := protocolv2.MLDSAMu(srv.MLDSAPublicKey(protocolv2.SigningAlgMLDSA65), message)
		require.NoError(t, err)
		require.Equal(t, base64.RawURLEncoding.EncodeToString(want), f.InnerPayload().Value)
	})

	t.Run("JWS signs μ of the signing input", func(t *testing.T) {
		srv := clienttest.NewServer(t)
		f := newMLDSASignFlags(t, srv, protocolv2.SigningAlgMLDSA87, []byte(`{"version":"1.2.3"}`))
		f.Format = "jws"
		err := f.Validate()
		require.NoError(t, err)

		err = f.Prepare(t.Context(), newMLDSAClient(t, f))
		require.NoError(t, err)

		hdrJSON, err := base64.RawURLEncoding.DecodeString(f.jwsHeaderSegment)
		require.NoError(t, err)
		var hdr map[string]any
		err = json.Unmarshal(hdrJSON, &hdr)
		require.NoError(t, err)
		require.Equal(t, "ML-DSA-87", hdr["alg"])

		pub := srv.MLDSAPublicKey(protocolv2.SigningAlgMLDSA87)
		want, err := protocolv2.MLDSAMu(pub, []byte(f.jwsHeaderSegment+"."+f.jwsPayloadSegment))
		require.NoError(t, err)
		require.Equal(t, base64.RawURLEncoding.EncodeToString(want), f.InnerPayload().Value)
	})

	t.Run("fails when the key wasn't created", func(t *testing.T) {
		srv := clienttest.NewServer(t)
		srv.HideMLDSAPublicKeys()
		f := newMLDSASignFlags(t, srv, protocolv2.SigningAlgMLDSA44, []byte("small message"))
		err := f.Validate()
		require.NoError(t, err)

		err = f.Prepare(t.Context(), newMLDSAClient(t, f))
		require.ErrorIs(t, err, clientcore.ErrSigningKeyNotCreated)
		require.ErrorContains(t, err, "Settings → Signing keys")
		require.Empty(t, f.InnerPayload().Value)
	})

	t.Run("a rejected request key isn't reported as a missing key", func(t *testing.T) {
		srv := clienttest.NewServer(t)
		f := newMLDSASignFlags(t, srv, protocolv2.SigningAlgMLDSA44, []byte("small message"))
		f.RequestKey = "not-the-request-key"
		err := f.Validate()
		require.NoError(t, err)

		err = f.Prepare(t.Context(), newMLDSAClient(t, f))
		require.Error(t, err)
		require.NotErrorIs(t, err, clientcore.ErrSigningKeyNotCreated)
		statusErr, ok := errors.AsType[*clientcore.HTTPStatusError](err)
		require.True(t, ok, "expected an HTTPStatusError, got %v", err)
		require.Equal(t, http.StatusUnauthorized, statusErr.StatusCode)
		require.Empty(t, f.InnerPayload().Value)
	})

	t.Run("classical algorithms are resolved in Validate", func(t *testing.T) {
		srv := clienttest.NewServer(t)
		f := newMLDSASignFlags(t, srv, protocolv2.SigningAlgEd25519, []byte("message"))
		err := f.Validate()
		require.NoError(t, err)
		resolved := f.resolvedValueB64
		require.NotEmpty(t, resolved)

		err = f.Prepare(t.Context(), newMLDSAClient(t, f))
		require.NoError(t, err)
		require.Equal(t, resolved, f.resolvedValueB64)
	})
}

func TestParseAndValidateV2SignResponseMLDSASize(t *testing.T) {
	sigSize := mldsa.MLDSA65SignatureSize

	plain := newSignResponse(t, "state-1", "release", protocolv2.SigningAlgMLDSA65, make([]byte, sigSize))
	_, sig, err := parseAndValidateV2SignResponse("state-1", "release", protocolv2.SigningAlgMLDSA65, plain)
	require.NoError(t, err)
	require.Len(t, sig, sigSize)

	// A signature of the size of another parameter set is rejected
	plain = newSignResponse(t, "state-1", "release", protocolv2.SigningAlgMLDSA65, make([]byte, mldsa.MLDSA44SignatureSize))
	_, _, err = parseAndValidateV2SignResponse("state-1", "release", protocolv2.SigningAlgMLDSA65, plain)
	require.ErrorContains(t, err, "unexpected signature length")
}
