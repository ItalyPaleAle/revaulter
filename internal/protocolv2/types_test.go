package protocolv2

import (
	"encoding/base64"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
)

func TestRequestCreateBody_ValidateNote(t *testing.T) {
	tests := []struct {
		name  string
		note  string
		valid bool
	}{
		{name: "empty", note: "", valid: true},
		{name: "letters", note: "boot unlock", valid: true},
		{name: "numbers", note: "slot 01", valid: true},
		{name: "punctuation", note: "disk/key_name-01.txt", valid: true},
		{name: "mixed", note: "Vault 7 / key_file-02", valid: true},
		{name: "exclamation mark", note: "boot unlock!", valid: false},
		{name: "tab", note: "boot\tunlock", valid: false},
		{name: "newline", note: "boot\nunlock", valid: false},
		{name: "unicode", note: "cafe-chiave-e" + "\u0301", valid: false},
		{name: "at sign", note: "ops@home", valid: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			obj := RequestCreateBody{
				Note: tt.note,
			}
			require.Equal(t, tt.valid, obj.ValidateNote())
		})
	}
}

func TestNormalizeAndValidateKeyLabel(t *testing.T) {
	tests := []struct {
		name      string
		input     string
		wantLabel string
		wantOK    bool
	}{
		{name: "lowercase letters", input: "diskkey", wantLabel: "diskkey", wantOK: true},
		{name: "letters and digits", input: "key01", wantLabel: "key01", wantOK: true},
		{name: "all allowed punctuation", input: "a_b-c.d+e", wantLabel: "a_b-c.d+e", wantOK: true},
		{name: "uppercase folds to lowercase", input: "DiskKey", wantLabel: "diskkey", wantOK: true},
		{name: "mixed case with punctuation", input: "Key.Label-01", wantLabel: "key.label-01", wantOK: true},
		{name: "max length is accepted", input: strings.Repeat("a", MaxKeyLabelLength), wantLabel: strings.Repeat("a", MaxKeyLabelLength), wantOK: true},
		{name: "single char accepted", input: "k", wantLabel: "k", wantOK: true},

		{name: "empty rejected", input: "", wantLabel: "", wantOK: false},
		{name: "over max length rejected", input: strings.Repeat("a", MaxKeyLabelLength+1), wantLabel: "", wantOK: false},
		{name: "space rejected", input: "bad label", wantLabel: "", wantOK: false},
		{name: "slash rejected", input: "vault/key", wantLabel: "", wantOK: false},
		{name: "asterisk rejected", input: "boom*", wantLabel: "", wantOK: false},
		{name: "newline rejected", input: "ab\nc", wantLabel: "", wantOK: false},
		{name: "tab rejected", input: "ab\tc", wantLabel: "", wantOK: false},
		{name: "backtick rejected", input: "x`y", wantLabel: "", wantOK: false},
		{name: "angle bracket rejected", input: "a<b", wantLabel: "", wantOK: false},
		// The check is on raw bytes, so any multibyte UTF-8 sequence falls outside [A-Za-z0-9_.+-]
		{name: "unicode rejected", input: "café", wantLabel: "", wantOK: false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotLabel, gotOK := NormalizeAndValidateKeyLabel(tt.input)
			require.Equal(t, tt.wantOK, gotOK)
			require.Equal(t, tt.wantLabel, gotLabel)
		})
	}
}

func TestNormalizeAndValidateKeyLabel_CaseInsensitive(t *testing.T) {
	// Two inputs that differ only in case must canonicalize to the same value
	a, okA := NormalizeAndValidateKeyLabel("DiskKey")
	b, okB := NormalizeAndValidateKeyLabel("diskkey")
	require.True(t, okA)
	require.True(t, okB)
	require.Equal(t, a, b)
}

func TestResponseEnvelopeValidate(t *testing.T) {
	b64 := func(n int) string {
		return base64.RawURLEncoding.EncodeToString(make([]byte, n))
	}
	valid := func() *ResponseEnvelope {
		return &ResponseEnvelope{
			TransportAlg:  TransportAlg,
			KemCiphertext: b64(mlkem1024p384.CiphertextSize),
			Nonce:         b64(EnvelopeNonceSize),
			Ciphertext:    b64(EnvelopeTagSize),
		}
	}

	t.Run("valid", func(t *testing.T) {
		env := valid()
		err := env.Validate()
		require.NoError(t, err)
	})

	t.Run("ciphertext of the maximum size", func(t *testing.T) {
		env := valid()
		env.Ciphertext = base64.StdEncoding.EncodeToString(make([]byte, MaxEnvelopeCiphertextSize))
		err := env.Validate()
		require.NoError(t, err)
	})

	t.Run("ciphertext too large", func(t *testing.T) {
		env := valid()
		env.Ciphertext = b64(MaxEnvelopeCiphertextSize + 1)
		err := env.Validate()
		require.ErrorIs(t, err, ErrEnvelopeCiphertextTooLarge)
	})

	t.Run("normalizes base64 to base64url without padding", func(t *testing.T) {
		env := valid()
		env.Nonce = base64.StdEncoding.EncodeToString(make([]byte, EnvelopeNonceSize))
		env.Ciphertext = base64.URLEncoding.EncodeToString(make([]byte, 20))
		err := env.Validate()
		require.NoError(t, err)
		require.Equal(t, b64(EnvelopeNonceSize), env.Nonce)
		require.Equal(t, b64(20), env.Ciphertext)
	})

	tests := []struct {
		name   string
		modify func(env *ResponseEnvelope)
		errMsg string
	}{
		{name: "transport algorithm of an earlier release", modify: func(env *ResponseEnvelope) { env.TransportAlg = "ecdh-p256+mlkem768+a256gcm" }, errMsg: "unsupported transportAlg"},
		{name: "missing KEM ciphertext", modify: func(env *ResponseEnvelope) { env.KemCiphertext = "" }, errMsg: "kemCiphertext must be"},
		{name: "ML-KEM ciphertext only", modify: func(env *ResponseEnvelope) { env.KemCiphertext = b64(1088) }, errMsg: "kemCiphertext must be"},
		{name: "invalid KEM ciphertext encoding", modify: func(env *ResponseEnvelope) { env.KemCiphertext = "!!" }, errMsg: "invalid kemCiphertext"},
		{name: "nonce too short", modify: func(env *ResponseEnvelope) { env.Nonce = b64(8) }, errMsg: "nonce must be"},
		{name: "nonce too long", modify: func(env *ResponseEnvelope) { env.Nonce = b64(24) }, errMsg: "nonce must be"},
		{name: "ciphertext shorter than the tag", modify: func(env *ResponseEnvelope) { env.Ciphertext = b64(EnvelopeTagSize - 1) }, errMsg: "ciphertext must be"},
		{
			name: "ciphertext too large to decode",
			modify: func(env *ResponseEnvelope) {
				env.Ciphertext = strings.Repeat("A", base64.StdEncoding.EncodedLen(MaxEnvelopeCiphertextSize)+1)
			},
			errMsg: "ciphertext cannot be larger than 300 KB",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			env := valid()
			tt.modify(env)
			err := env.Validate()
			require.ErrorContains(t, err, tt.errMsg)
		})
	}
}
