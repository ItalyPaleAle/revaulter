package utils

import (
	"encoding/base64"
	"reflect"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestDecodeBase64String(t *testing.T) {
	data := []byte("🤷🤷")

	tests := []struct {
		name    string
		arg     string
		wantOut []byte
		wantErr bool
	}{
		{name: "empty", arg: "", wantOut: nil},
		{name: "base64 standard", arg: base64.StdEncoding.EncodeToString(data), wantOut: data},
		{name: "base64 standard nopad", arg: base64.RawStdEncoding.EncodeToString(data), wantOut: data},
		{name: "base64 url", arg: base64.URLEncoding.EncodeToString(data), wantOut: data},
		{name: "base64 url nopad", arg: base64.RawURLEncoding.EncodeToString(data), wantOut: data},
		{name: "invalid base64", arg: "🤷", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			gotOut, err := DecodeBase64String(tt.arg)
			if (err != nil) != tt.wantErr {
				t.Errorf("DecodeBase64String() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(gotOut, tt.wantOut) {
				t.Errorf("DecodeBase64String() = %v, want %v", gotOut, tt.wantOut)
			}
		})
	}
}

func TestDecodeBase64URLCanonical(t *testing.T) {
	// 4 bytes leave 4 unused bits in the last character, and the bytes include ones that encode to '-' and '_'
	data := []byte{0xfb, 0xff, 0xbf, 0x01}
	canonical := base64.RawURLEncoding.EncodeToString(data)
	require.Equal(t, "-_-_AQ", canonical)

	t.Run("canonical", func(t *testing.T) {
		out, err := DecodeBase64URLCanonical(canonical)
		require.NoError(t, err)
		assert.Equal(t, data, out)
	})

	t.Run("empty", func(t *testing.T) {
		out, err := DecodeBase64URLCanonical("")
		require.NoError(t, err)
		assert.Empty(t, out)
	})

	invalid := map[string]string{
		"padding":                canonical + "==",
		"standard alphabet":      base64.RawStdEncoding.EncodeToString(data),
		"non-zero trailing bits": "-_-_AR",
		"newline":                canonical[:3] + "\n" + canonical[3:],
		"carriage return":        canonical[:3] + "\r" + canonical[3:],
		"trailing newline":       canonical + "\n",
		"space":                  canonical[:3] + " " + canonical[3:],
		"length 1 modulo 4":      canonical[:5],
	}
	for name, in := range invalid {
		t.Run(name, func(t *testing.T) {
			_, err := DecodeBase64URLCanonical(in)
			require.Error(t, err)
		})
	}
}

func TestDecodeBase64URLFixed(t *testing.T) {
	// Include bytes that encode to '-' and '_' in base64url
	validData := make([]byte, 32)
	for i := range validData {
		validData[i] = byte(0xfb - i)
	}
	validEncoded := base64.RawURLEncoding.EncodeToString(validData)

	t.Run("valid 32 bytes", func(t *testing.T) {
		out, err := DecodeBase64URLFixed(validEncoded, 32)
		require.NoError(t, err)
		assert.Equal(t, validData, out)
	})

	lengthErrors := []struct {
		name    string
		in      string
		wantMsg string
	}{
		{
			name:    "empty",
			in:      "",
			wantMsg: "expected 32 bytes, got 0",
		},
		{
			name:    "too short (31 bytes)",
			in:      base64.RawURLEncoding.EncodeToString(validData[:31]),
			wantMsg: "expected 32 bytes, got 31",
		},
		{
			name:    "too long (33 bytes)",
			in:      base64.RawURLEncoding.EncodeToString(append(append([]byte(nil), validData...), 0x01)),
			wantMsg: "expected 32 bytes, got 33",
		},
	}
	for _, tt := range lengthErrors {
		t.Run(tt.name, func(t *testing.T) {
			out, err := DecodeBase64URLFixed(tt.in, 32)
			require.ErrorContains(t, err, tt.wantMsg)
			assert.Nil(t, out)
		})
	}

	decodeErrors := map[string]string{
		"padding":                base64.URLEncoding.EncodeToString(validData),
		"standard alphabet":      base64.RawStdEncoding.EncodeToString(validData),
		"invalid character":      validEncoded[:10] + "!" + validEncoded[11:],
		"invalid length":         validEncoded[:5],
		"newline":                validEncoded[:10] + "\n" + validEncoded[10:],
		"carriage return":        validEncoded[:10] + "\r" + validEncoded[10:],
		"trailing newline":       validEncoded + "\n",
		"non-zero trailing bits": validEncoded[:42] + "B",
	}
	for name, in := range decodeErrors {
		t.Run(name, func(t *testing.T) {
			out, err := DecodeBase64URLFixed(in, 32)
			require.Error(t, err)
			assert.Nil(t, out)
		})
	}
}
