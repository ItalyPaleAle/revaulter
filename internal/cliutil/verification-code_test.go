package cliutil

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestFormatVerificationCode(t *testing.T) {
	code := protocolv2.VerificationCode("K7F3QX")

	tests := []struct {
		env  string
		want string
	}{
		{env: "", want: "🐙 🐷 🔥 (K7F 3QX)"},
		{env: "emoji", want: "🐙 🐷 🔥"},
		{env: "EMOJI", want: "🐙 🐷 🔥"},
		{env: "text", want: "K7F 3QX"},
		{env: " Text ", want: "K7F 3QX"},
		{env: "both", want: "🐙 🐷 🔥 (K7F 3QX)"},
		{env: "unknown", want: "🐙 🐷 🔥 (K7F 3QX)"},
	}

	for _, tc := range tests {
		t.Run(tc.env, func(t *testing.T) {
			t.Setenv(VerificationCodeFormatEnv, tc.env)
			assert.Equal(t, tc.want, FormatVerificationCode(code))
		})
	}
}
