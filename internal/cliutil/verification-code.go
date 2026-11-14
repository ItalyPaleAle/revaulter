package cliutil

import (
	"os"
	"strings"
)

// VerificationCodeFormatEnv is the environment variable that selects how verification codes are shown: "emoji" or "text"
// When it's unset, or set to anything else, both are shown
const VerificationCodeFormatEnv = "REVAULTER_VERIFICATION_CODE"

// VerificationCode is a request's verification code, which can be displayed as emojis or as text
type VerificationCode interface {
	Emoji() string
	Text() string
}

// FormatVerificationCode returns a verification code in the format selected with the REVAULTER_VERIFICATION_CODE environment variable
func FormatVerificationCode(code VerificationCode) string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(VerificationCodeFormatEnv))) {
	case "emoji":
		return code.Emoji()
	case "text":
		return code.Text()
	default:
		return code.Emoji() + " (" + code.Text() + ")"
	}
}
