package protocolv2

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

const VerificationCodeLength = 6

// verificationCodeAlphabet omits 'O' to avoid confusion with '0'
const verificationCodeAlphabet = "0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ"

const verificationCodeEmojiCount = 3

// verificationCodeEmojis maps each 6-bit chunk to an emoji (must match client/web/src/lib/verification-code.ts)
var verificationCodeEmojis = [64]string{
	"🐶", "🐱", "🐰", "🦊", "🐻", "🐼", "🐨", "🦁", "🐮", "🐷", "🐸", "🐵", "🐧", "🐢", "🐙", "🦋",
	"🍎", "🍋", "🍌", "🍉", "🍇", "🍓", "🍒", "🍍", "🥕", "🌽", "🍄", "🍕", "🍔", "🍩", "🧀", "🥐",
	"🌵", "🌲", "🌻", "🌹", "🍀", "🍁", "🌙", "⭐", "🌈", "🔥", "💧", "⚡", "🌍", "⛄", "🌊", "🌋",
	"🎈", "🎁", "🔑", "🔔", "🎸", "🥁", "📚", "🔨", "⚓", "🚗", "🚲", "🚀", "⛵", "🏠", "⏰", "💡",
}

// VerificationCode is a short E2EE-bound code shown by both the requester and web client so the user can confirm they match
type VerificationCode string

func NewVerificationCode() (VerificationCode, error) {
	// Rejection-sample bytes >= limit to avoid modulo bias
	const limit = 256 - 256%len(verificationCodeAlphabet)

	code := make([]byte, 0, VerificationCodeLength)
	buf := make([]byte, VerificationCodeLength)
	for len(code) < VerificationCodeLength {
		_, err := rand.Read(buf)
		if err != nil {
			return "", err
		}

		for _, b := range buf {
			if int(b) >= limit {
				continue
			}

			code = append(code, verificationCodeAlphabet[int(b)%len(verificationCodeAlphabet)])
			if len(code) == VerificationCodeLength {
				break
			}
		}
	}

	return VerificationCode(code), nil
}

// ParseVerificationCode validates a verification code and returns it in its canonical, uppercase form
// Codes are case-insensitive and the letter O is read as 0
func ParseVerificationCode(s string) (VerificationCode, error) {
	code, err := parseVerificationCode(s)
	if err != nil {
		return "", err
	}

	return VerificationCode(code[:]), nil
}

func parseVerificationCode(s string) ([VerificationCodeLength]byte, error) {
	var code [VerificationCodeLength]byte
	if len(s) != VerificationCodeLength {
		return code, fmt.Errorf("verification code must be %d characters long", VerificationCodeLength)
	}

	for i := range code {
		c := s[i]
		// Convert to uppercase
		if c >= 'a' && c <= 'z' {
			c -= 'a' - 'A'
		}

		// Treat the letter O the same as number 0
		if c == 'O' {
			c = '0'
		}
		code[i] = c

		if strings.IndexByte(verificationCodeAlphabet, c) < 0 {
			return code, errors.New("verification code contains an invalid character")
		}
	}

	return code, nil
}

// Text formats the code as "XXX XXX", or returns "" if invalids
func (c VerificationCode) Text() string {
	code, err := ParseVerificationCode(string(c))
	if err != nil {
		return ""
	}

	return string(code[:VerificationCodeLength/2]) + " " + string(code[VerificationCodeLength/2:])
}

// Emoji formats the code as 3 space-separated emojis, or returns "" if invalid
func (c VerificationCode) Emoji() string {
	code, err := parseVerificationCode(string(c))
	if err != nil {
		return ""
	}

	// Read the code as a number in base 35, then take 6 bits for each emoji, starting from the lowest ones
	var n uint64
	for i := range code {
		digit := strings.IndexByte(verificationCodeAlphabet, code[i])
		if digit < 0 {
			// Can't happen, because the code was validated
			return ""
		}

		n = n*uint64(len(verificationCodeAlphabet)) + uint64(digit)
	}

	var emojis strings.Builder
	emojis.Grow(verificationCodeEmojiCount*utf8.UTFMax + verificationCodeEmojiCount - 1)
	for i := range verificationCodeEmojiCount {
		if i > 0 {
			emojis.WriteByte(' ')
		}

		emojis.WriteString(verificationCodeEmojis[n%uint64(len(verificationCodeEmojis))])
		n /= uint64(len(verificationCodeEmojis))
	}

	return emojis.String()
}
