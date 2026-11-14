package protocolv2

import (
	"crypto/rand"
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// VerificationCodeLength is the number of characters in a verification code
const VerificationCodeLength = 6

// verificationCodeAlphabet contains the characters of a verification code: digits and uppercase letters, except O, which looks like 0
const verificationCodeAlphabet = "0123456789ABCDEFGHIJKLMNPQRSTUVWXYZ"

// verificationCodeEmojiCount is the number of emojis a verification code is displayed with
const verificationCodeEmojiCount = 3

// verificationCodeEmojis are the emojis a verification code is displayed with
// Each emoji stands for 6 bits of the code, so there are exactly 64
// The web client has the same list, in client/web/src/lib/verification-code.ts
var verificationCodeEmojis = [64]string{
	"🐶", "🐱", "🐰", "🦊", "🐻", "🐼", "🐨", "🦁", "🐮", "🐷", "🐸", "🐵", "🐧", "🐢", "🐙", "🦋",
	"🍎", "🍋", "🍌", "🍉", "🍇", "🍓", "🍒", "🍍", "🥕", "🌽", "🍄", "🍕", "🍔", "🍩", "🧀", "🥐",
	"🌵", "🌲", "🌻", "🌹", "🍀", "🍁", "🌙", "⭐", "🌈", "🔥", "💧", "⚡", "🌍", "⛄", "🌊", "🌋",
	"🎈", "🎁", "🔑", "🔔", "🎸", "🥁", "📚", "🔨", "⚓", "🚗", "🚲", "🚀", "⛵", "🏠", "⏰", "💡",
}

// VerificationCode is a random code that the requester puts inside the end-to-end encrypted request payload, and shows to the user
// The web client shows the same code on the request, so the user can check that the request they approve is the one they made
// The server can't read the payload, so it can't put the code on a request it made up
type VerificationCode string

// NewVerificationCode returns a new random verification code
func NewVerificationCode() (VerificationCode, error) {
	// Bytes at or above the largest multiple of the alphabet's size are skipped, so every character is equally likely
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

// Text returns the code as text, in two groups of 3 characters
// It returns an empty string if the code isn't valid
func (c VerificationCode) Text() string {
	code, err := ParseVerificationCode(string(c))
	if err != nil {
		return ""
	}

	return string(code[:VerificationCodeLength/2]) + " " + string(code[VerificationCodeLength/2:])
}

// Emoji returns the code as 3 emojis, separated by spaces
// It returns an empty string if the code isn't valid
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
