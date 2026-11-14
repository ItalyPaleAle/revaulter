package protocolv2

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewVerificationCode(t *testing.T) {
	seen := map[VerificationCode]struct{}{}
	counts := map[rune]int{}
	for range 200 {
		code, err := NewVerificationCode()
		require.NoError(t, err)

		parsed, err := ParseVerificationCode(string(code))
		require.NoError(t, err)
		assert.Equal(t, code, parsed)

		seen[code] = struct{}{}
		for _, c := range code {
			counts[c]++
		}
	}

	// With about 31 bits per code, a repeat among 200 codes is unlikely, and many repeats mean the codes aren't random
	assert.Greater(t, len(seen), 195)

	// Every character of the alphabet shows up, and nothing else does
	assert.Len(t, counts, len(verificationCodeAlphabet))
	for c := range counts {
		assert.Contains(t, verificationCodeAlphabet, string(c))
	}
}

func TestVerificationCodeEmojis(t *testing.T) {
	seen := map[string]struct{}{}
	for _, e := range verificationCodeEmojis {
		// Each emoji is a single code point, with no variation selectors or joiners that could render differently across platforms
		assert.Equal(t, 1, utf8.RuneCountInString(e), "emoji %q", e)
		seen[e] = struct{}{}
	}
	assert.Len(t, seen, len(verificationCodeEmojis), "emojis must be unique")
}

func TestVerificationCodeDisplay(t *testing.T) {
	code := VerificationCode("K7F3QX")
	assert.Equal(t, "K7F 3QX", code.Text())
	assert.Equal(t, "🐙 🐷 🔥", code.Emoji())

	emojis := strings.Split(code.Emoji(), " ")
	require.Len(t, emojis, verificationCodeEmojiCount)
	for _, e := range emojis {
		assert.Contains(t, verificationCodeEmojis, e)
	}

	// An invalid code displays as nothing
	assert.Empty(t, VerificationCode("").Text())
	assert.Empty(t, VerificationCode("").Emoji())
	assert.Empty(t, VerificationCode("K7F3Q!").Emoji())

	// The letter O is read as 0
	assert.Equal(t, "K7F 3Q0", VerificationCode("K7F3QO").Text())
	assert.Equal(t, VerificationCode("K7F3Q0").Emoji(), VerificationCode("k7f3qo").Emoji())
}

func TestParseVerificationCode(t *testing.T) {
	code, err := ParseVerificationCode("k7f3qo")
	require.NoError(t, err)
	assert.Equal(t, VerificationCode("K7F3Q0"), code)

	for _, input := range []string{"", "K7F3Q!", "K7F3é"} {
		code, err = ParseVerificationCode(input)
		require.Error(t, err)
		assert.Empty(t, code)
	}
}
