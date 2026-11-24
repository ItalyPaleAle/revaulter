package protocolv2

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestIsPathSafeID(t *testing.T) {
	valid := []string{
		"3f1c2a7e-5b6d-4e8f-9a0b-1c2d3e4f5a6b",
		"s1",
		"Bb1ZbmC0Dz2LwT9rvbKcUqg0sQeA8r0hW3l0Gj8mF_c",
		strings.Repeat("a", 128),
	}
	for _, id := range valid {
		assert.True(t, IsPathSafeID(id), id)
	}

	invalid := []string{"", ".", "..", "../pubkey", "a/b", "a?b=c", "a#b", "a%2Fb", "a b", "a.b", strings.Repeat("a", 129)}
	for _, id := range invalid {
		assert.False(t, IsPathSafeID(id), id)
	}
}
