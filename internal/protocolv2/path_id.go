package protocolv2

// IsPathSafeID reports whether id can be placed in a URL
// Allows base64url characters only
func IsPathSafeID(id string) bool {
	if id == "" || len(id) > 128 {
		return false
	}

	for i := range len(id) {
		ch := id[i]
		switch {
		case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z', ch >= '0' && ch <= '9', ch == '-', ch == '_':
			// Allowed character
		default:
			return false
		}
	}

	return true
}
