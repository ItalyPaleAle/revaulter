package utils

import (
	"errors"
	"strconv"
)

// ParseOptionalUnixTime parses a Unix timestamp in seconds, such as a query parameter
// An empty value returns 0, which callers treat as not set
func ParseOptionalUnixTime(value string) (int64, error) {
	if value == "" {
		return 0, nil
	}

	n, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, err
	}
	if n < 0 {
		return 0, errors.New("unix time must not be negative")
	}

	return n, nil
}
