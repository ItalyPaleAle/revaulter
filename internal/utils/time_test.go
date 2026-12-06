package utils

import (
	"testing"

	"github.com/stretchr/testify/require"
)

func TestParseOptionalUnixTime(t *testing.T) {
	tests := map[string]struct {
		value   string
		want    int64
		wantErr bool
	}{
		"empty is not set":   {value: "", want: 0},
		"zero":               {value: "0", want: 0},
		"timestamp":          {value: "1796592711", want: 1796592711},
		"negative":           {value: "-1", wantErr: true},
		"not a number":       {value: "abc", wantErr: true},
		"fractional":         {value: "1.5", wantErr: true},
		"overflows int64":    {value: "99999999999999999999", wantErr: true},
		"surrounding spaces": {value: " 10", wantErr: true},
	}

	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			got, err := ParseOptionalUnixTime(tc.value)
			if tc.wantErr {
				require.Error(t, err)
				return
			}
			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}
