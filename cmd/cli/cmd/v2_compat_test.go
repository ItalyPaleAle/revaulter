package cmd

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/utils"
	"github.com/italypaleale/revaulter/testdata"
)

// Browser decryption of these vectors is tested in client/web/src/lib/v2-compat.test.ts
func TestDecryptJSONAcceptsV290Output(t *testing.T) {
	vectors, err := testdata.LoadV290CompatVectors()
	require.NoError(t, err)
	require.NotEmpty(t, vectors.Operations)

	decode := func(t *testing.T, s string) []byte {
		t.Helper()
		b, err := utils.DecodeBase64String(s)
		require.NoError(t, err)
		return b
	}

	for _, tc := range vectors.Operations {
		t.Run(tc.Name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "ciphertext.json")
			err := os.WriteFile(path, []byte(tc.CLIOutput), 0o600)
			require.NoError(t, err)

			// Clear individual flags so Validate populates them from --json
			f := newDecryptFlagsWithRequired(t)
			f.Algorithm = ""
			f.KeyLabel = ""
			f.Value = ""
			f.Nonce = ""
			f.Tag = ""
			f.JSON = path
			err = f.Validate()
			require.NoError(t, err)

			require.Equal(t, tc.Algorithm, f.Algorithm)
			require.Equal(t, tc.KeyLabel, f.KeyLabel)

			cliOutput := struct {
				Value          string `json:"value"`
				Nonce          string `json:"nonce"`
				Tag            string `json:"tag"`
				AdditionalData string `json:"additionalData"`
			}{}
			err = json.Unmarshal([]byte(tc.CLIOutput), &cliOutput)
			require.NoError(t, err)

			payload := f.InnerPayload()
			require.Equal(t, decode(t, cliOutput.Value), decode(t, payload.Value))
			require.Equal(t, decode(t, cliOutput.Nonce), decode(t, payload.Nonce))
			require.Equal(t, decode(t, cliOutput.Tag), decode(t, payload.Tag))
			require.Equal(t, tc.AdditionalData, base64.RawURLEncoding.EncodeToString(decode(t, payload.AdditionalData)))
		})
	}
}
