//go:build unit

package testdata

import (
	_ "embed"
	"encoding/json"
	"fmt"
)

//go:embed v2.9.0-compat-vectors.json
var v290CompatVectorsJSON []byte

// V290OperationVector is the result of an encrypt operation made by v2.9.0, with the output revaulter-cli v2.9.0 printed for it
// Binary values are base64url-encoded
type V290OperationVector struct {
	Name           string `json:"name"`
	UserID         string `json:"userId"`
	PrimaryKey     string `json:"primaryKey"`
	KeyLabel       string `json:"keyLabel"`
	Algorithm      string `json:"algorithm"`
	OperationKey   string `json:"operationKey"`
	Plaintext      string `json:"plaintext"`
	AdditionalData string `json:"additionalData"`
	CLIOutput      string `json:"cliOutput"`
}

// V290EditFileVector is a file written by revaulter-edit v2.9.0
// Binary values are base64url-encoded
type V290EditFileVector struct {
	UserID       string `json:"userId"`
	PrimaryKey   string `json:"primaryKey"`
	KeyLabel     string `json:"keyLabel"`
	Algorithm    string `json:"algorithm"`
	OperationKey string `json:"operationKey"`
	ContentKey   string `json:"contentKey"`
	Server       string `json:"server"`
	Plaintext    string `json:"plaintext"`
	File         string `json:"file"`
}

// V290CompatVectors holds data encrypted by the v2.9.0 release, which later releases must still decrypt
// The TypeScript suite in client/web/src/lib/v2-compat.test.ts reads the same file
type V290CompatVectors struct {
	Operations []V290OperationVector `json:"operations"`
	EditFile   V290EditFileVector    `json:"editFile"`
}

// LoadV290CompatVectors parses the embedded v2.9.0 compatibility vectors
func LoadV290CompatVectors() (V290CompatVectors, error) {
	var v V290CompatVectors
	err := json.Unmarshal(v290CompatVectorsJSON, &v)
	if err != nil {
		return V290CompatVectors{}, fmt.Errorf("failed to parse the v2.9.0 compatibility vectors: %w", err)
	}

	return v, nil
}
