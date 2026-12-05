package clientcore

import (
	"context"
	"fmt"
	"io"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// ComputeMLDSAMu reads the message to sign from r, and returns μ, the value of an ML-DSA sign request
// μ is computed from the message and the public key the server stores for the label and algorithm, so the message can be of any size and never leaves this machine
// The user must have created the key in the web UI: otherwise, the error wraps ErrSigningKeyNotCreated
func (c *Client) ComputeMLDSAMu(ctx context.Context, keyLabel string, algorithm string, r io.Reader) ([]byte, error) {
	pub, err := c.MLDSAPublicKeyForMu(ctx, keyLabel, algorithm)
	if err != nil {
		return nil, err
	}

	h, err := protocolv2.NewMLDSAMuHasher(pub)
	if err != nil {
		return nil, err
	}

	_, err = io.Copy(h, r)
	if err != nil {
		return nil, fmt.Errorf("failed to read input: %w", err)
	}

	return h.Sum()
}
