package mobile

import (
	"fmt"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// PairingInfo describes a pairing payload before the device joins the account
type PairingInfo struct {
	// Canonical base URL of the server
	Server string
	UserID string
	// Anchor fingerprint the device pins when it joins
	AnchorFingerprint string
	// True if the account is already paired on this device
	AlreadyPaired bool
}

// InspectPairing parses a pairing payload or revaulter://pair/ link without creating keys or contacting the server
// Apps call it to show the server and anchor fingerprint before Join prompts for biometrics
func (c *Client) InspectPairing(payload string) (*PairingInfo, error) {
	p, err := protocolv2.ParsePairingPayload(payload)
	if err != nil {
		return nil, wrapError(fmt.Errorf("%w: %w", errInvalidPairingPayload, err))
	}

	server, err := protocolv2.CanonicalizePairingServer(p.Server)
	if err != nil {
		return nil, wrapError(fmt.Errorf("%w: %w", errInvalidPairingPayload, err))
	}

	existing, err := c.configSnapshot().Accounts.Load(server, p.UserID)
	if err != nil {
		return nil, wrapError(fmt.Errorf("failed to load account: %w", err))
	}

	return &PairingInfo{
		Server:            server,
		UserID:            p.UserID,
		AnchorFingerprint: p.AnchorFingerprint,
		AlreadyPaired:     existing != nil,
	}, nil
}
