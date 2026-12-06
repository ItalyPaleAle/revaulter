package revaulter

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// ErrInvalidSignature is returned by the verify operations when a signature does not match the message
var ErrInvalidSignature = errors.New("signature is not valid")

// SigningKey is a public signing key published on the server
// Keys are only returned after the anchor-signed proof that binds them to the user's pinned anchor has been verified, so a compromised server cannot substitute a key of its choosing
type SigningKey struct {
	// Identifier the server assigned to the key
	ID string
	// Logical label the key belongs to
	KeyLabel string
	// Signing algorithm the key is used with
	Algorithm string
	// KeyID is the RFC 7638 JWK thumbprint of the key, which is the same identifier reported in SignResult.SigningKeyID
	KeyID string
	// Parsed public key: *ecdsa.PublicKey for ES256, ES384, and ES512, ed25519.PublicKey for Ed25519 and Ed25519ph, and *mldsa.PublicKey for ML-DSA
	PublicKey crypto.PublicKey
	// Raw JWK returned by the server
	JWK json.RawMessage
}

// VerifyRequest is the request for the [Client.Verify] operation
type VerifyRequest struct {
	// Logical label of the key the message was signed with (required for Client.Verify)
	KeyLabel string
	// Signing algorithm the message was signed with (required for Client.Verify)
	Algorithm string
	// Message the signature covers
	// Exactly one of Message or Digest is required
	Message []byte
	// Pre-computed digest of the message: 32 bytes (SHA-256) for ES256, 48 bytes (SHA-384) for ES384, or 64 bytes (SHA-512) for ES512 and Ed25519ph
	// Ed25519 and ML-DSA signatures cover the message itself, so they cannot be verified from a digest
	Digest []byte
	// Signature to verify: 64, 96, or 132 bytes for ES256, ES384, or ES512 (in the IEEE P1363 r||s form), 64 bytes for Ed25519 and Ed25519ph, and the FIPS 204 encoding for ML-DSA
	Signature []byte
}

// SigningPublicKey retrieves the public signing key published on the server for a key label and algorithm
// Signing keys must be published from the Revaulter web interface: publishing attaches the anchor-signed proof this method verifies before returning the key
// The result can be cached and used with [SigningKey.Verify] to check signatures without contacting the server again
func (c *Client) SigningPublicKey(ctx context.Context, keyLabel string, algorithm string) (*SigningKey, error) {
	keyLabel, err := normalizeKeyLabel(keyLabel)
	if err != nil {
		return nil, err
	}

	algorithm, err = normalizeSigningAlgorithm(algorithm)
	if err != nil {
		return nil, err
	}

	key, err := c.core.SigningPublicKey(ctx, keyLabel, algorithm)
	if err != nil {
		return nil, err
	}

	return &SigningKey{
		ID:        key.ID,
		KeyLabel:  key.KeyLabel,
		Algorithm: key.Algorithm,
		KeyID:     key.KeyID,
		PublicKey: key.PublicKey,
		JWK:       key.JWK,
	}, nil
}

// Verify checks a signature against the public signing key published on the server for the request's key label and algorithm
// Unlike the other operations, verifying does not require the user's approval: it only fetches a public key, then checks the signature locally
// It returns nil if the signature is valid, or an error wrapping [ErrInvalidSignature] if it is not
func (c *Client) Verify(ctx context.Context, req VerifyRequest) error {
	key, err := c.SigningPublicKey(ctx, req.KeyLabel, req.Algorithm)
	if err != nil {
		return err
	}

	return key.Verify(req)
}

// Verify checks a signature against the public key, locally
// The request's KeyLabel and Algorithm are optional: when set, they must match the key's
// It returns nil if the signature is valid, or an error wrapping [ErrInvalidSignature] if it is not
func (k *SigningKey) Verify(req VerifyRequest) (err error) {
	if k == nil || k.PublicKey == nil {
		return errors.New("missing public key")
	}

	algorithm := k.Algorithm
	if algorithm != "" {
		algorithm, err = normalizeSigningAlgorithm(algorithm)
		if err != nil {
			return err
		}
	}
	if req.Algorithm != "" {
		reqAlg, err := normalizeSigningAlgorithm(req.Algorithm)
		if err != nil {
			return err
		}

		// Revaulter derives a different key for each algorithm, so a key only verifies signatures made with its own algorithm
		if algorithm != "" && reqAlg != algorithm {
			return fmt.Errorf("key is for algorithm %q, but the signature was requested for %q", algorithm, reqAlg)
		}
		algorithm = reqAlg
	}
	if algorithm == "" {
		return errors.New("algorithm is required")
	}

	var keyLabel string
	if k.KeyLabel != "" {
		keyLabel, err = normalizeKeyLabel(k.KeyLabel)
		if err != nil {
			return err
		}
	}
	if req.KeyLabel != "" {
		reqLabel, err := normalizeKeyLabel(req.KeyLabel)
		if err != nil {
			return err
		}

		if keyLabel != "" && reqLabel != keyLabel {
			return fmt.Errorf("key is for label %q, but the signature was requested for %q", keyLabel, reqLabel)
		}
	}

	sigSize, err := protocolv2.SigningSignatureSize(algorithm)
	if err != nil {
		return err
	}

	if len(req.Signature) != sigSize {
		return fmt.Errorf("%w: unexpected signature length: got %d bytes, want %d", ErrInvalidSignature, len(req.Signature), sigSize)
	}

	signingInput, err := resolveSigningInput(algorithm, req.Message, req.Digest)
	if err != nil {
		return err
	}

	switch algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512:
		pub, ok := k.PublicKey.(*ecdsa.PublicKey)
		if !ok {
			return fmt.Errorf("public key is not an ECDSA key: %T", k.PublicKey)
		}

		params, _ := protocolv2.ECDSAParameters(algorithm)
		if pub.Curve != params.Curve {
			return fmt.Errorf("public key is not on %s, which %s requires", params.JWKCurve, algorithm)
		}

		// Signatures are in the IEEE P1363 r||s form
		r := new(big.Int).SetBytes(req.Signature[:params.CoordinateSize])
		s := new(big.Int).SetBytes(req.Signature[params.CoordinateSize:])
		if !ecdsa.Verify(pub, signingInput, r, s) {
			return ErrInvalidSignature
		}

	case protocolv2.SigningAlgEd25519:
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("public key is not an Ed25519 key: %T", k.PublicKey)
		}

		if !ed25519.Verify(pub, signingInput, req.Signature) {
			return ErrInvalidSignature
		}

	case protocolv2.SigningAlgEd25519ph:
		pub, ok := k.PublicKey.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("public key is not an Ed25519 key: %T", k.PublicKey)
		}

		// Ed25519ph verifies the SHA-512 digest of the message
		err = ed25519.VerifyWithOptions(pub, signingInput, req.Signature, &ed25519.Options{Hash: crypto.SHA512})
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
		}

	case protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87:
		pub, ok := k.PublicKey.(*mldsa.PublicKey)
		if !ok {
			return fmt.Errorf("public key is not an ML-DSA key: %T", k.PublicKey)
		}

		// Revaulter's ML-DSA signatures are pure ML-DSA with an empty context, whether the browser signed the message or μ
		err = mldsa.Verify(pub, signingInput, req.Signature, nil)
		if err != nil {
			return fmt.Errorf("%w: %w", ErrInvalidSignature, err)
		}

	default:
		return fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	return nil
}
