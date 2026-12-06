package protocolv2

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
)

// WrappedKeyUpdatePrefix is the domain-separation tag for anchor-signed updates of a passkey's wrapped keys
// A verifier that accepts a signature without the prefix would let an attacker replay a signature from one context into another
const WrappedKeyUpdatePrefix = "revaulter/v2/wrapped-key-update\n"

// WrappedKeyUpdateVersion is the only `v` value the verifier accepts today
// Bump when the canonical body shape changes in a backwards-incompatible way
const WrappedKeyUpdateVersion int64 = 1

// WrappedKeyUpdatePayload is the canonicalized payload the anchor signs to replace the wrapped primary key and wrapped anchor key of a passkey, for example when the password changes
// The signature proves that the browser that sent the new wrappers holds the user's anchor, which a stolen session doesn't
// The challenge is the one of the passkey assertion that authorizes the update, so each signature can be used once only
// The order is critical: client and server must produce identical bytes
type WrappedKeyUpdatePayload struct {
	UserID       string `key:"userId"`
	CredentialID string `key:"credentialId"`
	// WrappedKeyHash of the new wrapped primary key
	WrappedPrimaryKeyHash string `key:"wrappedPrimaryKeyHash"`
	// WrappedKeyHash of the new wrapped anchor key
	WrappedAnchorKeyHash string `key:"wrappedAnchorKeyHash"`
	Challenge            string `key:"challenge"`
	V                    int64  `key:"v"`
}

// CanonicalBody encodes the payload as ordered key=value lines separated by '\n', with no trailing newline
func (p WrappedKeyUpdatePayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// ParseWrappedKeyUpdatePayload parses a canonical body string back into a WrappedKeyUpdatePayload
// The input must list every expected key in the documented order, exactly once, separated by '\n', with no trailing newline
func ParseWrappedKeyUpdatePayload(body string) (WrappedKeyUpdatePayload, error) {
	var p WrappedKeyUpdatePayload
	err := parseTaggedFields(body, &p)
	if err != nil {
		return p, err
	}

	return p, nil
}

// CanonicalWrappedKeyUpdateMessage returns the domain-separated, canonically-encoded message that both anchor legs sign for a wrapped key update
func CanonicalWrappedKeyUpdateMessage(payload *WrappedKeyUpdatePayload) []byte {
	body := payload.CanonicalBody()
	out := make([]byte, len(WrappedKeyUpdatePrefix)+len(body))
	copy(out[0:len(WrappedKeyUpdatePrefix)], WrappedKeyUpdatePrefix)
	copy(out[len(WrappedKeyUpdatePrefix):], body)
	return out
}

// VerifyHybridWrappedKeyUpdate verifies that both legs of the hybrid signature cover the canonical wrapped key update message
//
// SECURITY: This is a consistency check between the supplied pubkeys, payload, and signatures
// Callers MUST take the anchor pubkeys from the user's stored record, and build every payload field from values they trust (the session, the request's wrappers, and the consumed challenge) rather than from the client
func VerifyHybridWrappedKeyUpdate(es384Pub *ecdsa.PublicKey, mldsa87PubBytes []byte, payload *WrappedKeyUpdatePayload, sigEs384, sigMldsa87 []byte) error {
	err := checkTaggedFieldValues(payload)
	if err != nil {
		return err
	}

	msg := CanonicalWrappedKeyUpdateMessage(payload)
	return verifyHybrid(es384Pub, mldsa87PubBytes, msg, sigEs384, sigMldsa87)
}

// WrappedKeyHash returns the base64url-encoded (unpadded) SHA-256 hash of a wrapped key, as it's sent on the wire
func WrappedKeyHash(wrapped string) string {
	h := sha256.Sum256([]byte(wrapped))
	return base64.RawURLEncoding.EncodeToString(h[:])
}
