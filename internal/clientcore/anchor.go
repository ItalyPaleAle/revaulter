package clientcore

import (
	"context"
	"crypto/ecdsa"
	"errors"
	"fmt"
	"log/slog"
	"net/http"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// PubkeyResponse mirrors the server's GET /v2/request/pubkey response
type PubkeyResponse struct {
	UserID           string `json:"userId"`
	RequestEncAlg    string `json:"requestEncAlg"`
	RequestEncPubkey string `json:"requestEncPubkey"`

	AnchorEs384PublicKey         string `json:"anchorEs384PublicKey"`
	AnchorMldsa87PublicKey       string `json:"anchorMldsa87PublicKey"`
	PubkeyBundleSignatureEs384   string `json:"pubkeyBundleSignatureEs384"`
	PubkeyBundleSignatureMldsa87 string `json:"pubkeyBundleSignatureMldsa87"`

	// PubkeyBundleVersion is the version of the bundle format the signatures cover
	// Servers from releases before v3 send 2, or omit it
	PubkeyBundleVersion int64 `json:"pubkeyBundleVersion"`
}

func (resp *PubkeyResponse) checkVersion() error {
	switch {
	case resp.PubkeyBundleVersion < protocolv2.PubkeyBundleVersion:
		return errors.New("the server is from an older Revaulter release than this client, so upgrade the server, or use a client from the same release")
	case resp.PubkeyBundleVersion > protocolv2.PubkeyBundleVersion:
		return fmt.Errorf("the server uses pubkey bundle version %d, which this client doesn't support, so upgrade the client", resp.PubkeyBundleVersion)
	default:
		return nil
	}
}

// PinnedAnchor carries the anchor identity that was confirmed against the trust store
// Callers use it to verify anchor-signed material, so the keys here must always be the ones that survived the pin check
type PinnedAnchor struct {
	UserID          string
	Es384Pub        *ecdsa.PublicKey
	Mldsa87PubBytes []byte
}

// FetchPubkeyBundle retrieves the user's static public keys and the hybrid anchor bundle from the server
// The response is not verified: use VerifyAndPinAnchor for that
func (c *Client) FetchPubkeyBundle(ctx context.Context) (*PubkeyResponse, error) {
	req, err := c.newRequest(ctx, http.MethodGet, "pubkey", nil)
	if err != nil {
		return nil, err
	}

	resp := &PubkeyResponse{}
	err = c.doJSON(req, resp)
	if err != nil {
		return nil, err
	}

	switch {
	case c.userID != "" && resp.UserID != c.userID:
		// The server should never return the keys of a different user than the one the client asked for, but refuse them if it does
		return nil, fmt.Errorf("server returned the public keys of user %q, but the client is configured for user %q", resp.UserID, c.userID)
	case c.pinnedUserID != "" && resp.UserID != c.pinnedUserID:
		// Either the credential is for another user, or the server is answering for a user of its choice
		// The error doesn't repeat the user ID the server sent, so it can't be copied into the configuration
		return nil, fmt.Errorf("%w because the credential isn't for user %q, whose anchor is pinned for %s - if it's for another user, use the ID shown in the web UI under Settings → User", ErrUserIDRequired, c.pinnedUserID, c.server)
	}

	return resp, nil
}

// TrustStorePath returns the path of the trust store used by the client, resolving the default when not configured
func (c *Client) TrustStorePath() (string, error) {
	return ResolveTrustStorePath(c.trustStorePath)
}

// verifyAndPinResponse checks the anchor bundle in resp against the expected fingerprint, or against the trust store, pinning it on first contact
// It returns nil when anchor pinning is disabled
func (c *Client) verifyAndPinResponse(resp *PubkeyResponse) (*PinnedAnchor, error) {
	if c.noTrustStore {
		c.log.Warn("Skipping anchor pinning and hybrid bundle verification because the trust store is disabled")
		return nil, nil
	}

	var err error
	if c.anchorFingerprint != "" {
		err = c.verifyExpectedFingerprint(resp)
	} else {
		err = c.verifyWithTrustStore(resp)
	}
	if err != nil {
		return nil, err
	}

	// Re-parse from the wire values, which have just been confirmed against the pinned anchor
	es384Pub, mldsa87PubBytes, err := ParseAnchorPubkeysFromWire(resp.AnchorEs384PublicKey, resp.AnchorMldsa87PublicKey)
	if err != nil {
		return nil, fmt.Errorf("invalid anchor public key: %w", err)
	}

	return &PinnedAnchor{
		UserID:          resp.UserID,
		Es384Pub:        es384Pub,
		Mldsa87PubBytes: mldsa87PubBytes,
	}, nil
}

// verifyExpectedFingerprint checks the anchor bundle in resp against the fingerprint the client is configured with
// The pin only lives in memory, so nothing is read from or written to disk
func (c *Client) verifyExpectedFingerprint(resp *PubkeyResponse) error {
	ts := &TrustStore{
		Entries: make(map[string]TrustStoreEntry, 1),
	}
	_, err := ts.PinFingerprint(c.server, resp.UserID, c.anchorFingerprint, false)
	if err != nil {
		return err
	}

	// Without a confirmer, an anchor that doesn't match the fingerprint is refused
	_, err = VerifyAndPinAnchor(c.server, resp, ts, nil)
	if err != nil {
		return fmt.Errorf("anchor check against the expected fingerprint failed: %w", err)
	}

	return nil
}

// verifyWithTrustStore checks the anchor bundle in resp against the trust store, pinning it on first contact
func (c *Client) verifyWithTrustStore(resp *PubkeyResponse) error {
	path, err := c.TrustStorePath()
	if err != nil {
		return err
	}

	ts, err := LoadTrustStore(path)
	if err != nil {
		return err
	}

	changed, err := VerifyAndPinAnchor(c.server, resp, ts, c.confirmAnchor)
	if err != nil {
		return fmt.Errorf("anchor trust check failed: %w", err)
	}

	if changed {
		err = SaveTrustStore(c.log, path, ts)
		if err != nil {
			return fmt.Errorf("save trust store: %w", err)
		}

		c.log.Info("Saved the anchor pin to the trust store", slog.String("trustStore", path))
	}

	return nil
}

// VerifyAnchorTrust fetches the server's anchor bundle and checks it against the trust store, pinning it on first contact
// It returns nil when anchor pinning is disabled
func (c *Client) VerifyAnchorTrust(ctx context.Context) (*PinnedAnchor, error) {
	if c.noTrustStore {
		c.log.Warn("Skipping anchor pinning, hybrid bundle verification, and signing key publication proof checks because the trust store is disabled")
		return nil, nil
	}

	resp, err := c.FetchPubkeyBundle(ctx)
	if err != nil {
		return nil, fmt.Errorf("fetch server pubkey bundle: %w", err)
	}

	return c.verifyAndPinResponse(resp)
}

// userPublicKeys carries the user's static request-encryption public key
type userPublicKeys struct {
	UserID     string
	RequestEnc *mlkem1024p384.PublicKey
}

// fetchAndVerifyUserPubkeys fetches and verifies the user's request public key and anchor bundle, pinning the anchor on first contact
func (c *Client) fetchAndVerifyUserPubkeys(ctx context.Context) (*userPublicKeys, error) {
	resp, err := c.FetchPubkeyBundle(ctx)
	if err != nil {
		return nil, err
	}

	err = resp.checkVersion()
	if err != nil {
		return nil, err
	}
	if resp.RequestEncAlg != protocolv2.TransportAlg {
		return nil, fmt.Errorf("unsupported requestEncAlg %q: the server may be from a different Revaulter release", resp.RequestEncAlg)
	}

	requestEncPub, err := ParseRequestEncPubkey(resp.RequestEncPubkey)
	if err != nil {
		return nil, err
	}

	_, err = c.verifyAndPinResponse(resp)
	if err != nil {
		return nil, err
	}

	return &userPublicKeys{
		UserID:     resp.UserID,
		RequestEnc: requestEncPub,
	}, nil
}

// ParseRequestEncPubkey decodes a canonical unpadded base64url MLKEM1024-P384 public key and validates it
func ParseRequestEncPubkey(b64 string) (*mlkem1024p384.PublicKey, error) {
	if b64 == "" {
		return nil, errors.New("the server did not return the user's request public key")
	}

	b, err := utils.DecodeBase64URLCanonical(b64)
	if err != nil {
		return nil, fmt.Errorf("invalid request public key encoding: %w", err)
	}

	pub, err := mlkem1024p384.NewPublicKey(b)
	if err != nil {
		return nil, fmt.Errorf("invalid request public key: %w", err)
	}

	return pub, nil
}

// VerifyAndPinAnchor validates the hybrid anchor bundle in resp, verifies both signatures, then checks or pins the anchor in ts
// It also checks the request public keys against the ones recorded with the pin, recording them if the pin doesn't have them yet
// Returns changed=true when the trust store was modified (the caller must save it in that case)
func VerifyAndPinAnchor(server string, resp *PubkeyResponse, ts *TrustStore, confirm ConfirmAnchorFunc) (changed bool, err error) {
	if len(resp.AnchorEs384PublicKey) == 0 || resp.AnchorMldsa87PublicKey == "" ||
		resp.PubkeyBundleSignatureEs384 == "" || resp.PubkeyBundleSignatureMldsa87 == "" {
		return false, errors.New("server did not return a hybrid anchor bundle - refusing to proceed (use --no-trust-store to override)")
	}

	if resp.UserID == "" {
		return false, errors.New("server did not return userId - refusing to proceed (use --no-trust-store to override)")
	}

	es384Pub, mldsa87PubBytes, err := ParseAnchorPubkeysFromWire(resp.AnchorEs384PublicKey, resp.AnchorMldsa87PublicKey)
	if err != nil {
		return false, fmt.Errorf("invalid anchor public key: %w", err)
	}

	// Verify both halves of the hybrid bundle signature against the server-provided anchor pubkeys
	// The subsequent pin check catches anchor rotation
	// This catches a server that serves a corrupt or mismatched bundle
	es384JWK, err := protocolv2.ParseECP384PublicJWKCanonicalBody(resp.AnchorEs384PublicKey)
	if err != nil {
		return false, fmt.Errorf("invalid anchorEs384PublicKey: %w", err)
	}

	sigEs, sigMl, err := DecodeHybridSignatures(resp.PubkeyBundleSignatureEs384, resp.PubkeyBundleSignatureMldsa87)
	if err != nil {
		return false, fmt.Errorf("invalid pubkey bundle signature: %w", err)
	}

	err = resp.checkVersion()
	if err != nil {
		return false, err
	}
	if resp.RequestEncAlg != protocolv2.TransportAlg {
		return false, fmt.Errorf("unsupported requestEncAlg %q: the server may be from a different Revaulter release", resp.RequestEncAlg)
	}

	// Validate the request key before pinning so an unusable key is never recorded in the trust store
	_, err = ParseRequestEncPubkey(resp.RequestEncPubkey)
	if err != nil {
		return false, err
	}

	bundlePayload := &protocolv2.PubkeyBundlePayload{
		UserID:                 resp.UserID,
		RequestEncAlg:          resp.RequestEncAlg,
		RequestEncPubkey:       resp.RequestEncPubkey,
		AnchorEs384Crv:         es384JWK.Crv,
		AnchorEs384Kty:         es384JWK.Kty,
		AnchorEs384X:           es384JWK.X,
		AnchorEs384Y:           es384JWK.Y,
		AnchorMldsa87PublicKey: resp.AnchorMldsa87PublicKey,
		V:                      protocolv2.PubkeyBundleVersion,
	}
	err = protocolv2.VerifyHybridBundle(es384Pub, mldsa87PubBytes, bundlePayload, sigEs, sigMl)
	if err != nil {
		return false, fmt.Errorf("pubkey bundle signature verification failed: %w", err)
	}

	anchorChanged, err := ts.CheckOrPinAnchor(
		server, resp.UserID,
		es384Pub, resp.AnchorEs384PublicKey,
		resp.AnchorMldsa87PublicKey, mldsa87PubBytes,
		confirm,
	)
	if err != nil {
		return false, err
	}

	// The bundle signature verified above covers these exact strings
	keysChanged, err := ts.checkOrRecordRequestKey(server, resp.UserID, requestKeyHash(resp.RequestEncPubkey))
	if err != nil {
		return false, err
	}

	return anchorChanged || keysChanged, nil
}

// ParseAnchorPubkeysFromWire decodes the client-facing wire form of the hybrid anchor
func ParseAnchorPubkeysFromWire(es384JWK string, mldsa87PubB64 string) (*ecdsa.PublicKey, []byte, error) {
	jwk, err := protocolv2.ParseECP384PublicJWKCanonicalBody(es384JWK)
	if err != nil {
		return nil, nil, fmt.Errorf("ES384 JWK: %w", err)
	}

	ecdsaPub, err := jwk.ToECDSAPublicKey()
	if err != nil {
		return nil, nil, fmt.Errorf("ES384 pubkey: %w", err)
	}

	mldsa87PubBytes, err := utils.DecodeBase64URLCanonical(mldsa87PubB64)
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 pubkey base64: %w", err)
	}

	if len(mldsa87PubBytes) != protocolv2.MLDSA87PublicKeySize {
		return nil, nil, fmt.Errorf("ML-DSA-87 pubkey: expected %d bytes, got %d", protocolv2.MLDSA87PublicKeySize, len(mldsa87PubBytes))
	}

	return ecdsaPub, mldsa87PubBytes, nil
}

// DecodeHybridSignatures decodes base64url-encoded ES384 + ML-DSA-87 signatures and validates their sizes
func DecodeHybridSignatures(es384B64, mldsa87B64 string) (sigEs, sigMl []byte, err error) {
	sigEs, err = protocolv2.DecodeBase64Signature(es384B64, protocolv2.ES384SignatureSize)
	if err != nil {
		return nil, nil, fmt.Errorf("ES384 sig: %w", err)
	}
	sigMl, err = protocolv2.DecodeBase64Signature(mldsa87B64, protocolv2.MLDSA87SignatureSize)
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA-87 sig: %w", err)
	}
	return sigEs, sigMl, nil
}
