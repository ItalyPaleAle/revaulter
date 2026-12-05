package cryptocore

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"strings"

	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// anchorSecretPrefix starts the serialized anchor secret, so blobs from other contexts are rejected
// #nosec G101 -- domain-separation prefix, not a credential
const anchorSecretPrefix = "revaulter/v2/anchor-secret\nv=1\n"

// MaxWrappedAnchorKeyLength bounds a base64url-encoded wrapped anchor envelope before decoding
const MaxWrappedAnchorKeyLength = 8 << 10

// mldsa87SeedSize is the size of the ML-DSA-87 seed the anchor secret stores
const mldsa87SeedSize = 32

// p384CoordinateSize is the size of a P-384 coordinate, and half of a raw ES384 signature
const p384CoordinateSize = 48

// HybridSignature is a pair of anchor signatures over the same message, each base64url-encoded
// Verifiers require both
type HybridSignature struct {
	ES384   string
	MLDSA87 string
}

// Anchor is the user's long-lived identity root: an ES384 key and an ML-DSA-87 key that sign together
// The web client creates it at signup, and every other client gets it through the wrapped anchor key
type Anchor struct {
	// secret is the serialized form, kept so re-wrapping preserves the web client's bytes
	secret  []byte
	es384   *ecdsa.PrivateKey
	mldsa87 *mldsa.PrivateKey
}

// GenerateAnchor creates a new anchor
// Only the web client creates accounts, so this is for tests and tools
func GenerateAnchor() (*Anchor, error) {
	es384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ES384 key: %w", err)
	}

	pkcs8, err := x509.MarshalPKCS8PrivateKey(es384)
	if err != nil {
		return nil, fmt.Errorf("failed to encode the ES384 key: %w", err)
	}
	defer clear(pkcs8)

	seed := make([]byte, mldsa87SeedSize)
	defer clear(seed)
	_, err = rand.Read(seed)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the ML-DSA-87 seed: %w", err)
	}

	secret := serializeAnchorSecret(pkcs8, seed)
	defer clear(secret)

	return ParseAnchorSecret(secret)
}

// serializeAnchorSecret encodes the anchor secret as the prefix, then the ES384 PKCS #8 key and the ML-DSA-87 seed, each after its big-endian uint32 length
func serializeAnchorSecret(pkcs8 []byte, seed []byte) []byte {
	if uint64(len(pkcs8)) > math.MaxUint32 || uint64(len(seed)) > math.MaxUint32 {
		panic("anchor secret component exceeds uint32")
	}

	out := make([]byte, 0, len(anchorSecretPrefix)+4+len(pkcs8)+4+len(seed))
	out = append(out, anchorSecretPrefix...)
	// #nosec G115 -- bounds checked above
	out = binary.BigEndian.AppendUint32(out, uint32(len(pkcs8)))
	out = append(out, pkcs8...)
	// #nosec G115 -- bounds checked above
	out = binary.BigEndian.AppendUint32(out, uint32(len(seed)))
	out = append(out, seed...)
	return out
}

// ParseAnchorSecret parses a serialized anchor secret, as the web client's serializeAnchorSecret produces it
// Mirrors parseAnchorSecret in client/web/src/lib/crypto-anchor.ts
func ParseAnchorSecret(secret []byte) (*Anchor, error) {
	rest, ok := bytes.CutPrefix(secret, []byte(anchorSecretPrefix))
	if !ok {
		return nil, errors.New("the anchor secret has an invalid prefix")
	}

	pkcs8, rest, err := readLengthPrefixed(rest)
	if err != nil {
		return nil, fmt.Errorf("the anchor secret is truncated (ES384 key): %w", err)
	}
	seed, rest, err := readLengthPrefixed(rest)
	if err != nil {
		return nil, fmt.Errorf("the anchor secret is truncated (ML-DSA-87 seed): %w", err)
	}
	if len(seed) != mldsa87SeedSize {
		return nil, fmt.Errorf("the anchor secret's ML-DSA-87 seed must be %d bytes, got %d", mldsa87SeedSize, len(seed))
	}
	if len(rest) != 0 {
		return nil, errors.New("the anchor secret has trailing data")
	}

	parsed, err := x509.ParsePKCS8PrivateKey(pkcs8)
	if err != nil {
		return nil, fmt.Errorf("the anchor secret's ES384 key is invalid: %w", err)
	}
	es384, ok := parsed.(*ecdsa.PrivateKey)
	if !ok || es384.Curve != elliptic.P384() {
		return nil, errors.New("the anchor secret's ES384 key is not a P-384 key")
	}

	mldsa87, err := mldsa.NewPrivateKey(mldsa.MLDSA87(), seed)
	if err != nil {
		return nil, fmt.Errorf("the anchor secret's ML-DSA-87 seed is invalid: %w", err)
	}

	return &Anchor{
		secret:  bytes.Clone(secret),
		es384:   es384,
		mldsa87: mldsa87,
	}, nil
}

func readLengthPrefixed(b []byte) (value []byte, rest []byte, err error) {
	if len(b) < 4 {
		return nil, nil, errors.New("missing length")
	}

	n := binary.BigEndian.Uint32(b)
	b = b[4:]
	if uint64(n) > uint64(len(b)) {
		return nil, nil, errors.New("length is past the end")
	}

	return b[:n], b[n:], nil
}

// Secret returns a copy of the serialized anchor secret
func (a *Anchor) Secret() []byte {
	if a == nil {
		return nil
	}

	return bytes.Clone(a.secret)
}

// ES384PublicJWK returns the public ES384 key as a JWK
func (a *Anchor) ES384PublicJWK() (protocolv2.ECP384PublicJWK, error) {
	if a == nil || a.es384 == nil {
		return protocolv2.ECP384PublicJWK{}, errors.New("the anchor is missing")
	}

	return protocolv2.ECP384PublicJWKFromECDSA(&a.es384.PublicKey)
}

// ES384PublicKey returns a copy of the public ES384 key
func (a *Anchor) ES384PublicKey() *ecdsa.PublicKey {
	if a == nil || a.es384 == nil {
		return nil
	}

	pub := a.es384.PublicKey
	return &pub
}

// MLDSA87PublicKey returns the encoded public ML-DSA-87 key
func (a *Anchor) MLDSA87PublicKey() []byte {
	if a == nil || a.mldsa87 == nil {
		return nil
	}

	return a.mldsa87.PublicKey().Bytes()
}

// Fingerprint returns the anchor fingerprint that clients pin and users compare
func (a *Anchor) Fingerprint() (string, error) {
	if a == nil || a.es384 == nil || a.mldsa87 == nil {
		return "", errors.New("the anchor is missing")
	}

	return protocolv2.AnchorFingerprint(&a.es384.PublicKey, a.MLDSA87PublicKey())
}

// PubkeyBundle returns the pubkey bundle payload that binds the user's request key to this anchor
func (a *Anchor) PubkeyBundle(userID string, requestEncPublicKey string) (*protocolv2.PubkeyBundlePayload, error) {
	jwk, err := a.ES384PublicJWK()
	if err != nil {
		return nil, err
	}

	return &protocolv2.PubkeyBundlePayload{
		UserID:                 userID,
		RequestEncAlg:          protocolv2.TransportAlg,
		RequestEncPubkey:       requestEncPublicKey,
		AnchorEs384Crv:         jwk.Crv,
		AnchorEs384Kty:         jwk.Kty,
		AnchorEs384X:           jwk.X,
		AnchorEs384Y:           jwk.Y,
		AnchorMldsa87PublicKey: base64.RawURLEncoding.EncodeToString(a.MLDSA87PublicKey()),
		V:                      protocolv2.PubkeyBundleVersion,
	}, nil
}

// SignAttestationV2 signs a v2 credential attestation, which every new credential uses
func (a *Anchor) SignAttestationV2(payload *protocolv2.AttestationPayloadV2) (HybridSignature, error) {
	if payload == nil {
		return HybridSignature{}, errors.New("the attestation payload is missing")
	}
	err := protocolv2.CheckTaggedFieldValues(payload)
	if err != nil {
		return HybridSignature{}, err
	}

	return a.sign(protocolv2.CanonicalAttestationMessageV2(payload))
}

// SignPubkeyBundle signs the pubkey bundle
func (a *Anchor) SignPubkeyBundle(payload *protocolv2.PubkeyBundlePayload) (HybridSignature, error) {
	if payload == nil {
		return HybridSignature{}, errors.New("the pubkey bundle payload is missing")
	}
	err := protocolv2.CheckTaggedFieldValues(payload)
	if err != nil {
		return HybridSignature{}, err
	}

	return a.sign(protocolv2.CanonicalPubkeyBundleMessage(payload))
}

// SignSigningKeyPublication signs the publication of a signing key
func (a *Anchor) SignSigningKeyPublication(payload *protocolv2.SigningKeyPublicationPayload) (HybridSignature, error) {
	if payload == nil {
		return HybridSignature{}, errors.New("the publication payload is missing")
	}
	err := protocolv2.CheckTaggedFieldValues(payload)
	if err != nil {
		return HybridSignature{}, err
	}

	return a.sign(protocolv2.CanonicalSigningKeyPublicationMessage(payload))
}

// SignWrappedKeyUpdate signs the replacement of a credential's wrapped keys
// The server rebuilds the payload from the wrappers it receives and the challenge of the confirmation, so only the signatures are sent
// Mirrors signWrappedKeyUpdateHybrid in client/web/src/lib/crypto-anchor.ts
func (a *Anchor) SignWrappedKeyUpdate(userID string, credentialID string, wrappedPrimaryKey string, wrappedAnchorKey string, challenge string) (HybridSignature, error) {
	if challenge == "" {
		return HybridSignature{}, errors.New("the confirmation challenge is missing")
	}
	payload := protocolv2.WrappedKeyUpdatePayload{
		UserID:                userID,
		CredentialID:          credentialID,
		WrappedPrimaryKeyHash: protocolv2.WrappedKeyHash(wrappedPrimaryKey),
		WrappedAnchorKeyHash:  protocolv2.WrappedKeyHash(wrappedAnchorKey),
		Challenge:             challenge,
		V:                     protocolv2.WrappedKeyUpdateVersion,
	}
	err := protocolv2.CheckTaggedFieldValues(&payload)
	if err != nil {
		return HybridSignature{}, err
	}

	return a.sign(protocolv2.CanonicalWrappedKeyUpdateMessage(&payload))
}

// sign signs msg with both anchor keys: ES384 as raw r||s over SHA-384, and pure ML-DSA-87 with an empty context
func (a *Anchor) sign(msg []byte) (HybridSignature, error) {
	if a == nil || a.es384 == nil || a.mldsa87 == nil {
		return HybridSignature{}, errors.New("the anchor is missing")
	}

	digest := sha512.Sum384(msg)
	der, err := a.es384.Sign(rand.Reader, digest[:], crypto.SHA384)
	if err != nil {
		return HybridSignature{}, fmt.Errorf("ES384 signing failed: %w", err)
	}
	sigEs384, err := ecdsaDERToRaw(der, p384CoordinateSize)
	if err != nil {
		return HybridSignature{}, err
	}

	sigMldsa87, err := a.mldsa87.Sign(rand.Reader, msg, nil)
	if err != nil {
		return HybridSignature{}, fmt.Errorf("ML-DSA-87 signing failed: %w", err)
	}

	return HybridSignature{
		ES384:   base64.RawURLEncoding.EncodeToString(sigEs384),
		MLDSA87: base64.RawURLEncoding.EncodeToString(sigMldsa87),
	}, nil
}

// Destroy zeroes the serialized secret and drops the keys, which can't be zeroed
func (a *Anchor) Destroy() {
	if a == nil {
		return
	}

	clear(a.secret)
	a.secret = nil
	a.es384 = nil
	a.mldsa87 = nil
}

// WrapAnchor encrypts the anchor secret with a credential's wrapping key
// Mirrors wrapAnchorKey in client/web/src/lib/crypto-anchor.ts
func WrapAnchor(anchor *Anchor, wrappingKey []byte, userID string) (string, error) {
	if anchor == nil || len(anchor.secret) == 0 {
		return "", errors.New("the anchor is missing")
	}

	nonce, ciphertext, err := sealWrapper(wrappingKey, anchor.secret, fmt.Appendf(nil, protocolv2.WrappedAnchorAADFmt, userID))
	if err != nil {
		return "", err
	}

	// Fields are in alphabetical order
	body := "ciphertext=" + base64.RawURLEncoding.EncodeToString(ciphertext) +
		"\nnonce=" + base64.RawURLEncoding.EncodeToString(nonce) +
		"\nv=1"
	return base64.RawURLEncoding.EncodeToString([]byte(body)), nil
}

// UnwrapAnchor decrypts and parses a wrapped anchor key
// Mirrors unwrapAnchorKey in client/web/src/lib/crypto-anchor.ts
func UnwrapAnchor(wrapped string, wrappingKey []byte, userID string) (*Anchor, error) {
	nonce, ciphertext, err := parseWrappedAnchor(wrapped)
	if err != nil {
		return nil, err
	}

	secret, err := openWrapper(wrappingKey, nonce, ciphertext, fmt.Appendf(nil, protocolv2.WrappedAnchorAADFmt, userID))
	if err != nil {
		return nil, err
	}
	defer clear(secret)

	return ParseAnchorSecret(secret)
}

// parseWrappedAnchor decodes a wrapped anchor envelope: exactly the lines ciphertext, nonce, and v=1, in this order
// Mirrors parseWrappedAnchorEnvelope in client/web/src/lib/crypto-anchor.ts and the server's validator
func parseWrappedAnchor(wrapped string) (nonce []byte, ciphertext []byte, err error) {
	if wrapped == "" {
		return nil, nil, errors.New("invalid wrapped anchor envelope: empty")
	}
	if len(wrapped) > MaxWrappedAnchorKeyLength {
		return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: must be at most %d characters", MaxWrappedAnchorKeyLength)
	}

	body, err := utils.DecodeBase64URLCanonical(wrapped)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: it is not valid base64url: %w", err)
	}

	fields := [...]string{"ciphertext", "nonce", "v"}
	var values [len(fields)]string
	i := 0
	for line := range strings.SplitSeq(string(body), "\n") {
		if i >= len(fields) {
			return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: expected %d lines", len(fields))
		}
		key, value, ok := strings.Cut(line, "=")
		if !ok || key != fields[i] {
			return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: expected key %q at line %d", fields[i], i)
		}
		values[i] = value
		i++
	}
	if i != len(fields) {
		return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: expected %d lines, got %d", len(fields), i)
	}

	if values[2] != "1" {
		return nil, nil, fmt.Errorf("invalid wrapped anchor envelope: unsupported version %q", values[2])
	}

	nonce, err = utils.DecodeBase64URLCanonical(values[1])
	if err != nil || len(nonce) != 12 {
		return nil, nil, errors.New("invalid wrapped anchor envelope: the nonce must be 12 bytes of base64url")
	}

	ciphertext, err = utils.DecodeBase64URLCanonical(values[0])
	if err != nil || len(ciphertext) == 0 {
		return nil, nil, errors.New("invalid wrapped anchor envelope: the ciphertext must be non-empty base64url")
	}

	return nonce, ciphertext, nil
}
