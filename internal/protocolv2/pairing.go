package protocolv2

import (
	"crypto/ecdsa"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/italypaleale/revaulter/internal/utils"
)

// Pairing adds a device credential from an already unlocked client
// The existing client shows a payload (QR code, link, or text) whose secret never reaches the server
// A key derived from the secret authenticates every relayed message, and both screens show a 6-digit code for the user to compare

// Prefixes of the pairing payload's text and link forms
const (
	PairingPayloadPrefix = "revaulter-pair:"
	PairingLinkPrefix    = "revaulter://pair/"
)

// Domain-separation prefixes and HKDF info of the pairing messages
const (
	PairingHelloPrefix          = "revaulter/v2/pair/hello\n"
	PairingNoncePrefix          = "revaulter/v2/pair/nonce\n"
	PairingNonceSignaturePrefix = "revaulter/v2/pair/nonce-sig\n"
	PairingCodePrefix           = "revaulter/v2/pair/code\n"
	PairingMACKeyInfoFmt        = "revaulter/v2/pair/mac\nsessionId=%s\nv=1"
)

// PairingVersion is the `v` value of every pairing canonical body
const PairingVersion int64 = 1

// Pairing sizes and limits
const (
	PairingSecretSize    = 32
	PairingSessionIDSize = 16
	PairingNonceSize     = 32
	PairingMACSize       = sha256.Size

	// PairingTTL is how long a pairing session stays open
	PairingTTL = 5 * time.Minute

	// MaxDeviceNameLength matches the limit on credential display names
	MaxDeviceNameLength = 100

	maxPairingServerLength  = 512
	maxPairingUserIDLength  = 128
	maxPairingPayloadLength = 2048
)

// PairingPayload is what the existing client hands to the new device out of band
// The canonical body is base64url-encoded after PairingPayloadPrefix (text and QR code) or PairingLinkPrefix (link)
// The order is critical: both clients must produce identical bytes
type PairingPayload struct {
	// Base URL of the Revaulter server
	Server string `key:"server"`
	UserID string `key:"userId"`
	// Base64url of PairingSessionIDSize random bytes
	SessionID string `key:"sessionId"`
	// Base64url of PairingSecretSize random bytes, never sent to the server
	Secret string `key:"secret"`
	// Output of AnchorFingerprint, which the new device pins
	AnchorFingerprint string `key:"anchorFingerprint"`
	V                 int64  `key:"v"`
}

// CanonicalBody encodes the payload as ordered key=value lines separated by '\n', with no trailing newline
func (p PairingPayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// String returns the text form of the payload, which is also what the QR code encodes
func (p PairingPayload) String() string {
	return PairingPayloadPrefix + base64.RawURLEncoding.EncodeToString([]byte(p.CanonicalBody()))
}

// Link returns the payload as a link that opens the native app
func (p PairingPayload) Link() string {
	return PairingLinkPrefix + base64.RawURLEncoding.EncodeToString([]byte(p.CanonicalBody()))
}

// Validate checks every field of the payload
func (p PairingPayload) Validate() error {
	if p.V != PairingVersion {
		return fmt.Errorf("unsupported pairing version %d", p.V)
	}

	err := ValidatePairingServer(p.Server)
	if err != nil {
		return err
	}

	err = validateCanonicalText("userId", p.UserID, maxPairingUserIDLength)
	if err != nil {
		return err
	}

	_, err = decodeBase64Field("sessionId", p.SessionID, PairingSessionIDSize)
	if err != nil {
		return err
	}

	_, err = decodeBase64Field("secret", p.Secret, PairingSecretSize)
	if err != nil {
		return err
	}

	err = validateAnchorFingerprint(p.AnchorFingerprint)
	if err != nil {
		return err
	}

	return nil
}

// MACKey derives the key that authenticates the pairing messages
func (p PairingPayload) MACKey() ([]byte, error) {
	secret, err := decodeBase64Field("secret", p.Secret, PairingSecretSize)
	if err != nil {
		return nil, err
	}

	return PairingMACKey(secret, p.SessionID)
}

// ParsePairingPayload parses the text or link form of a pairing payload and validates it
// Surrounding whitespace is trimmed, and the URL scheme/host prefix is matched case-insensitively while keeping the base64url body case-sensitive
func ParsePairingPayload(s string) (PairingPayload, error) {
	s = strings.TrimSpace(s)
	if len(s) > maxPairingPayloadLength {
		return PairingPayload{}, fmt.Errorf("pairing payload must be at most %d characters", maxPairingPayloadLength)
	}

	var encoded string
	switch {
	case len(s) >= len(PairingPayloadPrefix) && strings.EqualFold(s[:len(PairingPayloadPrefix)], PairingPayloadPrefix):
		encoded = s[len(PairingPayloadPrefix):]
	case len(s) >= len(PairingLinkPrefix) && strings.EqualFold(s[:len(PairingLinkPrefix)], PairingLinkPrefix):
		encoded = strings.TrimSuffix(s[len(PairingLinkPrefix):], "/")
	default:
		return PairingPayload{}, errors.New("not a Revaulter pairing payload")
	}

	body, err := utils.DecodeBase64URLCanonical(encoded)
	if err != nil {
		return PairingPayload{}, fmt.Errorf("pairing payload is not valid base64url: %w", err)
	}

	var p PairingPayload
	err = parseTaggedFields(string(body), &p)
	if err != nil {
		return PairingPayload{}, fmt.Errorf("invalid pairing payload: %w", err)
	}

	err = p.Validate()
	if err != nil {
		return PairingPayload{}, err
	}

	return p, nil
}

// ValidatePairingServer requires an https base URL (or http on loopback, for development) without credentials, query, or fragment
func ValidatePairingServer(server string) error {
	_, err := parseAndValidatePairingServer(server)
	return err
}

// CanonicalizePairingServer validates server and normalizes scheme/host case, default ports, and trailing slashes
func CanonicalizePairingServer(server string) (string, error) {
	server = strings.TrimSpace(server)
	u, err := parseAndValidatePairingServer(server)
	if err != nil {
		return "", err
	}

	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}

	hostPort := host
	if strings.ContainsRune(host, ':') {
		hostPort = "[" + host + "]"
	}
	if port != "" {
		hostPort = net.JoinHostPort(host, port)
	}

	cleanPath := strings.TrimRight(u.EscapedPath(), "/")
	return scheme + "://" + hostPort + cleanPath, nil
}

func parseAndValidatePairingServer(server string) (*url.URL, error) {
	err := validateCanonicalText("server", server, maxPairingServerLength)
	if err != nil {
		return nil, err
	}
	if strings.ContainsRune(server, '|') {
		return nil, errors.New("server must not contain '|'")
	}

	u, err := url.Parse(server)
	if err != nil {
		return nil, fmt.Errorf("server is not a valid URL: %w", err)
	}
	if u.Opaque != "" || u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("server must be an absolute URL with a host")
	}
	if u.User != nil {
		return nil, errors.New("server must not contain credentials")
	}
	if u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return nil, errors.New("server must not contain a query or fragment")
	}
	port := u.Port()
	if port != "" {
		portNum, pErr := strconv.Atoi(port)
		if pErr != nil || portNum < 1 || portNum > 65535 || strconv.Itoa(portNum) != port {
			return nil, errors.New("server has an invalid port")
		}
	}
	for seg := range strings.SplitSeq(u.Path, "/") {
		if seg == "." || seg == ".." {
			return nil, errors.New("server path must not contain dot segments")
		}
	}

	switch strings.ToLower(u.Scheme) {
	case "https":
		return u, nil
	case "http":
		host := u.Hostname()
		if strings.EqualFold(host, "localhost") {
			return u, nil
		}
		ip := net.ParseIP(host)
		if ip != nil && ip.IsLoopback() {
			return u, nil
		}
		return nil, errors.New("server must use https unless it runs on a loopback address")
	default:
		return nil, fmt.Errorf("unsupported server scheme %q", u.Scheme)
	}
}

// validateAnchorFingerprint checks the lowercase hex SHA-256 format that AnchorFingerprint produces
func validateAnchorFingerprint(fp string) error {
	if len(fp) != 2*sha256.Size || strings.ToLower(fp) != fp {
		return errors.New("anchorFingerprint must be 64 lowercase hex characters")
	}

	_, err := hex.DecodeString(fp)
	if err != nil {
		return errors.New("anchorFingerprint must be 64 lowercase hex characters")
	}

	return nil
}

// PairingMACKey derives the pairing MAC key from the payload secret, bound to the session ID
func PairingMACKey(secret []byte, sessionID string) ([]byte, error) {
	if len(secret) != PairingSecretSize {
		return nil, fmt.Errorf("pairing secret must be %d bytes, got %d", PairingSecretSize, len(secret))
	}
	if sessionID == "" || strings.ContainsAny(sessionID, "\r\n") {
		return nil, errors.New("invalid pairing sessionId")
	}

	return hkdf.Key(sha256.New, secret, nil, fmt.Sprintf(PairingMACKeyInfoFmt, sessionID), sha256.Size)
}

// PairingHello is the new device's reply to the payload
// The signatures prove it holds its signing keys and the MAC proves it saw the payload secret, all over the hello's PairingTranscript
type PairingHello struct {
	DeviceName       string           `json:"deviceName"`
	CredentialID     string           `json:"credentialId"`
	PublicKeys       DevicePublicKeys `json:"publicKeys"`
	SignatureEs384   string           `json:"signatureEs384"`
	SignatureMldsa87 string           `json:"signatureMldsa87"`
	MAC              string           `json:"mac"`
}

// Validate checks the hello's structure and returns its parsed public keys
// It does not verify the signatures or the MAC, which need the transcript
func (h *PairingHello) Validate() (*ParsedDevicePublicKeys, error) {
	err := validateCanonicalText("deviceName", h.DeviceName, MaxDeviceNameLength)
	if err != nil {
		return nil, err
	}

	_, err = decodeBase64Field("credentialId", h.CredentialID, DeviceCredentialIDSize)
	if err != nil {
		return nil, err
	}

	keys, err := h.PublicKeys.Parse()
	if err != nil {
		return nil, err
	}

	_, err = decodeBase64Field("signatureEs384", h.SignatureEs384, ES384SignatureSize)
	if err != nil {
		return nil, err
	}

	_, err = decodeBase64Field("signatureMldsa87", h.SignatureMldsa87, MLDSA87SignatureSize)
	if err != nil {
		return nil, err
	}

	_, err = decodeBase64Field("mac", h.MAC, PairingMACSize)
	if err != nil {
		return nil, err
	}

	return keys, nil
}

// PairingTranscript binds a hello's device name, credential ID, and public keys to the payload's server, user, session, and anchor
// The order is critical: both clients and the server must produce identical bytes
type PairingTranscript struct {
	Server            string `key:"server"`
	UserID            string `key:"userId"`
	SessionID         string `key:"sessionId"`
	AnchorFingerprint string `key:"anchorFingerprint"`
	CredentialID      string `key:"credentialId"`
	DeviceName        string `key:"deviceName"`
	SignEs384         string `key:"signEs384"`
	KaP384            string `key:"kaP384"`
	SignMldsa87       string `key:"signMldsa87"`
	KemMlkem1024      string `key:"kemMlkem1024"`
	V                 int64  `key:"v"`
}

// NewPairingTranscript builds the transcript of a hello
// server, userID, sessionID, and anchorFingerprint come from the payload, or from the session state on the server
func NewPairingTranscript(server string, userID string, sessionID string, anchorFingerprint string, hello *PairingHello) PairingTranscript {
	return PairingTranscript{
		Server:            server,
		UserID:            userID,
		SessionID:         sessionID,
		AnchorFingerprint: anchorFingerprint,
		CredentialID:      hello.CredentialID,
		DeviceName:        hello.DeviceName,
		SignEs384:         hello.PublicKeys.SignEs384,
		KaP384:            hello.PublicKeys.KaP384,
		SignMldsa87:       hello.PublicKeys.SignMldsa87,
		KemMlkem1024:      hello.PublicKeys.KemMlkem1024,
		V:                 PairingVersion,
	}
}

// CanonicalBody encodes the transcript as ordered key=value lines separated by '\n', with no trailing newline
func (t PairingTranscript) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(t)
}

// CanonicalPairingHelloMessage returns the message that the hello's signatures and MAC cover
func CanonicalPairingHelloMessage(t *PairingTranscript) []byte {
	return prefixedMessage(PairingHelloPrefix, t.CanonicalBody())
}

// PairingHelloMAC returns the MAC the new device attaches to its hello
func PairingHelloMAC(macKey []byte, t *PairingTranscript) []byte {
	return hmacSHA256(macKey, CanonicalPairingHelloMessage(t))
}

// VerifyPairingHelloMAC checks a hello's MAC in constant time
// Only the two clients can do this: the server never has the MAC key
func VerifyPairingHelloMAC(macKey []byte, t *PairingTranscript, mac []byte) error {
	if t.V != PairingVersion {
		return fmt.Errorf("unsupported pairing version %d", t.V)
	}
	err := checkTaggedFieldValues(t)
	if err != nil {
		return err
	}

	return verifyPairingMAC(macKey, PairingHelloMAC(macKey, t), mac)
}

// VerifyPairingHelloSignatures checks that both of the device's signing keys signed the transcript
// Both the server and the existing client run this check
func VerifyPairingHelloSignatures(keys *ParsedDevicePublicKeys, t *PairingTranscript, sigEs384 []byte, sigMldsa87 []byte) error {
	if t.V != PairingVersion {
		return fmt.Errorf("unsupported pairing version %d", t.V)
	}
	err := checkTaggedFieldValues(t)
	if err != nil {
		return err
	}

	return verifyDeviceSignatures(keys, CanonicalPairingHelloMessage(t), sigEs384, sigMldsa87)
}

// PairingNoncePayload is what the existing client MACs after accepting a hello
// HelloMAC identifies the hello, and Nonce is mixed into the comparison code
// The nonce is chosen after the hello is fixed, so nobody can grind device keys to produce a chosen code
// The MAC alone doesn't stop a relay that also learned the payload secret from choosing the nonce the device sees, so the existing client also signs the nonce with its anchor (see PairingNonceSignaturePayload)
type PairingNoncePayload struct {
	HelloMAC string `key:"helloMac"`
	Nonce    string `key:"nonce"`
	V        int64  `key:"v"`
}

// CanonicalBody encodes the nonce payload as ordered key=value lines separated by '\n', with no trailing newline
func (p PairingNoncePayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// Validate checks the sizes of the hello MAC and the nonce
func (p PairingNoncePayload) Validate() error {
	if p.V != PairingVersion {
		return fmt.Errorf("unsupported pairing version %d", p.V)
	}

	_, err := decodeBase64Field("helloMac", p.HelloMAC, PairingMACSize)
	if err != nil {
		return err
	}

	_, err = decodeBase64Field("nonce", p.Nonce, PairingNonceSize)
	if err != nil {
		return err
	}

	return nil
}

// CanonicalPairingNonceMessage returns the message that the nonce MAC covers
func CanonicalPairingNonceMessage(p *PairingNoncePayload) []byte {
	return prefixedMessage(PairingNoncePrefix, p.CanonicalBody())
}

// PairingNonceMAC returns the MAC the existing client attaches to the nonce
func PairingNonceMAC(macKey []byte, p *PairingNoncePayload) []byte {
	return hmacSHA256(macKey, CanonicalPairingNonceMessage(p))
}

// VerifyPairingNonceMAC checks the nonce's MAC in constant time
func VerifyPairingNonceMAC(macKey []byte, p *PairingNoncePayload, mac []byte) error {
	err := p.Validate()
	if err != nil {
		return err
	}

	return verifyPairingMAC(macKey, PairingNonceMAC(macKey, p), mac)
}

// PairingNonceSignaturePayload is what the existing client signs with its anchor when it sends the nonce
// The new device builds it from its own payload and hello, and verifies the signatures with the anchor whose fingerprint it pinned from the payload
// So a relay that learned the payload secret can neither answer the existing client with its own hello nor pick the nonce the device sees, and can't make both codes match by trying nonces
// The order is critical: both clients and the server must produce identical bytes
type PairingNonceSignaturePayload struct {
	UserID    string `key:"userId"`
	SessionID string `key:"sessionId"`
	// MAC of the hello the existing client accepted
	HelloMAC string `key:"helloMac"`
	Nonce    string `key:"nonce"`
	V        int64  `key:"v"`
}

// NewPairingNonceSignaturePayload binds a nonce payload to the pairing session
func NewPairingNonceSignaturePayload(userID string, sessionID string, nonce *PairingNoncePayload) PairingNonceSignaturePayload {
	return PairingNonceSignaturePayload{
		UserID:    userID,
		SessionID: sessionID,
		HelloMAC:  nonce.HelloMAC,
		Nonce:     nonce.Nonce,
		V:         PairingVersion,
	}
}

// CanonicalBody encodes the payload as ordered key=value lines separated by '\n', with no trailing newline
func (p PairingNonceSignaturePayload) CanonicalBody() string {
	return canonicalBodyFromTaggedFields(p)
}

// CanonicalPairingNonceSignatureMessage returns the message that both anchor legs sign when the existing client sends the nonce
func CanonicalPairingNonceSignatureMessage(p *PairingNonceSignaturePayload) []byte {
	return prefixedMessage(PairingNonceSignaturePrefix, p.CanonicalBody())
}

// VerifyHybridPairingNonce checks that both anchor legs signed the nonce payload
//
// SECURITY: This is a consistency check between the supplied public keys, payload, and signatures
// The server takes the anchor public keys from the user's stored record, and the new device checks them against the fingerprint it pinned from the payload
// Both build HelloMAC from the hello they trust (the stored one, or the device's own), never from the existing client
func VerifyHybridPairingNonce(es384Pub *ecdsa.PublicKey, mldsa87PubBytes []byte, p *PairingNonceSignaturePayload, sigEs384 []byte, sigMldsa87 []byte) error {
	if p.V != PairingVersion {
		return fmt.Errorf("unsupported pairing version %d", p.V)
	}
	err := checkTaggedFieldValues(p)
	if err != nil {
		return err
	}

	return verifyHybrid(es384Pub, mldsa87PubBytes, CanonicalPairingNonceSignatureMessage(p), sigEs384, sigMldsa87)
}

// PairingCode returns the zero-padded 6-digit code both screens show
// It's the first 4 bytes of an HMAC over the nonce payload, as a big-endian integer, modulo 10^6
func PairingCode(macKey []byte, p *PairingNoncePayload) string {
	sum := hmacSHA256(macKey, prefixedMessage(PairingCodePrefix, p.CanonicalBody()))
	return fmt.Sprintf("%06d", binary.BigEndian.Uint32(sum[:4])%1_000_000)
}

func verifyPairingMAC(macKey []byte, expected []byte, mac []byte) error {
	if len(macKey) != sha256.Size {
		return fmt.Errorf("pairing MAC key must be %d bytes, got %d", sha256.Size, len(macKey))
	}
	if len(mac) != PairingMACSize {
		return fmt.Errorf("pairing MAC must be %d bytes, got %d", PairingMACSize, len(mac))
	}
	if !hmac.Equal(expected, mac) {
		return errors.New("pairing MAC verification failed")
	}

	return nil
}

func hmacSHA256(key []byte, msg []byte) []byte {
	m := hmac.New(sha256.New, key)
	m.Write(msg)
	return m.Sum(nil)
}
