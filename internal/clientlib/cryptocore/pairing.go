package cryptocore

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

// Pairing adds a device credential from an already unlocked client, through the server as an untrusted relay
// The existing client shows a payload whose secret never reaches the server, and a key derived from it authenticates every relayed message
// The new device replies with a hello, the existing client fixes it by sending a nonce signed with its anchor, and both screens show a code derived from the two

// PairingInvite is the existing client's side of a pairing session
type PairingInvite struct {
	lock    sync.Mutex
	payload protocolv2.PairingPayload
	macKey  []byte
	hello   *protocolv2.PairingHello
	nonce   *protocolv2.PairingNoncePayload
}

// PairingNonce is what the existing client sends once it accepted the hello: the nonce, its MAC, and the anchor's signatures over its protocolv2.PairingNonceSignaturePayload
type PairingNonce struct {
	Nonce            string
	NonceMAC         string
	SignatureEs384   string
	SignatureMldsa87 string
}

// NewPairingInvite starts the existing client's side of a pairing session that the server created
// The anchor fingerprint is the one of the unlocked anchor, which the new device pins
func NewPairingInvite(server string, userID string, sessionID string, anchorFingerprint string) (*PairingInvite, error) {
	secret := make([]byte, protocolv2.PairingSecretSize)
	defer clear(secret)
	_, err := rand.Read(secret)
	if err != nil {
		return nil, fmt.Errorf("failed to generate the pairing secret: %w", err)
	}

	payload := protocolv2.PairingPayload{
		Server:            server,
		UserID:            userID,
		SessionID:         sessionID,
		Secret:            base64.RawURLEncoding.EncodeToString(secret),
		AnchorFingerprint: anchorFingerprint,
		V:                 protocolv2.PairingVersion,
	}
	err = payload.Validate()
	if err != nil {
		return nil, err
	}

	macKey, err := payload.MACKey()
	if err != nil {
		return nil, err
	}

	return &PairingInvite{
		payload: payload,
		macKey:  macKey,
	}, nil
}

// Payload returns the payload to show to the new device, as a QR code (its String form) or a link
func (p *PairingInvite) Payload() protocolv2.PairingPayload {
	p.lock.Lock()
	defer p.lock.Unlock()

	return p.payload
}

// AcceptHello verifies the new device's hello and fixes it as the one this session pairs
// The MAC proves the device saw the payload secret, and the two signatures prove it holds its signing keys
func (p *PairingInvite) AcceptHello(hello *protocolv2.PairingHello) error {
	if hello == nil {
		return errors.New("the hello is missing")
	}

	p.lock.Lock()
	defer p.lock.Unlock()

	if p.macKey == nil {
		return errors.New("the pairing session was destroyed")
	}
	if p.hello != nil {
		return errors.New("a hello was already accepted for this pairing session")
	}

	keys, err := hello.Validate()
	if err != nil {
		return fmt.Errorf("invalid hello: %w", err)
	}

	transcript := p.transcript(hello)
	mac, err := utils.DecodeBase64URLCanonical(hello.MAC)
	if err != nil {
		return fmt.Errorf("invalid hello MAC: %w", err)
	}
	err = protocolv2.VerifyPairingHelloMAC(p.macKey, &transcript, mac)
	if err != nil {
		return err
	}

	sigEs384, err := utils.DecodeBase64URLCanonical(hello.SignatureEs384)
	if err != nil {
		return fmt.Errorf("invalid hello ES384 signature: %w", err)
	}
	sigMldsa87, err := utils.DecodeBase64URLCanonical(hello.SignatureMldsa87)
	if err != nil {
		return fmt.Errorf("invalid hello ML-DSA-87 signature: %w", err)
	}
	err = protocolv2.VerifyPairingHelloSignatures(keys, &transcript, sigEs384, sigMldsa87)
	if err != nil {
		return fmt.Errorf("the hello's signatures are invalid: %w", err)
	}

	accepted := *hello
	p.hello = &accepted
	return nil
}

// Hello returns the accepted hello, or nil before AcceptHello succeeds
func (p *PairingInvite) Hello() *protocolv2.PairingHello {
	p.lock.Lock()
	defer p.lock.Unlock()

	if p.hello == nil {
		return nil
	}

	hello := *p.hello
	return &hello
}

// NewNonce picks the nonce for the accepted hello, returning it with its MAC and the anchor's signatures for the server, and the code to show
// The nonce is chosen after the hello is fixed, so nobody can grind device keys to get a chosen code
// The anchor signature lets the device check that the nonce comes from this client and was chosen for its own hello, so a relay that learned the payload secret can't pick it
func (p *PairingInvite) NewNonce(anchor *Anchor) (*PairingNonce, string, error) {
	if anchor == nil {
		return nil, "", errors.New("the anchor is missing")
	}
	fingerprint, err := anchor.Fingerprint()
	if err != nil {
		return nil, "", err
	}

	p.lock.Lock()
	defer p.lock.Unlock()

	if p.macKey == nil {
		return nil, "", errors.New("the pairing session was destroyed")
	}
	if p.hello == nil {
		return nil, "", errors.New("no hello was accepted for this pairing session")
	}
	if p.nonce != nil {
		return nil, "", errors.New("a nonce was already sent for this pairing session")
	}
	// The device pinned the payload's fingerprint, so only that anchor's signatures verify there
	if fingerprint != p.payload.AnchorFingerprint {
		return nil, "", errors.New("the anchor doesn't match the pairing payload")
	}

	nonceBytes := make([]byte, protocolv2.PairingNonceSize)
	_, err = rand.Read(nonceBytes)
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate the pairing nonce: %w", err)
	}

	payload := &protocolv2.PairingNoncePayload{
		HelloMAC: p.hello.MAC,
		Nonce:    base64.RawURLEncoding.EncodeToString(nonceBytes),
		V:        protocolv2.PairingVersion,
	}
	sigPayload := protocolv2.NewPairingNonceSignaturePayload(p.payload.UserID, p.payload.SessionID, payload)
	sig, err := anchor.sign(protocolv2.CanonicalPairingNonceSignatureMessage(&sigPayload))
	if err != nil {
		return nil, "", err
	}
	p.nonce = payload

	return &PairingNonce{
		Nonce:            payload.Nonce,
		NonceMAC:         base64.RawURLEncoding.EncodeToString(protocolv2.PairingNonceMAC(p.macKey, payload)),
		SignatureEs384:   sig.ES384,
		SignatureMldsa87: sig.MLDSA87,
	}, protocolv2.PairingCode(p.macKey, payload), nil
}

// Complete wraps the user's keys for the device and signs its attestation with the anchor, once the user confirmed that both screens show the same code
// password protects the device's wrappers, and must be the account's password: the caller checks it first, by unlocking its own wrappers with it
// wrappedKeyEpoch is the epoch of the credential the existing client signed in with, which the server requires in the attestation
func (p *PairingInvite) Complete(keys *UnlockedKeys, displayName string, password string, cost Argon2idCost, wrappedKeyEpoch int64, now time.Time) (*protocolv2.PairingCompleteRequest, error) {
	p.lock.Lock()
	if p.macKey == nil {
		p.lock.Unlock()
		return nil, errors.New("the pairing session was destroyed")
	}
	if p.hello == nil || p.nonce == nil {
		p.lock.Unlock()
		return nil, errors.New("the pairing session can't be completed before the codes are shown")
	}
	payloadCopy := p.payload
	helloCopy := *p.hello
	p.lock.Unlock()

	if keys == nil {
		return nil, errors.New("the keys are locked")
	}

	wrapped, err := WrapForDevice(keys.PrimaryKey, keys.Anchor, payloadCopy.UserID, helloCopy.CredentialID, &helloCopy.PublicKeys, password, cost)
	if err != nil {
		return nil, err
	}

	attestation := protocolv2.AttestationPayloadV2{
		UserID:                  payloadCopy.UserID,
		CredentialID:            helloCopy.CredentialID,
		CredentialType:          protocolv2.CredentialTypeDevice,
		CredentialPublicKeyHash: helloCopy.PublicKeys.Hash(),
		WrappedKeyEpoch:         wrappedKeyEpoch,
		CreatedAt:               now.Unix(),
		V:                       protocolv2.AttestationVersion2,
	}
	sig, err := keys.Anchor.SignAttestationV2(&attestation)
	if err != nil {
		return nil, err
	}

	return &protocolv2.PairingCompleteRequest{
		SessionID:                   payloadCopy.SessionID,
		DisplayName:                 displayName,
		WrappedPrimaryKey:           wrapped.WrappedPrimaryKey,
		WrappedAnchorKey:            wrapped.WrappedAnchorKey,
		AttestationPayload:          attestation.CanonicalBody(),
		AttestationSignatureEs384:   sig.ES384,
		AttestationSignatureMldsa87: sig.MLDSA87,
	}, nil
}

// Destroy zeroes the MAC key, which ends the session for this client
func (p *PairingInvite) Destroy() {
	if p == nil {
		return
	}

	p.lock.Lock()
	defer p.lock.Unlock()

	clear(p.macKey)
	p.macKey = nil
	p.payload.Secret = ""
}

func (p *PairingInvite) transcript(hello *protocolv2.PairingHello) protocolv2.PairingTranscript {
	return protocolv2.NewPairingTranscript(p.payload.Server, p.payload.UserID, p.payload.SessionID, p.payload.AnchorFingerprint, hello)
}

// PairingJoin is the new device's side of a pairing session
type PairingJoin struct {
	lock          sync.Mutex
	payload       protocolv2.PairingPayload
	macKey        []byte
	hello         *protocolv2.PairingHello
	nonceVerified bool
}

// NewPairingJoin starts the new device's side of a pairing session from the payload the existing client shows, in its text or link form
func NewPairingJoin(payload string) (*PairingJoin, error) {
	parsed, err := protocolv2.ParsePairingPayload(payload)
	if err != nil {
		return nil, err
	}

	macKey, err := parsed.MACKey()
	if err != nil {
		return nil, err
	}

	return &PairingJoin{
		payload: parsed,
		macKey:  macKey,
	}, nil
}

// Payload returns the parsed payload: the server, the user, and the anchor fingerprint the device must pin
func (j *PairingJoin) Payload() protocolv2.PairingPayload {
	j.lock.Lock()
	defer j.lock.Unlock()

	return j.payload
}

// NonceVerified reports whether VerifyNonce has succeeded for this pairing session
func (j *PairingJoin) NonceVerified() bool {
	j.lock.Lock()
	defer j.lock.Unlock()

	return j.nonceVerified
}

// Hello builds the device's hello: its public keys and name, signed with both device signing keys and authenticated with the payload secret
func (j *PairingJoin) Hello(keys devicekeys.DeviceKeys, credentialID string, deviceName string) (*protocolv2.PairingHello, error) {
	if keys == nil {
		return nil, errors.New("the device keys are missing")
	}

	// Validate inputs and public keys before invoking hardware signing
	err := protocolv2.ValidateCanonicalText("deviceName", deviceName, protocolv2.MaxDeviceNameLength)
	if err != nil {
		return nil, fmt.Errorf("invalid hello: %w", err)
	}
	credIDBytes, err := utils.DecodeBase64URLCanonical(credentialID)
	if err != nil || len(credIDBytes) != protocolv2.DeviceCredentialIDSize {
		return nil, fmt.Errorf("invalid hello: credentialId must be %d bytes of base64url", protocolv2.DeviceCredentialIDSize)
	}

	publicKeys, err := keys.PublicKeys()
	if err != nil {
		return nil, fmt.Errorf("failed to read the device public keys: %w", err)
	}
	if publicKeys == nil {
		return nil, errors.New("the device public keys are missing")
	}
	_, err = publicKeys.Parse()
	if err != nil {
		return nil, fmt.Errorf("invalid hello: %w", err)
	}

	j.lock.Lock()
	if j.macKey == nil {
		j.lock.Unlock()
		return nil, errors.New("the pairing session was destroyed")
	}
	if j.hello != nil {
		j.lock.Unlock()
		return nil, errors.New("a hello was already sent for this pairing session")
	}
	payloadCopy := j.payload
	j.lock.Unlock()

	hello := &protocolv2.PairingHello{
		DeviceName:   deviceName,
		CredentialID: credentialID,
		PublicKeys:   *publicKeys,
	}

	transcript := protocolv2.NewPairingTranscript(payloadCopy.Server, payloadCopy.UserID, payloadCopy.SessionID, payloadCopy.AnchorFingerprint, hello)
	sigs, err := signWithDevice(keys, protocolv2.CanonicalPairingHelloMessage(&transcript))
	if err != nil {
		return nil, err
	}

	j.lock.Lock()
	defer j.lock.Unlock()

	if j.macKey == nil {
		return nil, errors.New("the pairing session was destroyed")
	}
	if j.hello != nil {
		return nil, errors.New("a hello was already sent for this pairing session")
	}

	hello.SignatureEs384 = sigs.ES384
	hello.SignatureMldsa87 = sigs.MLDSA87
	hello.MAC = base64.RawURLEncoding.EncodeToString(protocolv2.PairingHelloMAC(j.macKey, &transcript))

	_, err = hello.Validate()
	if err != nil {
		return nil, fmt.Errorf("invalid hello: %w", err)
	}

	j.hello = hello
	out := *hello
	return &out, nil
}

// VerifyNonce checks the existing client's nonce for this device's hello, and returns the code to show
// The anchor public keys come from the server, so they must match the fingerprint pinned from the payload before their signatures count
// The signatures cover this device's own hello MAC, so they prove the existing client chose the nonce after accepting this device's hello and not someone else's
func (j *PairingJoin) VerifyNonce(nonce *PairingNonce, anchorEs384PublicKey string, anchorMldsa87PublicKey string) (string, error) {
	if nonce == nil {
		return "", errors.New("the nonce is missing")
	}

	j.lock.Lock()
	defer j.lock.Unlock()

	if j.macKey == nil {
		return "", errors.New("the pairing session was destroyed")
	}
	if j.hello == nil {
		return "", errors.New("no hello was sent for this pairing session")
	}

	payload := &protocolv2.PairingNoncePayload{
		HelloMAC: j.hello.MAC,
		Nonce:    nonce.Nonce,
		V:        protocolv2.PairingVersion,
	}

	mac, err := utils.DecodeBase64URLCanonical(nonce.NonceMAC)
	if err != nil {
		return "", errors.New("the nonce MAC is not valid base64url")
	}

	err = protocolv2.VerifyPairingNonceMAC(j.macKey, payload, mac)
	if err != nil {
		return "", err
	}

	// Only trust the anchor public keys the server sent if they're the ones the payload pinned
	anchorEs384Pub, mldsa87PubBytes, err := clientcore.ParseAnchorPubkeysFromWire(anchorEs384PublicKey, anchorMldsa87PublicKey)
	if err != nil {
		return "", fmt.Errorf("invalid anchor public key: %w", err)
	}
	fingerprint, err := protocolv2.AnchorFingerprint(anchorEs384Pub, mldsa87PubBytes)
	if err != nil {
		return "", fmt.Errorf("invalid anchor public key: %w", err)
	}
	if subtle.ConstantTimeCompare([]byte(fingerprint), []byte(j.payload.AnchorFingerprint)) != 1 {
		return "", errors.New("the anchor public keys don't match the pairing payload")
	}

	sigEs, sigMl, err := clientcore.DecodeHybridSignatures(nonce.SignatureEs384, nonce.SignatureMldsa87)
	if err != nil {
		return "", fmt.Errorf("invalid nonce signature: %w", err)
	}
	sigPayload := protocolv2.NewPairingNonceSignaturePayload(j.payload.UserID, j.payload.SessionID, payload)
	err = protocolv2.VerifyHybridPairingNonce(anchorEs384Pub, mldsa87PubBytes, &sigPayload, sigEs, sigMl)
	if err != nil {
		return "", fmt.Errorf("the nonce isn't signed by the pinned anchor: %w", err)
	}

	j.nonceVerified = true
	return protocolv2.PairingCode(j.macKey, payload), nil
}

// Destroy zeroes the MAC key
func (j *PairingJoin) Destroy() {
	if j == nil {
		return
	}

	j.lock.Lock()
	defer j.lock.Unlock()

	clear(j.macKey)
	j.macKey = nil
	j.payload.Secret = ""
}
