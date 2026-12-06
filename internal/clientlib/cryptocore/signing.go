package cryptocore

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/sha512"
	"encoding/asn1"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// SigningPublicKey is a signing key's public JWK and PEM, as the confirm and publish endpoints take them
type SigningPublicKey struct {
	JWK json.RawMessage `json:"jwk"`
	PEM string          `json:"pem"`
}

// Sign signs the input of a sign request: a SHA-256, SHA-384, or SHA-512 digest for ES256, ES384, or ES512, the message for Ed25519, a 64-byte SHA-512 digest for Ed25519ph, or the 64-byte μ for ML-DSA
// ECDSA signatures are raw r||s and deterministic (RFC 6979), like the web client's
// Signing μ gives the pure ML-DSA signature of the message, with an empty context, and ML-DSA signatures are randomized (hedged), so they differ every time
func (k *SigningKey) Sign(input []byte) ([]byte, error) {
	if k == nil {
		return nil, errors.New("the signing key is missing")
	}

	switch k.Algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512:
		params, _ := protocolv2.ECDSAParameters(k.Algorithm)
		if len(input) != params.Hash.Size() {
			return nil, fmt.Errorf("an %s digest must be exactly %d bytes", k.Algorithm, params.Hash.Size())
		}
		return k.signECDSA(params, input)

	case protocolv2.SigningAlgEd25519:
		if k.ed25519Key == nil {
			return nil, errors.New("the signing key is missing")
		}
		return ed25519.Sign(k.ed25519Key, input), nil

	case protocolv2.SigningAlgEd25519ph:
		if len(input) != sha512.Size {
			return nil, fmt.Errorf("an Ed25519ph digest must be exactly %d bytes", sha512.Size)
		}
		if k.ed25519Key == nil {
			return nil, errors.New("the signing key is missing")
		}

		// With a hash in the options, the input is the digest, and it's signed with the Ed25519ph prefix and an empty context
		return k.ed25519Key.Sign(nil, input, &ed25519.Options{Hash: crypto.SHA512})

	case protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87:
		if len(input) != protocolv2.MLDSAMuSize {
			return nil, fmt.Errorf("an %s μ must be exactly %d bytes", k.Algorithm, protocolv2.MLDSAMuSize)
		}
		if k.mldsaKey == nil {
			return nil, errors.New("the signing key is missing")
		}

		// The random source argument is ignored: crypto/mldsa always uses its own randomness for hedged signatures
		// Mirrors signMuMlDsa in client/web/src/lib/crypto.ts
		return k.mldsaKey.Sign(nil, input, crypto.MLDSAMu)

	default:
		return nil, fmt.Errorf("unsupported signing algorithm %q", k.Algorithm)
	}
}

// signECDSA returns the deterministic raw r||s signature of a digest
func (k *SigningKey) signECDSA(params protocolv2.ECDSAParams, digest []byte) ([]byte, error) {
	if k.ecdsaKey == nil {
		return nil, errors.New("the signing key is missing")
	}
	if k.ecdsaKey.Curve != params.Curve {
		return nil, fmt.Errorf("the signing key is not on %s", params.JWKCurve)
	}

	// A nil random source gives an RFC 6979 signature, which is what noble produces by default
	// RFC 6979 runs HMAC with the hash passed here, which is the one noble pairs with each curve
	der, err := k.ecdsaKey.Sign(nil, digest, params.Hash)
	if err != nil {
		return nil, fmt.Errorf("failed to sign: %w", err)
	}

	sig, err := ecdsaDERToRaw(der, params.CoordinateSize)
	if err != nil {
		return nil, err
	}

	// noble returns the low-S form, so do the same to produce the same bytes
	// Both forms verify, since (r, n-s) is also a valid signature
	n := k.ecdsaKey.Curve.Params().N
	s := new(big.Int).SetBytes(sig[params.CoordinateSize:])
	if s.Cmp(new(big.Int).Rsh(n, 1)) > 0 {
		s.Sub(n, s)
		s.FillBytes(sig[params.CoordinateSize:])
	}

	return sig, nil
}

// SignPossession signs a signing key publication with the key itself, proving that the publisher holds it
// Mirrors signSigningKeyPossession in client/web/src/lib/crypto.ts
func (k *SigningKey) SignPossession(payload *protocolv2.SigningKeyPublicationPayload) ([]byte, error) {
	if payload == nil {
		return nil, errors.New("the publication payload is missing")
	}
	err := protocolv2.CheckTaggedFieldValues(payload)
	if err != nil {
		return nil, err
	}

	msg := protocolv2.CanonicalSigningKeyPossessionMessage(payload)
	switch k.Algorithm {
	case protocolv2.SigningAlgES256, protocolv2.SigningAlgES384, protocolv2.SigningAlgES512, protocolv2.SigningAlgEd25519ph:
		hash, _ := protocolv2.SigningDigestHash(k.Algorithm)
		h := hash.New()
		_, _ = h.Write(msg)
		return k.Sign(h.Sum(nil))
	case protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87:
		// Signing μ gives the same signature as signing the message, which is what the verifier checks
		if k.mldsaKey == nil {
			return nil, errors.New("the signing key is missing")
		}

		mu, err := protocolv2.MLDSAMu(k.mldsaKey.PublicKey(), msg)
		if err != nil {
			return nil, err
		}

		return k.Sign(mu)
	default:
		// Ed25519 signs the message itself
		return k.Sign(msg)
	}
}

// PublicJWK returns the public key as a JWK with only the required members, as the web client sends it
func (k *SigningKey) PublicJWK() (json.RawMessage, error) {
	jwk, err := k.publicJWK()
	if err != nil {
		return nil, err
	}

	return json.Marshal(jwk)
}

// Thumbprint returns the RFC 7638 thumbprint of the public key, which is its key ID
func (k *SigningKey) Thumbprint() (string, error) {
	jwk, err := k.publicJWK()
	if err != nil {
		return "", err
	}

	switch j := jwk.(type) {
	case *protocolv2.ECSigningJWK:
		return j.Thumbprint()
	case *protocolv2.Ed25519SigningJWK:
		return j.Thumbprint()
	case *protocolv2.AKPSigningJWK:
		return j.Thumbprint()
	default:
		return "", fmt.Errorf("unexpected JWK type %T", jwk)
	}
}

// PublicKey returns the public key and its encodings
func (k *SigningKey) PublicKey() (*SigningPublicKey, error) {
	jwk, err := k.PublicJWK()
	if err != nil {
		return nil, err
	}

	pub, err := k.public()
	if err != nil {
		return nil, err
	}

	pem, err := protocolv2.EncodeSigningPublicKeyPEM(pub)
	if err != nil {
		return nil, err
	}

	return &SigningPublicKey{JWK: jwk, PEM: pem}, nil
}

// SSHPublicKey returns the OpenSSH authorized_keys line for ECDSA or Ed25519 keys
// Returns "" for Ed25519ph and ML-DSA keys as these have no SSH form in Revaulter
// Mirrors signingJwkToSshPublicKey in client/web/src/lib/crypto.ts
func (k *SigningKey) SSHPublicKey(comment string) (string, error) {
	if k == nil {
		return "", errors.New("the signing key is missing")
	}
	if k.Algorithm == protocolv2.SigningAlgEd25519ph || protocolv2.IsMLDSASigningAlgorithm(k.Algorithm) {
		return "", nil
	}
	if strings.ContainsAny(comment, "\r\n") {
		return "", errors.New("SSH public key comment must not contain line breaks")
	}

	pub, err := k.public()
	if err != nil {
		return "", err
	}

	var (
		keyType string
		blob    []byte
	)
	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		params, ok := protocolv2.ECDSAParameters(k.Algorithm)
		if !ok || p.Curve != params.Curve {
			return "", fmt.Errorf("public key is not on the curve of %s", k.Algorithm)
		}

		raw, eErr := p.Bytes()
		if eErr != nil {
			return "", fmt.Errorf("invalid %s public key: %w", k.Algorithm, eErr)
		}

		keyType = "ecdsa-sha2-" + params.SSHCurve
		blob = sshWireStrings([]byte(keyType), []byte(params.SSHCurve), raw)
	case ed25519.PublicKey:
		keyType = "ssh-ed25519"
		blob = sshWireStrings([]byte(keyType), []byte(p))
	default:
		return "", fmt.Errorf("unsupported public key type %T", pub)
	}

	suffix := ""
	if comment != "" {
		suffix = " " + comment
	}

	return keyType + " " + base64.StdEncoding.EncodeToString(blob) + suffix + "\n", nil
}

func sshWireStrings(parts ...[]byte) []byte {
	var total int
	for _, part := range parts {
		total += 4 + len(part)
	}

	out := make([]byte, 0, total)
	for _, part := range parts {
		// #nosec G115 -- SSH public key components are at most 133 bytes
		out = binary.BigEndian.AppendUint32(out, uint32(len(part)))
		out = append(out, part...)
	}

	return out
}

// Destroy zeroes the private key where the type allows it
func (k *SigningKey) Destroy() {
	if k == nil {
		return
	}

	clear(k.ed25519Key)

	// ECC and ML-DSA keys can't be zeroed, so they're only dropped
	k.ed25519Key = nil
	k.ecdsaKey = nil
	k.mldsaKey = nil
}

func (k *SigningKey) public() (crypto.PublicKey, error) {
	switch {
	case k == nil:
		return nil, errors.New("the signing key is missing")
	case k.ecdsaKey != nil:
		return &k.ecdsaKey.PublicKey, nil
	case k.ed25519Key != nil:
		pub, ok := k.ed25519Key.Public().(ed25519.PublicKey)
		if !ok {
			return nil, errors.New("unexpected Ed25519 public key type")
		}
		return pub, nil
	case k.mldsaKey != nil:
		return k.mldsaKey.PublicKey(), nil
	default:
		return nil, errors.New("the signing key is missing")
	}
}

func (k *SigningKey) publicJWK() (any, error) {
	pub, err := k.public()
	if err != nil {
		return nil, err
	}

	switch p := pub.(type) {
	case *ecdsa.PublicKey:
		jwk, err := protocolv2.ECSigningJWKFromECDSA(p)
		if err != nil {
			return nil, err
		}

		return &jwk, nil
	case ed25519.PublicKey:
		jwk, err := protocolv2.Ed25519SigningJWKFromPublicKey(p)
		if err != nil {
			return nil, err
		}
		return &jwk, nil
	case *mldsa.PublicKey:
		jwk, err := protocolv2.AKPSigningJWKFromPublicKey(p)
		if err != nil {
			return nil, err
		}
		return &jwk, nil
	default:
		return nil, fmt.Errorf("unexpected public key type %T", pub)
	}
}

// ecdsaDERToRaw converts an ASN.1 DER ECDSA signature to the fixed-size r||s form WebCrypto and CryptoKit use
func ecdsaDERToRaw(der []byte, coordinateSize int) ([]byte, error) {
	var sig struct {
		R *big.Int
		S *big.Int
	}
	rest, err := asn1.Unmarshal(der, &sig)
	if err != nil || len(rest) != 0 || sig.R == nil || sig.S == nil {
		return nil, errors.New("invalid ECDSA signature encoding")
	}
	if sig.R.Sign() <= 0 || sig.S.Sign() <= 0 || sig.R.BitLen() > 8*coordinateSize || sig.S.BitLen() > 8*coordinateSize {
		return nil, errors.New("invalid ECDSA signature values")
	}

	raw := make([]byte, 2*coordinateSize)
	sig.R.FillBytes(raw[:coordinateSize])
	sig.S.FillBytes(raw[coordinateSize:])
	return raw, nil
}
