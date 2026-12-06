package protocolv2

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/utils"
)

// ECSigningJWK is the public JWK format for a published ECDSA signing key: ES256 (P-256), ES384 (P-384), or ES512 (P-521)
// It permits optional JWA metadata fields since published keys are long-lived and clients may legitimately set them
type ECSigningJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`

	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`

	// D must never be set on a published key — it is the private scalar
	D string `json:"d,omitempty"`
}

// ValidateSigningKey enforces the structural and algorithmic constraints for a published ECDSA signing JWK
func (j *ECSigningJWK) ValidateSigningKey() error {
	_, _, _, err := j.validateAndDecode()
	return err
}

func (j *ECSigningJWK) validateAndDecode() (ECDSAParams, []byte, []byte, error) {
	if j.Kty != "EC" {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'kty': %q", j.Kty)
	}
	params, ok := ecdsaParametersForJWKCurve(j.Crv)
	if !ok {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'crv': %q", j.Crv)
	}
	if j.X == "" || j.Y == "" {
		return ECDSAParams{}, nil, nil, errors.New("JWK is missing 'x' or 'y'")
	}
	if j.D != "" {
		return ECDSAParams{}, nil, nil, errors.New("JWK must not include private member 'd'")
	}
	if j.Alg != "" && j.Alg != params.Algorithm {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'alg': %q", j.Alg)
	}
	if j.Use != "" && j.Use != "sig" {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'use': %q", j.Use)
	}

	// Decode and length-check the coordinates as canonical base64url here rather than relying on ToECDSAPublicKey
	// Thumbprint() builds its canonical JSON by string concatenation, so X and Y must never contain non-canonical characters
	x, err := utils.DecodeBase64URLFixed(j.X, params.CoordinateSize)
	if err != nil {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'x': %w", err)
	}

	y, err := utils.DecodeBase64URLFixed(j.Y, params.CoordinateSize)
	if err != nil {
		return ECDSAParams{}, nil, nil, fmt.Errorf("invalid JWK 'y': %w", err)
	}

	return params, x, y, nil
}

// Algorithm returns the signing algorithm of the key's curve
func (j *ECSigningJWK) Algorithm() (string, error) {
	params, _, _, err := j.validateAndDecode()
	if err != nil {
		return "", err
	}

	return params.Algorithm, nil
}

// ToECDSAPublicKey converts the signing JWK into a *ecdsa.PublicKey on the key's curve, checking that the point is on the curve
func (j *ECSigningJWK) ToECDSAPublicKey() (*ecdsa.PublicKey, error) {
	params, x, y, err := j.validateAndDecode()
	if err != nil {
		return nil, err
	}

	point := make([]byte, 1+2*params.CoordinateSize)
	point[0] = 0x04
	copy(point[1:1+params.CoordinateSize], x)
	copy(point[1+params.CoordinateSize:], y)

	pk, err := ecdsa.ParseUncompressedPublicKey(params.Curve, point)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public point: %w", params.JWKCurve, err)
	}

	return pk, nil
}

// Thumbprint returns the RFC 7638 JWK thumbprint of the signing key as a base64url-encoded SHA-256 digest
// The thumbprint is computed only over the required members (crv, kty, x, y) in lexicographic order
func (j *ECSigningJWK) Thumbprint() (string, error) {
	err := j.ValidateSigningKey()
	if err != nil {
		return "", err
	}

	// Serialize as JSON by hand (in alphabetic order) to ensure the response is consistent
	canonical := `{"crv":"` + j.Crv + `","kty":"` + j.Kty + `","x":"` + j.X + `","y":"` + j.Y + `"}`
	return utils.SHA256Base64URL([]byte(canonical)), nil
}

// ECSigningJWKFromECDSA converts a *ecdsa.PublicKey on P-256, P-384, or P-521 to a JWK
func ECSigningJWKFromECDSA(pk *ecdsa.PublicKey) (ECSigningJWK, error) {
	if pk == nil || pk.Curve == nil {
		return ECSigningJWK{}, errors.New("public key is nil")
	}

	var params ECDSAParams
	switch pk.Curve {
	case elliptic.P256():
		params, _ = ECDSAParameters(SigningAlgES256)
	case elliptic.P384():
		params, _ = ECDSAParameters(SigningAlgES384)
	case elliptic.P521():
		params, _ = ECDSAParameters(SigningAlgES512)
	default:
		return ECSigningJWK{}, errors.New("public key is not on P-256, P-384, or P-521")
	}

	raw, err := pk.Bytes()
	if err != nil {
		return ECSigningJWK{}, fmt.Errorf("encode %s public key: %w", params.JWKCurve, err)
	}

	if len(raw) != 1+2*params.CoordinateSize || raw[0] != 0x04 {
		return ECSigningJWK{}, fmt.Errorf("unexpected %s key encoding length: %d", params.JWKCurve, len(raw))
	}

	return ECSigningJWK{
		Kty: "EC",
		Crv: params.JWKCurve,
		X:   base64.RawURLEncoding.EncodeToString(raw[1 : 1+params.CoordinateSize]),
		Y:   base64.RawURLEncoding.EncodeToString(raw[1+params.CoordinateSize:]),
	}, nil
}

// ParseECSigningJWK parses and validates an EC public JWK and checks that its curve matches algorithm
func ParseECSigningJWK(raw []byte, algorithm string) (ECSigningJWK, error) {
	params, ok := ECDSAParameters(algorithm)
	if !ok {
		return ECSigningJWK{}, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	var j ECSigningJWK
	err := json.Unmarshal(raw, &j)
	if err != nil {
		return ECSigningJWK{}, fmt.Errorf("invalid JWK JSON: %w", err)
	}

	err = j.ValidateSigningKey()
	if err != nil {
		return ECSigningJWK{}, err
	}

	if j.Crv != params.JWKCurve {
		return ECSigningJWK{}, fmt.Errorf("JWK is on %q, but %s requires %q", j.Crv, algorithm, params.JWKCurve)
	}

	return j, nil
}

// ParseECSigningPEM parses a PEM-encoded PKIX public key on algorithm's curve and returns its uncompressed SEC1 bytes (0x04 || X || Y)
func ParseECSigningPEM(pemBytes []byte, algorithm string) ([]byte, error) {
	params, ok := ECDSAParameters(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	pk, err := decodePublicKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}

	ecPub, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("PEM public key is not an ECDSA key")
	}
	if ecPub.Curve != params.Curve {
		return nil, fmt.Errorf("public key must be on %s", params.JWKCurve)
	}

	raw, err := ecPub.Bytes()
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key: %w", params.JWKCurve, err)
	}

	return raw, nil
}

// Ed25519SigningJWK is the public JWK format for a published Ed25519 signing key
type Ed25519SigningJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`

	Alg string `json:"alg,omitempty"`
	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`

	// D must never be set on a published key — it is the private scalar/seed material
	D string `json:"d,omitempty"`
}

// ValidateSigningKey enforces the structural and algorithmic constraints for a published Ed25519 signing JWK
func (j *Ed25519SigningJWK) ValidateSigningKey() error {
	if j.Kty != "OKP" {
		return fmt.Errorf("invalid JWK 'kty': %q", j.Kty)
	}
	if j.Crv != "Ed25519" {
		return fmt.Errorf("invalid JWK 'crv': %q", j.Crv)
	}
	if j.X == "" {
		return errors.New("JWK is missing 'x'")
	}
	if j.D != "" {
		return errors.New("JWK must not include private member 'd'")
	}
	if j.Alg != "" && j.Alg != "EdDSA" {
		return fmt.Errorf("invalid JWK 'alg': %q", j.Alg)
	}
	if j.Use != "" && j.Use != "sig" {
		return fmt.Errorf("invalid JWK 'use': %q", j.Use)
	}

	_, err := utils.DecodeBase64URLFixed(j.X, ed25519.PublicKeySize)
	if err != nil {
		return fmt.Errorf("invalid JWK 'x': %w", err)
	}

	return nil
}

// ToPublicKey converts the signing JWK into an ed25519.PublicKey
func (j *Ed25519SigningJWK) ToPublicKey() (ed25519.PublicKey, error) {
	err := j.ValidateSigningKey()
	if err != nil {
		return nil, err
	}

	x, err := utils.DecodeBase64URLFixed(j.X, ed25519.PublicKeySize)
	if err != nil {
		return nil, fmt.Errorf("invalid JWK 'x': %w", err)
	}

	return ed25519.PublicKey(x), nil
}

// Thumbprint returns the RFC 7638 JWK thumbprint of the signing key as a base64url-encoded SHA-256 digest
// The thumbprint is computed only over the required members (crv, kty, x) in lexicographic order
func (j *Ed25519SigningJWK) Thumbprint() (string, error) {
	err := j.ValidateSigningKey()
	if err != nil {
		return "", err
	}

	// Serialize as JSON by hand (in alphabetic order) to ensure the response is consistent
	canonical := `{"crv":"` + j.Crv + `","kty":"` + j.Kty + `","x":"` + j.X + `"}`
	return utils.SHA256Base64URL([]byte(canonical)), nil
}

// Ed25519SigningJWKFromPublicKey converts an Ed25519 public key to a JWK
func Ed25519SigningJWKFromPublicKey(pk ed25519.PublicKey) (Ed25519SigningJWK, error) {
	if len(pk) != ed25519.PublicKeySize {
		return Ed25519SigningJWK{}, fmt.Errorf("unexpected Ed25519 key encoding length: %d", len(pk))
	}

	return Ed25519SigningJWK{
		Kty: "OKP",
		Crv: "Ed25519",
		X:   base64.RawURLEncoding.EncodeToString(pk),
	}, nil
}

// ParseEd25519SigningJWK parses and validates a JWK from JSON bytes
func ParseEd25519SigningJWK(raw []byte) (Ed25519SigningJWK, error) {
	var j Ed25519SigningJWK
	err := json.Unmarshal(raw, &j)
	if err != nil {
		return Ed25519SigningJWK{}, fmt.Errorf("invalid JWK JSON: %w", err)
	}

	err = j.ValidateSigningKey()
	if err != nil {
		return Ed25519SigningJWK{}, err
	}

	return j, nil
}

// ParseEd25519SigningPEM parses a PEM-encoded PKIX public key and returns the raw Ed25519 public key bytes
func ParseEd25519SigningPEM(pemBytes []byte) ([]byte, error) {
	pk, err := decodePublicKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}

	// Accept only Ed25519 keys
	edPub, ok := pk.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("PEM public key is not an Ed25519 key")
	}
	if len(edPub) != ed25519.PublicKeySize {
		return nil, fmt.Errorf("public key must be %d bytes", ed25519.PublicKeySize)
	}

	return []byte(edPub), nil
}

// AKPSigningJWK is the public JWK format for a published ML-DSA signing key
// It carries the raw FIPS 204 public key in `pub`, and require `alg`, because the key encoding alone doesn't say which parameter set it's for
type AKPSigningJWK struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Pub string `json:"pub"`

	Use string `json:"use,omitempty"`
	Kid string `json:"kid,omitempty"`

	// Priv must never be set on a published key: it's the private key seed
	Priv string `json:"priv,omitempty"`
}

// ValidateSigningKey enforces the structural and algorithmic constraints for a published ML-DSA signing JWK
func (j *AKPSigningJWK) ValidateSigningKey() error {
	if j.Kty != "AKP" {
		return fmt.Errorf("invalid JWK 'kty': %q", j.Kty)
	}
	params, ok := MLDSAParameters(j.Alg)
	if !ok {
		return fmt.Errorf("invalid JWK 'alg': %q", j.Alg)
	}
	if j.Pub == "" {
		return errors.New("JWK is missing 'pub'")
	}
	if j.Priv != "" {
		return errors.New("JWK must not include private member 'priv'")
	}
	if j.Use != "" && j.Use != "sig" {
		return fmt.Errorf("invalid JWK 'use': %q", j.Use)
	}

	// Thumbprint() builds its canonical JSON by string concatenation, so it must never see a value containing JSON-significant characters
	_, err := utils.DecodeBase64URLFixed(j.Pub, params.PublicKeySize())
	if err != nil {
		return fmt.Errorf("invalid JWK 'pub': %w", err)
	}

	return nil
}

// ToPublicKey converts the signing JWK into an ML-DSA public key for the parameter set in `alg`
func (j *AKPSigningJWK) ToPublicKey() (*mldsa.PublicKey, error) {
	err := j.ValidateSigningKey()
	if err != nil {
		return nil, err
	}

	params, _ := MLDSAParameters(j.Alg)
	pub, err := utils.DecodeBase64URLFixed(j.Pub, params.PublicKeySize())
	if err != nil {
		return nil, fmt.Errorf("invalid JWK 'pub': %w", err)
	}

	pk, err := mldsa.NewPublicKey(params, pub)
	if err != nil {
		return nil, fmt.Errorf("invalid %s public key: %w", j.Alg, err)
	}

	return pk, nil
}

// Thumbprint returns the JWK thumbprint of the signing key as a base64url-encoded SHA-256 digest
// For AKP keys the thumbprint covers the required members (alg, kty, pub) in lexicographic order, following RFC 7638
func (j *AKPSigningJWK) Thumbprint() (string, error) {
	err := j.ValidateSigningKey()
	if err != nil {
		return "", err
	}

	// Serialize as JSON by hand (in alphabetic order) to ensure the response is consistent
	canonical := `{"alg":"` + j.Alg + `","kty":"` + j.Kty + `","pub":"` + j.Pub + `"}`
	return utils.SHA256Base64URL([]byte(canonical)), nil
}

// AKPSigningJWKFromPublicKey converts an ML-DSA public key to a JWK
func AKPSigningJWKFromPublicKey(pk *mldsa.PublicKey) (AKPSigningJWK, error) {
	if pk == nil {
		return AKPSigningJWK{}, errors.New("public key is nil")
	}

	alg := pk.Parameters().String()
	_, ok := MLDSAParameters(alg)
	if !ok {
		return AKPSigningJWK{}, fmt.Errorf("unsupported ML-DSA parameter set %q", alg)
	}

	return AKPSigningJWK{
		Kty: "AKP",
		Alg: alg,
		Pub: base64.RawURLEncoding.EncodeToString(pk.Bytes()),
	}, nil
}

// ParseAKPSigningJWK parses and validates a JWK from JSON bytes, and checks that it's a key for algorithm
func ParseAKPSigningJWK(raw []byte, algorithm string) (AKPSigningJWK, error) {
	var j AKPSigningJWK
	err := json.Unmarshal(raw, &j)
	if err != nil {
		return AKPSigningJWK{}, fmt.Errorf("invalid JWK JSON: %w", err)
	}

	err = j.ValidateSigningKey()
	if err != nil {
		return AKPSigningJWK{}, err
	}

	if j.Alg != algorithm {
		return AKPSigningJWK{}, fmt.Errorf("JWK is for %q, not %q", j.Alg, algorithm)
	}

	return j, nil
}

// ParseMLDSASigningPEM parses a PEM-encoded PKIX public key and returns the raw ML-DSA public key, if it's a key for algorithm
func ParseMLDSASigningPEM(pemBytes []byte, algorithm string) ([]byte, error) {
	params, ok := MLDSAParameters(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	pk, err := decodePublicKeyPEM(pemBytes)
	if err != nil {
		return nil, err
	}

	mlPub, ok := pk.(*mldsa.PublicKey)
	if !ok {
		return nil, errors.New("PEM public key is not an ML-DSA key")
	}
	if mlPub.Parameters() != params {
		return nil, fmt.Errorf("PEM public key is for %s, not %s", mlPub.Parameters(), algorithm)
	}

	return mlPub.Bytes(), nil
}

// decodePublicKeyPEM decodes a PEM document that holds a single PKIX public key block and nothing else
func decodePublicKeyPEM(pemBytes []byte) (any, error) {
	block, _ := pem.Decode(pemBytes)
	if block == nil {
		return nil, errors.New("invalid PEM: no block found")
	}

	// We only support keys in PKIX format, which are in PEM blocks of type "PUBLIC KEY"
	if block.Type != "PUBLIC KEY" {
		return nil, fmt.Errorf("invalid PEM block type: %q", block.Type)
	}

	// pem.Decode skips anything before and after the block, so compare the input with a re-encoding of the block, ignoring whitespace
	// This rejects headers, other blocks, and any other data around the block
	reencoded := pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: block.Bytes})
	if !equalIgnoringWhitespace(pemBytes, reencoded) {
		return nil, errors.New("invalid PEM: it must contain only the public key block, with no headers")
	}

	pk, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("invalid PKIX public key: %w", err)
	}

	return pk, nil
}

// EncodeSigningPublicKeyPEM encodes a signing public key as a PEM block holding the PKIX public key
func EncodeSigningPublicKeyPEM(pub any) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("failed to encode the public key: %w", err)
	}

	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), nil
}

// equalIgnoringWhitespace reports whether a and b are equal once ASCII whitespace is removed from both
func equalIgnoringWhitespace(a, b []byte) bool {
	var i, j int
	for {
		for i < len(a) && isASCIIWhitespace(a[i]) {
			i++
		}
		for j < len(b) && isASCIIWhitespace(b[j]) {
			j++
		}

		// Equal only if both run out at the same time
		if i == len(a) || j == len(b) {
			return i == len(a) && j == len(b)
		}
		if a[i] != b[j] {
			return false
		}
		i++
		j++
	}
}

// isASCIIWhitespace reports whether c is an ASCII whitespace character
func isASCIIWhitespace(c byte) bool {
	switch c {
	case ' ', '\t', '\n', '\v', '\f', '\r':
		return true
	default:
		return false
	}
}
