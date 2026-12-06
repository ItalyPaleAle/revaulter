package cryptocore

import (
	"bytes"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/pkg/revaulter"
)

const testUserID = "user-1"

// testRequest is a request created the way the CLI creates it, with the transport key the CLI decrypts the response with
type testRequest struct {
	shown     RequestSummary
	req       Request
	transport *clientcore.TransportKeyPair
}

// newTestRequest encrypts a request payload to the user's request key, as the CLI does
func newTestRequest(t *testing.T, primaryKey []byte, operation string, keyLabel string, algorithm string, inner protocolv2.RequestPayloadInner) *testRequest {
	t.Helper()

	requestKey, err := DeriveRequestEncKey(primaryKey, testUserID)
	require.NoError(t, err)

	transport, err := clientcore.NewTransportKeyPair()
	require.NoError(t, err)
	if inner.ClientTransportKey == "" {
		inner.ClientTransportKey = transport.Public
	}

	kemCt, nonce, ciphertext, err := clientcore.EncryptRequestPayload(requestKey.PublicKey(), inner, clientcore.BuildRequestEncAAD(algorithm, keyLabel, operation))
	require.NoError(t, err)

	now := time.Now().Unix()
	shown := RequestSummary{
		State:         "state-" + operation + "-" + algorithm,
		Status:        "pending",
		Operation:     operation,
		UserID:        testUserID,
		KeyLabel:      keyLabel,
		Algorithm:     algorithm,
		Requestor:     "192.0.2.1",
		RequestorAuth: "requestKey",
		Date:          now,
		Expiry:        now + 300,
		Note:          "test request",
	}

	return &testRequest{
		shown: shown,
		req: Request{
			RequestSummary: shown,
			EncryptedRequest: protocolv2.RequestEncEnvelope{
				KemCiphertext: kemCt,
				Nonce:         nonce,
				Ciphertext:    ciphertext,
			},
		},
		transport: transport,
	}
}

// approve opens and approves the request, then decrypts the result as the CLI does
func (tr *testRequest) approve(t *testing.T, primaryKey []byte) (*Approval, []byte) {
	t.Helper()

	opened, err := OpenRequest(&tr.shown, &tr.req, testUserID, primaryKey)
	require.NoError(t, err)

	approval, err := Approve(&tr.shown, opened, testUserID, primaryKey)
	require.NoError(t, err)
	require.NotNil(t, approval.ResponseEnvelope)

	// The server validates the envelope before storing it
	env := *approval.ResponseEnvelope
	err = env.Validate()
	require.NoError(t, err)

	aad := clientcore.BuildTransportAAD(tr.req.State, tr.req.Operation, tr.req.Algorithm)
	plaintext, err := clientcore.DecryptResponseEnvelope(tr.req.State, tr.transport, approval.ResponseEnvelope, aad)
	require.NoError(t, err)

	return approval, plaintext
}

// decodeStrict decodes JSON and fails on fields the target doesn't have
func decodeStrict(t *testing.T, data []byte, out any) {
	t.Helper()

	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	err := dec.Decode(out)
	require.NoError(t, err)
}

func b64(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func TestApproveSign(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)
	message := []byte("the message to sign")
	sha256Digest := sha256.Sum256(message)
	sha384Digest := sha512.Sum384(message)
	sha512Digest := sha512.Sum512(message)

	inputs := map[string][]byte{
		protocolv2.SigningAlgES256:     sha256Digest[:],
		protocolv2.SigningAlgES384:     sha384Digest[:],
		protocolv2.SigningAlgES512:     sha512Digest[:],
		protocolv2.SigningAlgEd25519:   message,
		protocolv2.SigningAlgEd25519ph: sha512Digest[:],
	}

	for algorithm, input := range inputs {
		t.Run(algorithm, func(t *testing.T) {
			tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "signing", algorithm, protocolv2.RequestPayloadInner{Value: b64(input)})
			approval, plaintext := tr.approve(t, primaryKey)

			// The same checks as pkg/revaulter's Sign
			var res struct {
				State        string `json:"state"`
				Operation    string `json:"operation"`
				Algorithm    string `json:"algorithm"`
				KeyLabel     string `json:"keyLabel"`
				Signature    string `json:"signature"`
				SigningKeyID string `json:"signingKeyId"`
			}
			decodeStrict(t, plaintext, &res)
			assert.Equal(t, tr.req.State, res.State)
			assert.Equal(t, protocolv2.OperationSign, res.Operation)
			assert.Equal(t, algorithm, res.Algorithm)
			assert.Equal(t, "signing", res.KeyLabel)

			// The public key is sent to the server with the approval
			require.NotNil(t, approval.PublicKey)
			block, _ := pem.Decode([]byte(approval.PublicKey.PEM))
			require.NotNil(t, block)
			pub, err := x509.ParsePKIXPublicKey(block.Bytes)
			require.NoError(t, err)

			var thumbprint string
			if protocolv2.IsECDSASigningAlgorithm(algorithm) {
				jwk, err := protocolv2.ParseECSigningJWK(approval.PublicKey.JWK, algorithm)
				require.NoError(t, err)
				thumbprint, err = jwk.Thumbprint()
				require.NoError(t, err)
			} else {
				jwk, err := protocolv2.ParseEd25519SigningJWK(approval.PublicKey.JWK)
				require.NoError(t, err)
				thumbprint, err = jwk.Thumbprint()
				require.NoError(t, err)
			}
			assert.Equal(t, thumbprint, res.SigningKeyID)

			// The CLI's verifier accepts the signature over the original message
			signature, err := base64.RawURLEncoding.DecodeString(res.Signature)
			require.NoError(t, err)
			key := &revaulter.SigningKey{KeyLabel: "signing", Algorithm: algorithm, KeyID: thumbprint, PublicKey: pub}
			err = key.Verify(revaulter.VerifyRequest{Message: message, Signature: signature})
			require.NoError(t, err)

			err = key.Verify(revaulter.VerifyRequest{Message: []byte("another message"), Signature: signature})
			require.ErrorIs(t, err, revaulter.ErrInvalidSignature)
		})
	}
}

func TestApproveSignMLDSA(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)
	message := []byte(strings.Repeat("the message to sign ", 50))

	for _, algorithm := range []string{protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87} {
		// The requester computes μ from the public key the server stores, which is the one the browser derives
		signingKey, err := DeriveSigningKey(primaryKey, testUserID, "signing", algorithm)
		require.NoError(t, err)
		mu, err := protocolv2.MLDSAMu(signingKey.mldsaKey.PublicKey(), message)
		require.NoError(t, err)
		signingKey.Destroy()

		t.Run(algorithm, func(t *testing.T) {
			tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "signing", algorithm, protocolv2.RequestPayloadInner{Value: b64(mu)})
			approval, plaintext := tr.approve(t, primaryKey)

			var res struct {
				State        string `json:"state"`
				Operation    string `json:"operation"`
				Algorithm    string `json:"algorithm"`
				KeyLabel     string `json:"keyLabel"`
				Signature    string `json:"signature"`
				SigningKeyID string `json:"signingKeyId"`
			}
			decodeStrict(t, plaintext, &res)
			assert.Equal(t, algorithm, res.Algorithm)

			// The public key sent to the server is an AKP JWK and a PEM of the same key
			require.NotNil(t, approval.PublicKey)
			jwk, err := protocolv2.ParseAKPSigningJWK(approval.PublicKey.JWK, algorithm)
			require.NoError(t, err)
			thumbprint, err := jwk.Thumbprint()
			require.NoError(t, err)
			assert.Equal(t, thumbprint, res.SigningKeyID)

			pemRaw, err := protocolv2.ParseMLDSASigningPEM([]byte(approval.PublicKey.PEM), algorithm)
			require.NoError(t, err)
			pub, err := jwk.ToPublicKey()
			require.NoError(t, err)
			assert.Equal(t, pub.Bytes(), pemRaw)

			// Signing μ gives a signature of the message that a standard ML-DSA verifier accepts
			signature, err := base64.RawURLEncoding.DecodeString(res.Signature)
			require.NoError(t, err)
			sigSize, err := protocolv2.SigningSignatureSize(algorithm)
			require.NoError(t, err)
			assert.Len(t, signature, sigSize)

			key := &revaulter.SigningKey{
				KeyLabel:  "signing",
				Algorithm: algorithm,
				KeyID:     thumbprint,
				PublicKey: pub,
			}
			err = key.Verify(revaulter.VerifyRequest{Message: message, Signature: signature})
			require.NoError(t, err)

			err = key.Verify(revaulter.VerifyRequest{Message: []byte("another message"), Signature: signature})
			require.ErrorIs(t, err, revaulter.ErrInvalidSignature)
		})
	}
}

func TestDeriveSigningKeyMLDSA(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)

	thumbprints := map[string]string{}
	for _, algorithm := range []string{protocolv2.SigningAlgMLDSA44, protocolv2.SigningAlgMLDSA65, protocolv2.SigningAlgMLDSA87} {
		for _, keyLabel := range []string{"default", "release"} {
			key, err := DeriveSigningKey(primaryKey, testUserID, keyLabel, algorithm)
			require.NoError(t, err)
			thumbprint, err := key.Thumbprint()
			require.NoError(t, err)

			// Derivation is deterministic
			again, err := DeriveSigningKey(primaryKey, testUserID, keyLabel, algorithm)
			require.NoError(t, err)
			againThumbprint, err := again.Thumbprint()
			require.NoError(t, err)
			assert.Equal(t, thumbprint, againThumbprint)

			// ML-DSA keys have no SSH form
			sshKey, err := key.SSHPublicKey("comment")
			require.NoError(t, err)
			assert.Empty(t, sshKey)

			_, seen := thumbprints[thumbprint]
			assert.False(t, seen, "every algorithm and label gets its own key")
			thumbprints[thumbprint] = algorithm + "/" + keyLabel
		}
	}

	// ML-DSA keys sign only μ
	mlKey, err := DeriveSigningKey(primaryKey, testUserID, "default", protocolv2.SigningAlgMLDSA65)
	require.NoError(t, err)
	_, err = mlKey.Sign([]byte("a message instead of μ"))
	require.ErrorContains(t, err, "an ML-DSA-65 μ must be exactly 64 bytes")

	// The proof of possession is a signature of the possession message, which the server verifies
	thumbprint, err := mlKey.Thumbprint()
	require.NoError(t, err)
	payload := &protocolv2.SigningKeyPublicationPayload{
		UserID:          testUserID,
		Algorithm:       protocolv2.SigningAlgMLDSA65,
		KeyLabel:        "default",
		KeyID:           thumbprint,
		WrappedKeyEpoch: 1,
		CreatedAt:       time.Now().Unix(),
		V:               protocolv2.SigningKeyPublicationVersion,
	}
	possession, err := mlKey.SignPossession(payload)
	require.NoError(t, err)
	jwk, err := mlKey.PublicJWK()
	require.NoError(t, err)
	err = protocolv2.VerifySigningKeyPossession(protocolv2.SigningAlgMLDSA65, jwk, payload, possession)
	require.NoError(t, err)

	// The algorithm must be in canonical form, since it's bound into the derivation
	_, err = DeriveSigningKey(primaryKey, testUserID, "default", "ml-dsa-65")
	require.ErrorContains(t, err, "unsupported signing algorithm")
}

func TestApproveEncryptDecrypt(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)
	plaintext := []byte("the secret to protect")

	for _, algorithm := range []string{protocolv2.EncryptionAlgA256GCM, protocolv2.EncryptionAlgC20P, protocolv2.EncryptionAlgXC20P, "aes-256-gcm"} {
		for _, additionalData := range [][]byte{nil, []byte("context")} {
			name := algorithm
			if additionalData != nil {
				name += " with additional data"
			}

			t.Run(name, func(t *testing.T) {
				// Encrypt
				tr := newTestRequest(t, primaryKey, protocolv2.OperationEncrypt, "default", algorithm, protocolv2.RequestPayloadInner{
					Value:          b64(plaintext),
					AdditionalData: b64(additionalData),
				})
				approval, result := tr.approve(t, primaryKey)
				assert.Nil(t, approval.PublicKey)

				// The same checks as pkg/revaulter's Encrypt
				var enc struct {
					State          string `json:"state"`
					Operation      string `json:"operation"`
					Algorithm      string `json:"algorithm"`
					Value          string `json:"value"`
					Nonce          string `json:"nonce"`
					Tag            string `json:"tag"`
					AdditionalData string `json:"additionalData"`
				}
				decodeStrict(t, result, &enc)
				assert.Equal(t, tr.req.State, enc.State)
				assert.Equal(t, protocolv2.OperationEncrypt, enc.Operation)
				assert.Equal(t, algorithm, enc.Algorithm)
				assert.Equal(t, b64(additionalData), enc.AdditionalData)

				nonce := mustB64(t, enc.Nonce)
				tag := mustB64(t, enc.Tag)
				err := protocolv2.ValidateEncryptionNonceAndTag(algorithm, nonce, tag)
				require.NoError(t, err)

				// Decrypt what was encrypted
				tr = newTestRequest(t, primaryKey, protocolv2.OperationDecrypt, "default", algorithm, protocolv2.RequestPayloadInner{
					Value:          enc.Value,
					Nonce:          enc.Nonce,
					Tag:            enc.Tag,
					AdditionalData: enc.AdditionalData,
				})
				_, result = tr.approve(t, primaryKey)

				var dec struct {
					State     string `json:"state"`
					Operation string `json:"operation"`
					Algorithm string `json:"algorithm"`
					Value     string `json:"value"`
				}
				decodeStrict(t, result, &dec)
				assert.Equal(t, tr.req.State, dec.State)
				assert.Equal(t, protocolv2.OperationDecrypt, dec.Operation)
				assert.Equal(t, plaintext, mustB64(t, dec.Value))
			})
		}
	}

	t.Run("every spelling decrypts", func(t *testing.T) {
		tr := newTestRequest(t, primaryKey, protocolv2.OperationEncrypt, "default", "A256GCM", protocolv2.RequestPayloadInner{Value: b64(plaintext)})
		_, result := tr.approve(t, primaryKey)
		var enc map[string]string
		err := json.Unmarshal(result, &enc)
		require.NoError(t, err)

		tr = newTestRequest(t, primaryKey, protocolv2.OperationDecrypt, "default", "aes256gcm", protocolv2.RequestPayloadInner{
			Value: enc["value"],
			Nonce: enc["nonce"],
			Tag:   enc["tag"],
		})
		_, result = tr.approve(t, primaryKey)
		var dec map[string]string
		err = json.Unmarshal(result, &dec)
		require.NoError(t, err)
		assert.Equal(t, plaintext, mustB64(t, dec["value"]))
	})
}

func TestOpenRequestVerificationCode(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)
	digest := sha256.Sum256([]byte("message"))

	open := func(t *testing.T, code protocolv2.VerificationCode) (*OpenedRequest, error) {
		t.Helper()

		tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{
			Value:            b64(digest[:]),
			VerificationCode: code,
		})
		return OpenRequest(&tr.shown, &tr.req, testUserID, primaryKey)
	}

	t.Run("code set by the CLI", func(t *testing.T) {
		code, err := protocolv2.NewVerificationCode()
		require.NoError(t, err)

		opened, err := open(t, code)
		require.NoError(t, err)
		assert.Equal(t, code, opened.VerificationCode)
		assert.Equal(t, code.Text(), opened.VerificationCode.Text())
		assert.Equal(t, code.Emoji(), opened.VerificationCode.Emoji())
		assert.Len(t, strings.Fields(opened.VerificationCode.Emoji()), 3)
	})

	t.Run("lowercase with the letter O", func(t *testing.T) {
		opened, err := open(t, "abco12")
		require.NoError(t, err)
		assert.Equal(t, protocolv2.VerificationCode("ABC012"), opened.VerificationCode)
		assert.Equal(t, "ABC 012", opened.VerificationCode.Text())
	})

	t.Run("no code from an older client", func(t *testing.T) {
		opened, err := open(t, "")
		require.NoError(t, err)
		assert.Empty(t, opened.VerificationCode)
	})

	t.Run("invalid code", func(t *testing.T) {
		for _, code := range []protocolv2.VerificationCode{"ABC-12", "ABC1234", "ÀBC123"} {
			_, err := open(t, code)
			require.ErrorIs(t, err, ErrInvalidVerificationCode, string(code))
		}
	})
}

// TestApproveRejections has one case for each check in request-details.ts and request-execution.ts
func TestApproveRejections(t *testing.T) {
	primaryKey := randomBytes(t, PrimaryKeySize)
	sha256Digest := sha256.Sum256([]byte("message"))
	sha512Digest := sha512.Sum512([]byte("message"))

	t.Run("details differ from the ones shown", func(t *testing.T) {
		mutations := map[string]func(s *RequestSummary){
			"state":         func(s *RequestSummary) { s.State = "other" },
			"operation":     func(s *RequestSummary) { s.Operation = protocolv2.OperationEncrypt },
			"keyLabel":      func(s *RequestSummary) { s.KeyLabel = "other" },
			"algorithm":     func(s *RequestSummary) { s.Algorithm = protocolv2.SigningAlgEd25519 },
			"note":          func(s *RequestSummary) { s.Note = "other" },
			"requestor":     func(s *RequestSummary) { s.Requestor = "198.51.100.1" },
			"requestorAuth": func(s *RequestSummary) { s.RequestorAuth = "oidc" },
			"oidcIssuer":    func(s *RequestSummary) { s.OIDCIssuer = "https://issuer.example" },
			"oidcSubject":   func(s *RequestSummary) { s.OIDCSubject = "subject" },
			"date":          func(s *RequestSummary) { s.Date++ },
			"expiry":        func(s *RequestSummary) { s.Expiry++ },
			"userId":        func(s *RequestSummary) { s.UserID = "user-2" },
		}
		for field, mutate := range mutations {
			t.Run(field, func(t *testing.T) {
				tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])})

				// The list shows one request and the server returns another
				shown := tr.shown
				mutate(&shown)
				_, err := OpenRequest(&shown, &tr.req, testUserID, primaryKey)
				require.ErrorIs(t, err, ErrRequestMismatch)

				// The listed request changes after it was opened
				opened, err := OpenRequest(&tr.shown, &tr.req, testUserID, primaryKey)
				require.NoError(t, err)
				_, err = Approve(&shown, opened, testUserID, primaryKey)
				require.ErrorIs(t, err, ErrRequestMismatch)
			})
		}

		t.Run("status is not compared", func(t *testing.T) {
			tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])})
			shown := tr.shown
			shown.Status = "completed"
			_, err := OpenRequest(&shown, &tr.req, testUserID, primaryKey)
			require.NoError(t, err)
		})

		t.Run("request for another user", func(t *testing.T) {
			tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])})
			_, err := OpenRequest(&tr.shown, &tr.req, "user-2", primaryKey)
			require.ErrorIs(t, err, ErrRequestMismatch)
			_, err = OpenRequest(&tr.shown, &tr.req, "", primaryKey)
			require.ErrorIs(t, err, ErrRequestMismatch)
		})
	})

	t.Run("payload can't be decrypted", func(t *testing.T) {
		mutations := map[string]func(tr *testRequest){
			"wrong primary key": func(tr *testRequest) {},
			"tampered ciphertext": func(tr *testRequest) {
				tr.req.EncryptedRequest.Ciphertext = flipByte(t, tr.req.EncryptedRequest.Ciphertext, 0)
			},
			"tampered KEM ciphertext": func(tr *testRequest) {
				tr.req.EncryptedRequest.KemCiphertext = flipByte(t, tr.req.EncryptedRequest.KemCiphertext, 0)
			},
			"short nonce": func(tr *testRequest) {
				tr.req.EncryptedRequest.Nonce = b64(make([]byte, 8))
			},
			"non-canonical base64": func(tr *testRequest) {
				tr.req.EncryptedRequest.Nonce += "="
			},
			"metadata bound by the AAD": func(tr *testRequest) {
				tr.req.KeyLabel = "other"
				tr.shown.KeyLabel = "other"
			},
		}
		for name, mutate := range mutations {
			t.Run(name, func(t *testing.T) {
				tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])})
				mutate(tr)

				key := primaryKey
				if name == "wrong primary key" {
					key = randomBytes(t, PrimaryKeySize)
				}
				_, err := OpenRequest(&tr.shown, &tr.req, testUserID, key)
				require.ErrorIs(t, err, ErrRequestUndecryptable)
			})
		}

		t.Run("invalid transport key", func(t *testing.T) {
			tr := newTestRequest(t, primaryKey, protocolv2.OperationSign, "default", protocolv2.SigningAlgES256, protocolv2.RequestPayloadInner{
				Value:              b64(sha256Digest[:]),
				ClientTransportKey: b64(make([]byte, 32)),
			})
			_, err := OpenRequest(&tr.shown, &tr.req, testUserID, primaryKey)
			require.ErrorIs(t, err, ErrRequestUndecryptable)
		})
	})

	tests := map[string]struct {
		operation   string
		keyLabel    string
		algorithm   string
		inner       protocolv2.RequestPayloadInner
		errContains string
	}{
		"unsupported operation": {
			operation:   "verify",
			algorithm:   protocolv2.SigningAlgES256,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: `unsupported operation "verify"`,
		},
		"unsupported signing algorithm": {
			operation:   protocolv2.OperationSign,
			algorithm:   "RS256",
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: `unsupported signing algorithm "RS256"`,
		},
		"signing algorithm not in canonical form": {
			operation:   protocolv2.OperationSign,
			algorithm:   "es256",
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: `unsupported signing algorithm "es256"`,
		},
		"unsupported encryption algorithm": {
			operation:   protocolv2.OperationEncrypt,
			algorithm:   "A128GCM",
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x"))},
			errContains: `unsupported algorithm "A128GCM"`,
		},
		"sign with a nonce": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgES256,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:]), Nonce: b64(make([]byte, 12))},
			errContains: "sign: the nonce must be empty",
		},
		"sign with a tag": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgES256,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:]), Tag: b64(make([]byte, 16))},
			errContains: "sign: the tag must be empty",
		},
		"sign with additional data": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgEd25519,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("message")), AdditionalData: b64([]byte("aad"))},
			errContains: "sign: the additional data must be empty",
		},
		"ES256 digest of the wrong size": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgES256,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha512Digest[:])},
			errContains: "sign: an ES256 digest must be exactly 32 bytes",
		},
		"Ed25519ph digest of the wrong size": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgEd25519ph,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: "sign: an Ed25519ph digest must be exactly 64 bytes",
		},
		"key label not in canonical form": {
			operation:   protocolv2.OperationSign,
			keyLabel:    "Default",
			algorithm:   protocolv2.SigningAlgES256,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: `key label "Default" is not in canonical form`,
		},
		"encrypt with a nonce": {
			operation:   protocolv2.OperationEncrypt,
			algorithm:   protocolv2.EncryptionAlgXC20P,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Nonce: b64(make([]byte, 24))},
			errContains: "encrypt: the nonce must be empty",
		},
		"encrypt with a tag": {
			operation:   protocolv2.OperationEncrypt,
			algorithm:   protocolv2.EncryptionAlgXC20P,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Tag: b64(make([]byte, 16))},
			errContains: "encrypt: the tag must be empty",
		},
		"decrypt without a nonce": {
			operation:   protocolv2.OperationDecrypt,
			algorithm:   protocolv2.EncryptionAlgA256GCM,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Tag: b64(make([]byte, 16))},
			errContains: "decrypt: the nonce is missing",
		},
		"decrypt with a nonce of the wrong size": {
			operation:   protocolv2.OperationDecrypt,
			algorithm:   protocolv2.EncryptionAlgXC20P,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Nonce: b64(make([]byte, 12)), Tag: b64(make([]byte, 16))},
			errContains: "decrypt: the nonce for XC20P must be 24 bytes, got 12",
		},
		"decrypt without a tag": {
			operation:   protocolv2.OperationDecrypt,
			algorithm:   protocolv2.EncryptionAlgA256GCM,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Nonce: b64(make([]byte, 12))},
			errContains: "decrypt: the authentication tag is missing",
		},
		"decrypt with a tag of the wrong size": {
			operation:   protocolv2.OperationDecrypt,
			algorithm:   protocolv2.EncryptionAlgA256GCM,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Nonce: b64(make([]byte, 12)), Tag: b64(make([]byte, 15))},
			errContains: "decrypt: the authentication tag must be 16 bytes, got 15",
		},
		"decrypt a ciphertext that doesn't authenticate": {
			operation:   protocolv2.OperationDecrypt,
			algorithm:   protocolv2.EncryptionAlgA256GCM,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("x")), Nonce: b64(make([]byte, 12)), Tag: b64(make([]byte, 16))},
			errContains: "decryption failed",
		},
		"ML-DSA μ of the wrong size": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgMLDSA65,
			inner:       protocolv2.RequestPayloadInner{Value: b64(sha256Digest[:])},
			errContains: "sign: an ML-DSA-65 μ must be exactly 64 bytes",
		},
		"ML-DSA message instead of μ": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgMLDSA87,
			inner:       protocolv2.RequestPayloadInner{Value: b64([]byte("a message to sign, which isn't μ"))},
			errContains: "sign: an ML-DSA-87 μ must be exactly 64 bytes",
		},
		"value is not base64": {
			operation:   protocolv2.OperationSign,
			algorithm:   protocolv2.SigningAlgEd25519,
			inner:       protocolv2.RequestPayloadInner{Value: "not base64!"},
			errContains: "the request's value is not valid base64",
		},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			keyLabel := tc.keyLabel
			if keyLabel == "" {
				keyLabel = "default"
			}

			tr := newTestRequest(t, primaryKey, tc.operation, keyLabel, tc.algorithm, tc.inner)
			opened, err := OpenRequest(&tr.shown, &tr.req, testUserID, primaryKey)
			require.NoError(t, err)

			_, err = Approve(&tr.shown, opened, testUserID, primaryKey)
			require.ErrorContains(t, err, tc.errContains)
		})
	}
}
