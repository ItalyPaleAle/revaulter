package revaulter

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clienttest"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

// newTestClient starts a simulated Revaulter server and returns a client for it
func newTestClient(t *testing.T) (*clienttest.Server, *Client) {
	t.Helper()

	srv := clienttest.NewServer(t)
	client, err := New(Options{
		Server:       srv.URL,
		RequestKey:   clienttest.RequestKey,
		UserID:       clienttest.UserID,
		HTTPClient:   srv.HTTPClient(),
		NoTrustStore: true,
	})
	require.NoError(t, err)

	return srv, client
}

func TestNewValidatesOptions(t *testing.T) {
	t.Run("requires a server", func(t *testing.T) {
		_, err := New(Options{RequestKey: "key"})
		require.ErrorContains(t, err, "Server")
	})

	t.Run("requires a request key", func(t *testing.T) {
		_, err := New(Options{Server: "https://revaulter.example.com"})
		require.ErrorContains(t, err, "RequestKey")
	})

	t.Run("rejects an oversize note", func(t *testing.T) {
		_, err := New(Options{
			Server:     "https://revaulter.example.com",
			RequestKey: "key",
			Note:       strings.Repeat("a", MaxNoteLength+1),
		})
		require.ErrorContains(t, err, "note cannot be longer")
	})

	t.Run("trims the trailing slash from the server", func(t *testing.T) {
		client, err := New(Options{
			Server:     "https://revaulter.example.com/",
			RequestKey: "key",
			UserID:     "user-1",
		})
		require.NoError(t, err)
		require.Equal(t, "https://revaulter.example.com", client.Server())
	})
}

func TestEncryptDecryptRoundTrip(t *testing.T) {
	tests := []struct {
		algorithm         string
		expectedAlgorithm string
		nonceSize         int
	}{
		{algorithm: AlgorithmXC20P, expectedAlgorithm: AlgorithmXC20P, nonceSize: 24},
		{algorithm: AlgorithmA256GCM, expectedAlgorithm: AlgorithmA256GCM, nonceSize: 12},
		{algorithm: AlgorithmC20P, expectedAlgorithm: AlgorithmC20P, nonceSize: 12},
		// An empty algorithm selects the default
		{algorithm: "", expectedAlgorithm: DefaultEncryptionAlgorithm, nonceSize: 24},
	}

	for _, tt := range tests {
		t.Run("algorithm "+tt.expectedAlgorithm+" "+tt.algorithm, func(t *testing.T) {
			srv, client := newTestClient(t)
			ctx := t.Context()

			plaintext := []byte("hello revaulter")
			aad := []byte("bound metadata")

			enc, err := client.Encrypt(ctx, EncryptRequest{
				KeyLabel:       "My-Key",
				Algorithm:      tt.algorithm,
				Plaintext:      plaintext,
				AdditionalData: aad,
				Note:           "test note",
			})
			require.NoError(t, err)
			require.Equal(t, "my-key", enc.KeyLabel, "key labels are normalized to lowercase")
			require.Equal(t, tt.expectedAlgorithm, enc.Algorithm)
			require.NotEmpty(t, enc.Ciphertext)
			require.Len(t, enc.Nonce, tt.nonceSize)
			require.Len(t, enc.Tag, 16)
			require.Equal(t, aad, enc.AdditionalData)
			require.NotEmpty(t, enc.State)
			require.NotEqual(t, plaintext, enc.Ciphertext)

			require.Equal(t, "test note", srv.LastNote())
			require.True(t, strings.HasPrefix(srv.LastUserAgent(), "RevaulterGo/"), "unexpected user agent: %s", srv.LastUserAgent())
			require.True(t, strings.HasPrefix(srv.LastResultAuthorization(), "ResultToken rvr_"), "the result should be retrieved with the result token")

			dec, err := client.Decrypt(ctx, DecryptRequest{
				KeyLabel:       "my-key",
				Algorithm:      enc.Algorithm,
				Ciphertext:     enc.Ciphertext,
				Nonce:          enc.Nonce,
				Tag:            enc.Tag,
				AdditionalData: enc.AdditionalData,
			})
			require.NoError(t, err)
			require.Equal(t, plaintext, dec.Plaintext)
			require.Equal(t, "my-key", dec.KeyLabel)
		})
	}
}

func TestDecryptValidatesNonceAndTag(t *testing.T) {
	_, client := newTestClient(t)
	ctx := t.Context()

	tests := []struct {
		name      string
		algorithm string
		nonce     []byte
		tag       []byte
		expectErr string
	}{
		{name: "12-byte nonce for XC20P", algorithm: AlgorithmXC20P, nonce: make([]byte, 12), tag: make([]byte, 16), expectErr: "nonce for XC20P must be 24 bytes, got 12"},
		{name: "24-byte nonce for A256GCM", algorithm: AlgorithmA256GCM, nonce: make([]byte, 24), tag: make([]byte, 16), expectErr: "nonce for A256GCM must be 12 bytes, got 24"},
		{name: "missing nonce", algorithm: AlgorithmC20P, tag: make([]byte, 16), expectErr: "nonce for C20P must be 12 bytes, got 0"},
		{name: "short tag", algorithm: AlgorithmA256GCM, nonce: make([]byte, 12), tag: make([]byte, 4), expectErr: "authentication tag for A256GCM must be 16 bytes, got 4"},
		{name: "missing tag", algorithm: AlgorithmXC20P, nonce: make([]byte, 24), expectErr: "authentication tag for XC20P must be 16 bytes, got 0"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := client.Decrypt(ctx, DecryptRequest{
				KeyLabel:   "my-key",
				Algorithm:  tt.algorithm,
				Ciphertext: []byte("ciphertext"),
				Nonce:      tt.nonce,
				Tag:        tt.tag,
			})
			require.ErrorContains(t, err, tt.expectErr)
		})
	}
}

func TestOnRequestSubmitted(t *testing.T) {
	srv := clienttest.NewServer(t)

	var submitted []SubmittedRequest
	client, err := New(Options{
		Server:       srv.URL,
		RequestKey:   clienttest.RequestKey,
		UserID:       clienttest.UserID,
		HTTPClient:   srv.HTTPClient(),
		NoTrustStore: true,
		OnRequestSubmitted: func(req SubmittedRequest) {
			submitted = append(submitted, req)
		},
	})
	require.NoError(t, err)

	enc, err := client.Encrypt(t.Context(), EncryptRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmA256GCM,
		Plaintext: []byte("hello revaulter"),
	})
	require.NoError(t, err)

	require.Len(t, submitted, 1)
	assert.Equal(t, enc.State, submitted[0].State)
	assert.Equal(t, "encrypt", submitted[0].Operation)
	assert.Equal(t, "my-key", submitted[0].KeyLabel)

	code := submitted[0].VerificationCode
	require.NotEmpty(t, code)
	assert.Equal(t, string(srv.LastVerificationCode()), string(code))
	assert.NotEmpty(t, code.Emoji())
	assert.NotEmpty(t, code.Text())
}

func TestEncryptWithOIDCTokenProvider(t *testing.T) {
	srv := clienttest.NewServer(t)

	var calls atomic.Int32
	client, err := New(Options{
		Server: srv.URL,
		OIDCTokenProvider: func(ctx context.Context) string {
			calls.Add(1)
			return clienttest.OIDCToken
		},
		UserID:       clienttest.UserID,
		HTTPClient:   srv.HTTPClient(),
		NoTrustStore: true,
	})
	require.NoError(t, err)

	enc, err := client.Encrypt(t.Context(), EncryptRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmA256GCM,
		Plaintext: []byte("hello revaulter"),
	})
	require.NoError(t, err)
	require.NotEmpty(t, enc.Ciphertext)

	// The token is requested to fetch the public keys and to submit the request, while the result is retrieved with the result token
	require.EqualValues(t, 2, calls.Load())
	require.True(t, strings.HasPrefix(srv.LastResultAuthorization(), "ResultToken rvr_"))

	t.Run("fails when the provider returns an empty token", func(t *testing.T) {
		client, err := New(Options{
			Server: srv.URL,
			OIDCTokenProvider: func(context.Context) string {
				return ""
			},
			UserID:       clienttest.UserID,
			HTTPClient:   srv.HTTPClient(),
			NoTrustStore: true,
		})
		require.NoError(t, err)

		_, err = client.Encrypt(t.Context(), EncryptRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmA256GCM,
			Plaintext: []byte("hello revaulter"),
		})
		require.ErrorContains(t, err, "empty token")
	})
}

func TestDecryptFailsWithWrongAdditionalData(t *testing.T) {
	_, client := newTestClient(t)
	ctx := t.Context()

	enc, err := client.Encrypt(ctx, EncryptRequest{
		KeyLabel:       "my-key",
		Algorithm:      AlgorithmA256GCM,
		Plaintext:      []byte("hello"),
		AdditionalData: []byte("aad-1"),
	})
	require.NoError(t, err)

	_, err = client.Decrypt(ctx, DecryptRequest{
		KeyLabel:       "my-key",
		Algorithm:      AlgorithmA256GCM,
		Ciphertext:     enc.Ciphertext,
		Nonce:          enc.Nonce,
		Tag:            enc.Tag,
		AdditionalData: []byte("aad-2"),
	})
	require.Error(t, err)
}

func TestEncryptValidatesRequest(t *testing.T) {
	_, client := newTestClient(t)
	ctx := t.Context()

	t.Run("rejects an invalid key label", func(t *testing.T) {
		_, err := client.Encrypt(ctx, EncryptRequest{KeyLabel: "not a valid label!", Algorithm: AlgorithmA256GCM, Plaintext: []byte("x")})
		require.ErrorContains(t, err, "invalid key label")
	})

	t.Run("rejects an unsupported algorithm", func(t *testing.T) {
		_, err := client.Encrypt(ctx, EncryptRequest{KeyLabel: "my-key", Algorithm: "RSA-OAEP", Plaintext: []byte("x")})
		require.ErrorContains(t, err, "unsupported encryption algorithm")
	})

	t.Run("rejects an empty plaintext", func(t *testing.T) {
		_, err := client.Encrypt(ctx, EncryptRequest{KeyLabel: "my-key", Algorithm: AlgorithmA256GCM})
		require.ErrorContains(t, err, "plaintext is required")
	})

	t.Run("rejects an oversize plaintext", func(t *testing.T) {
		_, err := client.Encrypt(ctx, EncryptRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmA256GCM,
			Plaintext: make([]byte, MaxPayloadSize+1),
		})
		require.ErrorContains(t, err, "exceeds the maximum allowed size")
	})

	t.Run("rejects an oversize note", func(t *testing.T) {
		_, err := client.Encrypt(ctx, EncryptRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmA256GCM,
			Plaintext: []byte("x"),
			Note:      strings.Repeat("a", MaxNoteLength+1),
		})
		require.ErrorContains(t, err, "note cannot be longer")
	})
}

func TestSignAndVerifyES256(t *testing.T) {
	srv, client := newTestClient(t)
	ctx := t.Context()

	message := []byte("message to sign")
	res, err := client.Sign(ctx, SignRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmES256,
		Message:   message,
	})
	require.NoError(t, err)
	require.Len(t, res.Signature, 64)
	require.NotEmpty(t, res.SigningKeyID)

	// The signature covers the SHA-256 digest of the message
	digest := sha256.Sum256(message)
	require.True(t, ecdsa.Verify(srv.ECDSAPublicKey(protocolv2.SigningAlgES256), digest[:], bigFromBytes(res.Signature[:32]), bigFromBytes(res.Signature[32:])))

	// Verify via the server-published public key
	err = client.Verify(ctx, VerifyRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmES256,
		Message:   message,
		Signature: res.Signature,
	})
	require.NoError(t, err)

	// The same works when passing a pre-computed digest
	err = client.Verify(ctx, VerifyRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmES256,
		Digest:    digest[:],
		Signature: res.Signature,
	})
	require.NoError(t, err)

	t.Run("rejects a tampered message", func(t *testing.T) {
		err := client.Verify(ctx, VerifyRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmES256,
			Message:   []byte("another message"),
			Signature: res.Signature,
		})
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("rejects a tampered signature", func(t *testing.T) {
		tampered := make([]byte, len(res.Signature))
		copy(tampered, res.Signature)
		tampered[0] ^= 0xFF

		err := client.Verify(ctx, VerifyRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmES256,
			Message:   message,
			Signature: tampered,
		})
		require.ErrorIs(t, err, ErrInvalidSignature)
	})

	t.Run("rejects a signature of the wrong length", func(t *testing.T) {
		err := client.Verify(ctx, VerifyRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmES256,
			Message:   message,
			Signature: res.Signature[:32],
		})
		require.ErrorIs(t, err, ErrInvalidSignature)
	})
}

func TestSignAndVerifyEd25519(t *testing.T) {
	srv, client := newTestClient(t)
	ctx := t.Context()

	message := []byte("message to sign with ed25519")
	res, err := client.Sign(ctx, SignRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmEd25519,
		Message:   message,
	})
	require.NoError(t, err)
	require.Len(t, res.Signature, 64)
	require.True(t, ed25519.Verify(srv.Ed25519PublicKey(), message, res.Signature))

	err = client.Verify(ctx, VerifyRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmEd25519,
		Message:   message,
		Signature: res.Signature,
	})
	require.NoError(t, err)

	t.Run("does not accept a digest", func(t *testing.T) {
		digest := sha512.Sum512(message)
		_, err := client.Sign(ctx, SignRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmEd25519,
			Digest:    digest[:],
		})
		require.ErrorContains(t, err, "digest is not supported for Ed25519")
	})
}

func TestSignAndVerifyEd25519ph(t *testing.T) {
	_, client := newTestClient(t)
	ctx := t.Context()

	message := []byte("message to sign with ed25519ph")
	res, err := client.Sign(ctx, SignRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmEd25519ph,
		Message:   message,
	})
	require.NoError(t, err)

	err = client.Verify(ctx, VerifyRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmEd25519ph,
		Message:   message,
		Signature: res.Signature,
	})
	require.NoError(t, err)

	// Signing from the pre-computed digest produces a signature over the same bytes
	digest := sha512.Sum512(message)
	fromDigest, err := client.Sign(ctx, SignRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmEd25519ph,
		Digest:    digest[:],
	})
	require.NoError(t, err)
	require.Equal(t, res.Signature, fromDigest.Signature, "Ed25519 signatures are deterministic")
}

func TestSignValidatesRequest(t *testing.T) {
	_, client := newTestClient(t)
	ctx := t.Context()

	t.Run("rejects an unsupported algorithm", func(t *testing.T) {
		_, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: "RS256", Message: []byte("x")})
		require.ErrorContains(t, err, "unsupported signing algorithm")
	})

	t.Run("requires a message or a digest", func(t *testing.T) {
		_, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: AlgorithmES256})
		require.ErrorContains(t, err, "one of message or digest is required")
	})

	t.Run("rejects both a message and a digest", func(t *testing.T) {
		digest := sha256.Sum256([]byte("x"))
		_, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: AlgorithmES256, Message: []byte("x"), Digest: digest[:]})
		require.ErrorContains(t, err, "mutually exclusive")
	})

	t.Run("rejects a digest of the wrong size", func(t *testing.T) {
		_, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: AlgorithmES256, Digest: make([]byte, 16)})
		require.ErrorContains(t, err, "invalid digest length")
	})

	t.Run("accepts a lowercase algorithm", func(t *testing.T) {
		res, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: "es256", Message: []byte("x")})
		require.NoError(t, err)
		require.Equal(t, AlgorithmES256, res.Algorithm)
	})
}

func TestSignAndVerifyES384AndES512(t *testing.T) {
	tests := []struct {
		algorithm string
		hash      crypto.Hash
		sigSize   int
	}{
		{algorithm: AlgorithmES384, hash: crypto.SHA384, sigSize: 96},
		{algorithm: AlgorithmES512, hash: crypto.SHA512, sigSize: 132},
	}
	for _, tc := range tests {
		t.Run(tc.algorithm, func(t *testing.T) {
			srv, client := newTestClient(t)
			ctx := t.Context()

			// Only the digest is sent, so the message can be larger than MaxPayloadSize
			message := []byte(strings.Repeat("a large message to sign with ECDSA ", 4000))
			require.Greater(t, len(message), MaxPayloadSize)

			res, err := client.Sign(ctx, SignRequest{
				KeyLabel:  "my-key",
				Algorithm: tc.algorithm,
				Message:   message,
			})
			require.NoError(t, err)
			require.Len(t, res.Signature, tc.sigSize)
			require.NotEmpty(t, res.SigningKeyID)

			// The signature covers the digest of the message, made with the curve's hash
			h := tc.hash.New()
			_, _ = h.Write(message)
			digest := h.Sum(nil)
			half := tc.sigSize / 2
			require.True(t, ecdsa.Verify(srv.ECDSAPublicKey(tc.algorithm), digest, bigFromBytes(res.Signature[:half]), bigFromBytes(res.Signature[half:])))

			// Verify via the server-published public key, from the message or from the digest
			err = client.Verify(ctx, VerifyRequest{
				KeyLabel:  "my-key",
				Algorithm: tc.algorithm,
				Message:   message,
				Signature: res.Signature,
			})
			require.NoError(t, err)
			err = client.Verify(ctx, VerifyRequest{
				KeyLabel:  "my-key",
				Algorithm: tc.algorithm,
				Digest:    digest,
				Signature: res.Signature,
			})
			require.NoError(t, err)

			err = client.Verify(ctx, VerifyRequest{
				KeyLabel:  "my-key",
				Algorithm: tc.algorithm,
				Message:   message[1:],
				Signature: res.Signature,
			})
			require.ErrorIs(t, err, ErrInvalidSignature)

			t.Run("signs a pre-computed digest", func(t *testing.T) {
				res, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: tc.algorithm, Digest: digest})
				require.NoError(t, err)
				require.Len(t, res.Signature, tc.sigSize)
			})

			t.Run("rejects a digest of the wrong size", func(t *testing.T) {
				sum := sha256.Sum256(message)
				_, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: tc.algorithm, Digest: sum[:]})
				require.ErrorContains(t, err, "invalid digest length")
			})

			t.Run("rejects a key on another curve", func(t *testing.T) {
				key, err := client.SigningPublicKey(ctx, "my-key", AlgorithmES256)
				require.NoError(t, err)

				// Without an algorithm on the key, the request's algorithm is checked against the key's curve
				key.Algorithm = ""
				err = key.Verify(VerifyRequest{Algorithm: tc.algorithm, Message: message, Signature: res.Signature})
				require.ErrorContains(t, err, "public key is not on")

				err = key.Verify(VerifyRequest{Message: message, Signature: res.Signature})
				require.ErrorContains(t, err, "algorithm is required")
			})

			t.Run("normalizes lowercase algorithm and keyLabel on SigningKey", func(t *testing.T) {
				key, err := client.SigningPublicKey(ctx, "my-key", tc.algorithm)
				require.NoError(t, err)
				key.Algorithm = strings.ToLower(tc.algorithm)
				key.KeyLabel = "MY-KEY"

				err = key.Verify(VerifyRequest{Algorithm: tc.algorithm, KeyLabel: "my-key", Message: message, Signature: res.Signature})
				require.NoError(t, err)
			})
		})
	}
}

func TestSigningPublicKey(t *testing.T) {
	srv, client := newTestClient(t)
	ctx := t.Context()

	key, err := client.SigningPublicKey(ctx, "my-key", AlgorithmES256)
	require.NoError(t, err)
	require.Equal(t, "my-key", key.KeyLabel)
	require.Equal(t, AlgorithmES256, key.Algorithm)
	require.NotEmpty(t, key.KeyID)

	pub, ok := key.PublicKey.(*ecdsa.PublicKey)
	require.True(t, ok)
	require.True(t, pub.Equal(srv.ECDSAPublicKey(protocolv2.SigningAlgES256)))

	// A key fetched once can verify signatures without contacting the server again
	message := []byte("offline verification")
	res, err := client.Sign(ctx, SignRequest{KeyLabel: "my-key", Algorithm: AlgorithmES256, Message: message})
	require.NoError(t, err)
	require.Equal(t, key.KeyID, res.SigningKeyID)

	err = key.Verify(VerifyRequest{Message: message, Signature: res.Signature})
	require.NoError(t, err)

	t.Run("refuses a key for a different algorithm", func(t *testing.T) {
		err := key.Verify(VerifyRequest{Algorithm: AlgorithmEd25519, Message: message, Signature: res.Signature})
		require.ErrorContains(t, err, "key is for algorithm")
	})

	t.Run("refuses a key for a different label", func(t *testing.T) {
		err := key.Verify(VerifyRequest{KeyLabel: "other-key", Message: message, Signature: res.Signature})
		require.ErrorContains(t, err, "key is for label")
	})
}

func TestOperationRespectsContext(t *testing.T) {
	_, client := newTestClient(t)

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err := client.Encrypt(ctx, EncryptRequest{
		KeyLabel:  "my-key",
		Algorithm: AlgorithmA256GCM,
		Plaintext: []byte("hello"),
		Timeout:   time.Minute,
	})
	require.Error(t, err)
	require.ErrorIs(t, err, context.Canceled)
}

// bigFromBytes converts a big-endian byte slice into a big.Int, for checking raw r||s signatures
func bigFromBytes(b []byte) *big.Int {
	return new(big.Int).SetBytes(b)
}

func TestAnchorFingerprint(t *testing.T) {
	srv := clienttest.NewServer(t)

	// The trust store must be neither read nor written, so point the default path at a file that is checked afterwards
	trustStorePath := filepath.Join(t.TempDir(), "trust.json")
	t.Setenv("TRUST_STORE_PATH", trustStorePath)

	encrypt := func(t *testing.T, fingerprint string) error {
		t.Helper()

		// No UserID: the fingerprint protects against a server that answers for another user
		client, err := New(Options{
			Server:            srv.URL,
			RequestKey:        clienttest.RequestKey,
			HTTPClient:        srv.HTTPClient(),
			AnchorFingerprint: fingerprint,
		})
		require.NoError(t, err)

		_, err = client.Encrypt(t.Context(), EncryptRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmA256GCM,
			Plaintext: []byte("hello"),
		})
		return err
	}

	t.Run("accepts the expected anchor, in the grouped format", func(t *testing.T) {
		grouped := AnchorInfo{Fingerprint: srv.AnchorFingerprint()}.FormatFingerprint(0)
		err := encrypt(t, grouped)
		require.NoError(t, err)
	})

	t.Run("refuses a different anchor", func(t *testing.T) {
		err := encrypt(t, strings.Repeat("a", 64))
		require.ErrorContains(t, err, "fingerprint mismatch")
	})

	_, err := os.Stat(trustStorePath)
	require.ErrorIs(t, err, os.ErrNotExist, "the trust store must not be written")
}

func TestAnchorFingerprintOptionValidation(t *testing.T) {
	const fp = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

	tests := []struct {
		name    string
		opts    Options
		wantErr string
	}{
		{
			name:    "invalid fingerprint",
			opts:    Options{AnchorFingerprint: "abc"},
			wantErr: "invalid property AnchorFingerprint",
		},
		{
			name:    "with NoTrustStore",
			opts:    Options{AnchorFingerprint: fp, NoTrustStore: true},
			wantErr: "AnchorFingerprint and NoTrustStore are mutually exclusive",
		},
		{
			name:    "with TrustStorePath",
			opts:    Options{AnchorFingerprint: fp, TrustStorePath: "trust.json"},
			wantErr: "AnchorFingerprint and TrustStorePath are mutually exclusive",
		},
		{
			name:    "with ConfirmAnchor",
			opts:    Options{AnchorFingerprint: fp, ConfirmAnchor: AcceptAnchorOnFirstUse},
			wantErr: "AnchorFingerprint and ConfirmAnchor are mutually exclusive",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			tc.opts.Server = "https://revaulter.example.com"
			tc.opts.RequestKey = "key"
			_, err := New(tc.opts)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestUserIDFromTrustStore(t *testing.T) {
	srv := clienttest.NewServer(t)
	path := filepath.Join(t.TempDir(), "trust.json")

	newClient := func(t *testing.T, trustStorePath string, userID string) (*Client, error) {
		t.Helper()

		return New(Options{
			Server:         srv.URL,
			RequestKey:     clienttest.RequestKey,
			UserID:         userID,
			HTTPClient:     srv.HTTPClient(),
			TrustStorePath: trustStorePath,
			ConfirmAnchor:  AcceptAnchorOnFirstUse,
		})
	}
	encrypt := func(t *testing.T, client *Client) error {
		t.Helper()

		_, err := client.Encrypt(t.Context(), EncryptRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmA256GCM,
			Plaintext: []byte("hello"),
		})
		return err
	}

	t.Run("first contact requires the user ID", func(t *testing.T) {
		_, err := newClient(t, path, "")
		require.ErrorIs(t, err, ErrUserIDRequired)
	})

	t.Run("first contact with the user ID pins the anchor", func(t *testing.T) {
		client, err := newClient(t, path, clienttest.UserID)
		require.NoError(t, err)
		err = encrypt(t, client)
		require.NoError(t, err)

		ts, err := clientcore.LoadTrustStore(path)
		require.NoError(t, err)
		require.Equal(t, []string{clienttest.UserID}, ts.PinnedUserIDs(srv.URL))
	})

	t.Run("later connections expect the pinned user", func(t *testing.T) {
		client, err := newClient(t, path, "")
		require.NoError(t, err)
		err = encrypt(t, client)
		require.NoError(t, err)
	})

	t.Run("a request key for another user than the pinned one is refused", func(t *testing.T) {
		ts := &clientcore.TrustStore{
			Entries: map[string]clientcore.TrustStoreEntry{
				clientcore.TrustStoreKey(srv.URL, "user-2"): {Fingerprint: srv.AnchorFingerprint()},
			},
		}
		otherPath := filepath.Join(t.TempDir(), "trust.json")
		err := clientcore.SaveTrustStore(nil, otherPath, ts)
		require.NoError(t, err)

		client, err := newClient(t, otherPath, "")
		require.NoError(t, err)
		err = encrypt(t, client)
		require.ErrorIs(t, err, ErrUserIDRequired)
	})

	t.Run("pins for several users require the user ID", func(t *testing.T) {
		ts, err := clientcore.LoadTrustStore(path)
		require.NoError(t, err)
		ts.Entries[clientcore.TrustStoreKey(srv.URL, "user-2")] = clientcore.TrustStoreEntry{Fingerprint: srv.AnchorFingerprint()}
		err = clientcore.SaveTrustStore(nil, path, ts)
		require.NoError(t, err)

		_, err = newClient(t, path, "")
		require.ErrorIs(t, err, ErrUserIDRequired)

		client, err := newClient(t, path, clienttest.UserID)
		require.NoError(t, err)
		err = encrypt(t, client)
		require.NoError(t, err)
	})
}

func TestEncryptChecksTheEchoedAdditionalData(t *testing.T) {
	tests := []struct {
		name      string
		requested []byte
		echoed    string
		errMsg    string
	}{
		{name: "omitted although requested", requested: []byte("bound metadata"), echoed: "", errMsg: "additional data does not match"},
		{name: "different from the requested one", requested: []byte("bound metadata"), echoed: base64.RawURLEncoding.EncodeToString([]byte("other metadata")), errMsg: "additional data does not match"},
		{name: "added although not requested", requested: nil, echoed: base64.RawURLEncoding.EncodeToString([]byte("other metadata")), errMsg: "additional data does not match"},
		{name: "none requested and none echoed", requested: nil, echoed: ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv, client := newTestClient(t)
			srv.SetEncryptAdditionalData(tt.echoed)

			_, err := client.Encrypt(t.Context(), EncryptRequest{
				KeyLabel:       "my-key",
				Plaintext:      []byte("hello revaulter"),
				AdditionalData: tt.requested,
			})
			if tt.errMsg == "" {
				require.NoError(t, err)
				return
			}
			require.ErrorContains(t, err, tt.errMsg)
		})
	}
}

func TestVerifyRequiresTheKeysAlgorithm(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	message := []byte("message")
	signature := ed25519.Sign(priv, message)

	// Ed25519 and Ed25519ph keys are derived separately, so a key published for one never verifies signatures for the other
	edKey := &SigningKey{Algorithm: AlgorithmEd25519, PublicKey: pub}
	err = edKey.Verify(VerifyRequest{Algorithm: AlgorithmEd25519ph, Message: message, Signature: signature})
	require.ErrorContains(t, err, `key is for algorithm "Ed25519", but the signature was requested for "Ed25519ph"`)

	phKey := &SigningKey{Algorithm: AlgorithmEd25519ph, PublicKey: pub}
	err = phKey.Verify(VerifyRequest{Algorithm: AlgorithmEd25519, Message: message, Signature: signature})
	require.ErrorContains(t, err, `key is for algorithm "Ed25519ph", but the signature was requested for "Ed25519"`)

	// The key's own algorithm works, whether it's given or not
	err = edKey.Verify(VerifyRequest{Algorithm: AlgorithmEd25519, Message: message, Signature: signature})
	require.NoError(t, err)
	err = edKey.Verify(VerifyRequest{Message: message, Signature: signature})
	require.NoError(t, err)
}

func TestSignAndVerifyMLDSA(t *testing.T) {
	for _, algorithm := range []string{AlgorithmMLDSA44, AlgorithmMLDSA65, AlgorithmMLDSA87} {
		t.Run(algorithm, func(t *testing.T) {
			srv, client := newTestClient(t)
			ctx := t.Context()

			// Only μ is sent, so the message can be larger than MaxPayloadSize
			message := []byte(strings.Repeat("a large message to sign with ML-DSA ", 4000))
			require.Greater(t, len(message), MaxPayloadSize)

			res, err := client.Sign(ctx, SignRequest{
				KeyLabel:  "my-key",
				Algorithm: algorithm,
				Message:   message,
			})
			require.NoError(t, err)
			require.NotEmpty(t, res.SigningKeyID)

			// The signature is a standard pure ML-DSA signature of the message
			err = mldsa.Verify(srv.MLDSAPublicKey(algorithm), message, res.Signature, nil)
			require.NoError(t, err)

			err = client.Verify(ctx, VerifyRequest{
				KeyLabel:  "my-key",
				Algorithm: algorithm,
				Message:   message,
				Signature: res.Signature,
			})
			require.NoError(t, err)

			err = client.Verify(ctx, VerifyRequest{
				KeyLabel:  "my-key",
				Algorithm: algorithm,
				Message:   message[1:],
				Signature: res.Signature,
			})
			require.ErrorIs(t, err, ErrInvalidSignature)

			t.Run("does not accept a digest", func(t *testing.T) {
				digest := sha512.Sum512(message)
				_, err := client.Sign(ctx, SignRequest{
					KeyLabel:  "my-key",
					Algorithm: algorithm,
					Digest:    digest[:],
				})
				require.ErrorContains(t, err, "digest is not supported")
			})
		})
	}

	t.Run("fails when the key wasn't created", func(t *testing.T) {
		srv, client := newTestClient(t)
		srv.HideMLDSAPublicKeys()

		_, err := client.Sign(t.Context(), SignRequest{
			KeyLabel:  "my-key",
			Algorithm: AlgorithmMLDSA65,
			Message:   []byte("message to sign before the key was created"),
		})
		require.ErrorContains(t, err, "create it in the Revaulter web UI")
	})
}
