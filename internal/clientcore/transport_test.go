package clientcore

import (
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/internal/mlkem1024p384"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

func TestDecryptV2ResponseEnvelope(t *testing.T) {
	kp, err := NewTransportKeyPair()
	require.NoError(t, err)

	aad := BuildTransportAAD("state-1", "encrypt", "A256GCM")
	plain := []byte(`{"ok":true}`)
	env, err := encryptTestResponse(kp.Public, "state-1", plain, aad)
	require.NoError(t, err)

	out, err := DecryptResponseEnvelope("state-1", kp, env, aad)
	require.NoError(t, err)
	require.Equal(t, string(plain), string(out))

	// The key is bound to the state, and the tag to the AAD
	_, err = DecryptResponseEnvelope("state-2", kp, env, BuildTransportAAD("state-2", "encrypt", "A256GCM"))
	require.Error(t, err)
	_, err = DecryptResponseEnvelope("state-1", kp, env, BuildTransportAAD("state-1", "decrypt", "A256GCM"))
	require.Error(t, err)

	other, err := NewTransportKeyPair()
	require.NoError(t, err)
	_, err = DecryptResponseEnvelope("state-1", other, env, aad)
	require.Error(t, err)
}

func TestNewTransportKeyPair(t *testing.T) {
	kp, err := NewTransportKeyPair()
	require.NoError(t, err)
	require.NotNil(t, kp)
	require.NotNil(t, kp.Private)

	pub, err := base64.RawURLEncoding.DecodeString(kp.Public)
	require.NoError(t, err)
	require.Len(t, pub, mlkem1024p384.PublicKeySize)
	require.Equal(t, kp.Private.PublicKey().Bytes(), pub)

	kp2, err := NewTransportKeyPair()
	require.NoError(t, err)
	require.NotEqual(t, kp.Public, kp2.Public)
}

func TestEncryptRequestPayload(t *testing.T) {
	requestKey, err := mlkem1024p384.GenerateKey()
	require.NoError(t, err)

	inner := protocolv2.RequestPayloadInner{
		Value:              "aGVsbG8",
		ClientTransportKey: "transport-key",
	}
	aad := BuildRequestEncAAD("A256GCM", "disk-key", "encrypt")
	kemCiphertext, nonce, ciphertext, err := EncryptRequestPayload(requestKey.PublicKey(), inner, aad)
	require.NoError(t, err)

	_, _, _, err = protocolv2.ValidateEnvelopeFields(kemCiphertext, nonce, ciphertext)
	require.NoError(t, err)

	got, err := decryptTestRequest(requestKey, operationRequestBody{
		KemCiphertext:         kemCiphertext,
		EncryptedPayloadNonce: nonce,
		EncryptedPayload:      ciphertext,
	}, aad)
	require.NoError(t, err)
	require.Equal(t, inner, *got)

	_, _, _, err = EncryptRequestPayload(nil, inner, aad)
	require.Error(t, err)
}

func TestDeriveV2TransportKeyDeterministic(t *testing.T) {
	sum := sha256.Sum256([]byte("shared"))
	k1, err := DeriveTransportKey(sum[:], "x")
	require.NoError(t, err)
	k2, err := DeriveTransportKey(sum[:], "x")
	require.NoError(t, err)
	require.Equal(t, k1, k2)
	require.Len(t, k1, 32)

	k3, err := DeriveRequestEncKey(sum[:])
	require.NoError(t, err)
	require.NotEqual(t, k1, k3)
}

func TestBuildTransportAADMatchesBrowserOrdering(t *testing.T) {
	require.Equal(
		t,
		[]byte("algorithm=A256GCM\noperation=encrypt\nstate=state-1\nv=1"),
		BuildTransportAAD("state-1", "encrypt", "A256GCM"),
	)
}
