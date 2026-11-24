package mobile_test

import (
	"errors"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/italypaleale/revaulter/client/lib/mobile"
	"github.com/italypaleale/revaulter/internal/clientlib/devicekeys"
	"github.com/italypaleale/revaulter/internal/clientlib/mobiletest"
)

func TestCheckDeviceKeys(t *testing.T) {
	keys, err := devicekeys.GenerateSoftwareKeys()
	require.NoError(t, err)

	t.Run("software keys", func(t *testing.T) {
		err := mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(keys))
		require.NoError(t, err)
	})

	t.Run("corrupted ECDH secret", func(t *testing.T) {
		err := mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(brokenECDH{keys}))
		require.ErrorContains(t, err, "failed to unwrap")
	})

	t.Run("corrupted ML-KEM decapsulation", func(t *testing.T) {
		err := mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(brokenDecapsulate{keys}))
		require.ErrorContains(t, err, "failed to unwrap")
	})

	t.Run("mismatched P-256 signing key", func(t *testing.T) {
		other, err := devicekeys.GenerateSoftwareKeys()
		require.NoError(t, err)

		err = mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(otherSigner{SoftwareKeys: keys, other: other}))
		require.ErrorContains(t, err, "signature verification failed")
	})

	t.Run("mismatched ML-DSA-65 signing key", func(t *testing.T) {
		other, err := devicekeys.GenerateSoftwareKeys()
		require.NoError(t, err)

		err = mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(otherMLDSASigner{SoftwareKeys: keys, other: other}))
		require.ErrorContains(t, err, "signature verification failed")
	})

	t.Run("nil keys", func(t *testing.T) {
		err := mobile.CheckDeviceKeys(nil)
		require.Error(t, err)
		assert.Equal(t, mobile.ErrorCodeOther, mobile.ErrorCode(err.Error()))
	})
}

type brokenECDH struct {
	*devicekeys.SoftwareKeys
}

func (b brokenECDH) ECDH(ephemeralPublicKey []byte) ([]byte, error) {
	secret, err := b.SoftwareKeys.ECDH(ephemeralPublicKey)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("empty secret")
	}
	secret[0] ^= 1
	return secret, nil
}

type otherSigner struct {
	*devicekeys.SoftwareKeys

	other *devicekeys.SoftwareKeys
}

func (o otherSigner) SignP256(message []byte) ([]byte, error) {
	return o.other.SignP256(message)
}

type otherMLDSASigner struct {
	*devicekeys.SoftwareKeys

	other *devicekeys.SoftwareKeys
}

func (o otherMLDSASigner) SignMLDSA65(message []byte) ([]byte, error) {
	return o.other.SignMLDSA65(message)
}

type brokenDecapsulate struct {
	*devicekeys.SoftwareKeys
}

func (b brokenDecapsulate) Decapsulate(ciphertext []byte) ([]byte, error) {
	secret, err := b.SoftwareKeys.Decapsulate(ciphertext)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("empty secret")
	}
	secret[0] ^= 1
	return secret, nil
}
