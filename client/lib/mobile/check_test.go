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

	t.Run("mismatched ES384 signing key", func(t *testing.T) {
		other, err := devicekeys.GenerateSoftwareKeys()
		require.NoError(t, err)

		err = mobile.CheckDeviceKeys(mobiletest.NewDeviceKeys(otherSigner{SoftwareKeys: keys, other: other}))
		require.ErrorContains(t, err, "signature verification failed")
	})

	t.Run("mismatched ML-DSA-87 signing key", func(t *testing.T) {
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

func (b brokenECDH) ECDHP384(ephemeralPublicKey []byte) ([]byte, error) {
	secret, err := b.SoftwareKeys.ECDHP384(ephemeralPublicKey)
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

func (o otherSigner) SignES384(message []byte) ([]byte, error) {
	return o.other.SignES384(message)
}

type otherMLDSASigner struct {
	*devicekeys.SoftwareKeys

	other *devicekeys.SoftwareKeys
}

func (o otherMLDSASigner) SignMLDSA87(message []byte) ([]byte, error) {
	return o.other.SignMLDSA87(message)
}

type brokenDecapsulate struct {
	*devicekeys.SoftwareKeys
}

func (b brokenDecapsulate) DecapsulateMLKEM1024(ciphertext []byte) ([]byte, error) {
	secret, err := b.SoftwareKeys.DecapsulateMLKEM1024(ciphertext)
	if err != nil {
		return nil, err
	}
	if len(secret) == 0 {
		return nil, errors.New("empty secret")
	}
	secret[0] ^= 1
	return secret, nil
}
