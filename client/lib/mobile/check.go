package mobile

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
	"github.com/italypaleale/revaulter/internal/utils"
)

const checkUserID = "revaulter-device-keys-check"

// CheckDeviceKeys runs an offline self-test of keys, exercising ES384 and ML-DSA-87 signing, P-384 ECDH, and ML-KEM-1024 decapsulation
func CheckDeviceKeys(keys DeviceKeys) error {
	if keys == nil {
		return wrapError(errors.New("missing device keys"))
	}

	return wrapError(checkDeviceKeys(deviceKeysAdapter{keys: keys}))
}

func checkDeviceKeys(device deviceKeysAdapter) error {
	public, err := device.PublicKeys()
	if err != nil {
		return err
	}
	parsed, err := public.Parse()
	if err != nil {
		return err
	}
	credentialID, err := cryptocore.NewDeviceCredentialID()
	if err != nil {
		return err
	}

	// Verify ES384 and ML-DSA-87 login signatures
	challengeBytes := make([]byte, 32)
	_, err = rand.Read(challengeBytes)
	if err != nil {
		return err
	}
	challenge := base64.RawURLEncoding.EncodeToString(challengeBytes)
	sigs, err := cryptocore.SignDeviceLogin(device, checkUserID, credentialID, challenge)
	if err != nil {
		return err
	}
	sigEs384, err := utils.DecodeBase64URLCanonical(sigs.ES384)
	if err != nil {
		return err
	}
	sigMldsa87, err := utils.DecodeBase64URLCanonical(sigs.MLDSA87)
	if err != nil {
		return err
	}
	err = protocolv2.VerifyDeviceLogin(parsed, &protocolv2.DeviceLoginPayload{
		Challenge:    challenge,
		CredentialID: credentialID,
		UserID:       checkUserID,
		V:            protocolv2.DeviceLoginVersion,
	}, sigEs384, sigMldsa87)
	if err != nil {
		return fmt.Errorf("device signature verification failed: %w", err)
	}

	// Wrap and unwrap a random primary key to exercise P-384 ECDH and ML-KEM-1024 decapsulation
	primaryKey, err := cryptocore.GeneratePrimaryKey()
	if err != nil {
		return err
	}
	defer clear(primaryKey)
	anchor, err := cryptocore.GenerateAnchor()
	if err != nil {
		return err
	}
	defer anchor.Destroy()

	wrapped, err := cryptocore.WrapForDevice(primaryKey, anchor, checkUserID, credentialID, public, "", cryptocore.Argon2idCost{})
	if err != nil {
		return err
	}
	unlocked, err := cryptocore.UnlockKeys(cryptocore.NewDeviceUnlocker(device, checkUserID, credentialID), checkUserID, "", wrapped.WrappedPrimaryKey, wrapped.WrappedAnchorKey)
	if err != nil {
		return fmt.Errorf("failed to unwrap test primary key: %w", err)
	}
	defer unlocked.Destroy()

	if !bytes.Equal(unlocked.PrimaryKey, primaryKey) {
		return errors.New("unwrapped primary key mismatch")
	}
	unlockedSecret := unlocked.Anchor.Secret()
	expectedSecret := anchor.Secret()
	defer clear(unlockedSecret)
	defer clear(expectedSecret)
	if !bytes.Equal(unlockedSecret, expectedSecret) {
		return errors.New("unwrapped anchor secret mismatch")
	}

	return nil
}
