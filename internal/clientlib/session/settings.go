package session

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/italypaleale/revaulter/internal/clientcore"
	"github.com/italypaleale/revaulter/internal/clientlib/api"
	"github.com/italypaleale/revaulter/internal/clientlib/cryptocore"
	"github.com/italypaleale/revaulter/internal/protocolv2"
)

const maxRewrappedDevices = 100

// UpdateDisplayName updates the user's display name and returns the stored value
func (a *Account) UpdateDisplayName(ctx context.Context, displayName string) (string, error) {
	var out string
	err := a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.UpdateDisplayName(ctx, displayName)
		return rErr
	})
	if err != nil {
		return "", err
	}
	a.saveStateHint(func(st *AccountState) {
		st.DisplayName = out
	})

	return out, nil
}

// SetAllowedIPs updates the CLI source IP allowlist with device confirmation
func (a *Account) SetAllowedIPs(ctx context.Context, allowedIPs []string) ([]string, error) {
	var out []string
	err := a.withConfirmation(ctx, api.ReauthActionAllowedIPs, func(reauth *api.Reauth, _ string) error {
		var rErr error
		out, rErr = a.client.SetAllowedIPs(ctx, allowedIPs, reauth)
		return rErr
	})
	return out, err
}

// RegenerateRequestKey rotates the user's request key with device confirmation
func (a *Account) RegenerateRequestKey(ctx context.Context) (string, error) {
	var out string
	err := a.withConfirmation(ctx, api.ReauthActionRegenerateRequestKey, func(reauth *api.Reauth, _ string) error {
		var rErr error
		out, rErr = a.client.RegenerateRequestKey(ctx, reauth)
		return rErr
	})
	return out, err
}

// SetRequestAuthMethods updates enabled CLI authentication methods with device confirmation
func (a *Account) SetRequestAuthMethods(ctx context.Context, methods api.RequestAuthMethods) (*api.RequestAuthMethods, error) {
	var out *api.RequestAuthMethods
	err := a.withConfirmation(ctx, api.ReauthActionRequestAuthMethods, func(reauth *api.Reauth, _ string) error {
		var rErr error
		out, rErr = a.client.SetRequestAuthMethods(ctx, methods, reauth)
		return rErr
	})
	return out, err
}

// AddRequestOIDCIssuer adds a trusted OIDC issuer with device confirmation
func (a *Account) AddRequestOIDCIssuer(ctx context.Context, issuer api.NewRequestOIDCIssuer) ([]api.RequestOIDCIssuer, error) {
	var out []api.RequestOIDCIssuer
	err := a.withConfirmation(ctx, api.ReauthActionAddRequestOIDCIssuer, func(reauth *api.Reauth, _ string) error {
		var rErr error
		out, rErr = a.client.AddRequestOIDCIssuer(ctx, issuer, reauth)
		return rErr
	})
	return out, err
}

// DeleteRequestOIDCIssuer deletes a trusted OIDC issuer with device confirmation
func (a *Account) DeleteRequestOIDCIssuer(ctx context.Context, id string) ([]api.RequestOIDCIssuer, error) {
	var out []api.RequestOIDCIssuer
	err := a.withConfirmation(ctx, api.ReauthActionDeleteRequestOIDCIssuer, func(reauth *api.Reauth, _ string) error {
		var rErr error
		out, rErr = a.client.DeleteRequestOIDCIssuer(ctx, id, reauth)
		return rErr
	})
	return out, err
}

// AuditEvents returns a newest-first page of audit events
func (a *Account) AuditEvents(ctx context.Context, cursor string, eventType string) (*api.AuditEvents, error) {
	var out *api.AuditEvents
	err := a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.AuditEvents(ctx, cursor, eventType)
		return rErr
	})
	return out, err
}

// withConfirmation acquires a fresh single-use device confirmation on each attempt
func (a *Account) withConfirmation(ctx context.Context, action string, call func(reauth *api.Reauth, challenge string) error) error {
	return a.withSession(ctx, func() error {
		reauth, challenge, err := a.confirm(ctx, action)
		if err != nil {
			return err
		}

		return call(reauth, challenge)
	})
}

func (a *Account) ListCredentials(ctx context.Context) ([]api.Credential, error) {
	var out []api.Credential
	err := a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.ListCredentials(ctx)
		return rErr
	})
	return out, err
}

func (a *Account) RenameCredential(ctx context.Context, id string, displayName string) error {
	err := a.withSession(ctx, func() error {
		return a.client.RenameCredential(ctx, id, displayName)
	})
	if err != nil {
		return err
	}

	creds, cErr := a.ListCredentials(ctx)
	if cErr == nil {
		ownCredID := a.CredentialID()
		for i := range creds {
			if creds[i].ID == id && creds[i].CredentialID == ownCredID {
				a.saveStateHint(func(st *AccountState) {
					st.DeviceName = creds[i].DisplayName
				})
				break
			}
		}
	}

	return nil
}

// DeleteCredential deletes another credential by record ID with device confirmation
// Returns ErrLastPasskey for the last passkey and ErrOwnCredential for this device (use RemoveAccount instead)
func (a *Account) DeleteCredential(ctx context.Context, id string) error {
	creds, err := a.ListCredentials(ctx)
	if err != nil {
		return err
	}

	var (
		target   *api.Credential
		passkeys int
	)
	for i := range creds {
		if creds[i].Type == protocolv2.CredentialTypePasskey {
			passkeys++
		}
		if creds[i].ID == id {
			target = &creds[i]
		}
	}
	switch {
	case target == nil:
		return fmt.Errorf("credential %s not found", id)
	case target.Type == protocolv2.CredentialTypeDevice && target.CredentialID == a.CredentialID():
		return ErrOwnCredential
	case target.Type == protocolv2.CredentialTypePasskey && passkeys <= 1:
		return ErrLastPasskey
	}

	err = a.withConfirmation(ctx, api.ReauthActionDeleteCredential, func(reauth *api.Reauth, _ string) error {
		return a.client.DeleteCredential(ctx, id, reauth)
	})

	// Handle concurrent deletion of another passkey
	if api.StatusCode(err) == http.StatusConflict && strings.Contains(strings.ToLower(err.Error()), "passkey") {
		return fmt.Errorf("%w: %w", ErrLastPasskey, err)
	}

	return err
}

type PasswordChangeResult struct {
	// Credential IDs of other devices re-wrapped under the new password
	Rewrapped []string
	// Credential IDs of devices skipped due to invalid anchor attestation
	Skipped []string
}

// ChangePassword sets, rotates, or clears (when newPassword is empty) the account password
// It re-wraps this device and only the caller-confirmed deviceCredentialIDs whose anchor v2 attestation verifies
func (a *Account) ChangePassword(ctx context.Context, newPassword string, deviceCredentialIDs []string) (*PasswordChangeResult, error) {
	sessionGen := a.sessionGeneration()
	device, err := a.deviceKeys()
	if err != nil {
		return nil, err
	}
	ownPublicKeys, err := device.PublicKeys()
	if err != nil {
		return nil, fmt.Errorf("failed to read device public keys: %w", err)
	}
	ownCredID := a.CredentialID()

	allowed := make(map[string]struct{}, len(deviceCredentialIDs))
	for _, id := range deviceCredentialIDs {
		if id != "" && id != ownCredID {
			allowed[id] = struct{}{}
		}
	}
	if len(allowed) > maxRewrappedDevices {
		return nil, fmt.Errorf("at most %d devices can be re-wrapped at once", maxRewrappedDevices)
	}

	info, err := a.Info(ctx)
	if err != nil {
		return nil, err
	}
	expectedEpoch := info.WrappedKeyEpoch

	creds, err := a.ListCredentials(ctx)
	if err != nil {
		return nil, err
	}

	// Clone key material briefly so Argon2id runs outside a.lock without blocking Lock or SignOut
	var (
		primaryCopy []byte
		anchorCopy  *cryptocore.Anchor
	)
	err = a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		primaryCopy = bytes.Clone(keys.PrimaryKey)
		anchorSecret := keys.Anchor.Secret()
		defer clear(anchorSecret)
		var pErr error
		anchorCopy, pErr = cryptocore.ParseAnchorSecret(anchorSecret)
		return pErr
	})
	if err != nil {
		return nil, err
	}
	defer clear(primaryCopy)
	defer anchorCopy.Destroy()

	err = ctx.Err()
	if err != nil {
		return nil, context.Cause(ctx)
	}

	result := &PasswordChangeResult{}
	own, err := cryptocore.WrapForDevice(primaryCopy, anchorCopy, a.userID, ownCredID, ownPublicKeys, newPassword, a.cfg.argon2idCost())
	if err != nil {
		return nil, err
	}

	var devices []api.DeviceWrappedKeyUpdate
	expectedDeviceIDs := make([]string, 0, len(creds))
	seen := make(map[string]struct{}, len(creds))
	for i := range creds {
		err = ctx.Err()
		if err != nil {
			return nil, context.Cause(ctx)
		}

		c := &creds[i]
		if c.Type != protocolv2.CredentialTypeDevice || c.CredentialID == "" {
			continue
		}
		_, dup := seen[c.CredentialID]
		if dup {
			return nil, fmt.Errorf("server returned duplicate device credential %q", c.CredentialID)
		}
		seen[c.CredentialID] = struct{}{}
		expectedDeviceIDs = append(expectedDeviceIDs, c.CredentialID)

		if c.CredentialID == ownCredID {
			continue
		}

		_, ok := allowed[c.CredentialID]
		if !ok {
			result.Skipped = append(result.Skipped, c.CredentialID)
			continue
		}

		// Only wrap to device public keys attested by the user's anchor
		vErr := verifyDeviceAttestation(anchorCopy, a.userID, c)
		if vErr != nil {
			result.Skipped = append(result.Skipped, c.CredentialID)
			continue
		}
		if len(devices) >= maxRewrappedDevices {
			result.Skipped = append(result.Skipped, c.CredentialID)
			continue
		}

		wrapped, wErr := cryptocore.WrapForDevice(primaryCopy, anchorCopy, a.userID, c.CredentialID, c.PublicKeys, newPassword, a.cfg.argon2idCost())
		if wErr != nil {
			return nil, wErr
		}
		devices = append(devices, api.DeviceWrappedKeyUpdate{
			CredentialID:      c.CredentialID,
			WrappedPrimaryKey: wrapped.WrappedPrimaryKey,
			WrappedAnchorKey:  wrapped.WrappedAnchorKey,
		})
	}

	var updateRes *api.UpdateWrappedKeyResponse
	err = a.withConfirmation(ctx, api.ReauthActionUpdateWrappedKey, func(reauth *api.Reauth, challenge string) error {
		req := &api.UpdateWrappedKeyRequest{
			CredentialID:                ownCredID,
			WrappedPrimaryKey:           own.WrappedPrimaryKey,
			WrappedAnchorKey:            own.WrappedAnchorKey,
			AdvanceEpoch:                true,
			ExpectedWrappedKeyEpoch:     &expectedEpoch,
			ExpectedDeviceCredentialIDs: &expectedDeviceIDs,
			Reauth:                      reauth,
			Devices:                     devices,
		}

		// Sign each wrapper update with the anchor, bound to the reauth challenge
		rErr := a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
			sig, sErr := keys.Anchor.SignWrappedKeyUpdate(a.userID, ownCredID, own.WrappedPrimaryKey, own.WrappedAnchorKey, challenge)
			if sErr != nil {
				return sErr
			}
			req.SignatureEs384 = sig.ES384
			req.SignatureMldsa87 = sig.MLDSA87

			for i := range req.Devices {
				d := &req.Devices[i]
				sig, sErr = keys.Anchor.SignWrappedKeyUpdate(a.userID, d.CredentialID, d.WrappedPrimaryKey, d.WrappedAnchorKey, challenge)
				if sErr != nil {
					return sErr
				}
				d.SignatureEs384 = sig.ES384
				d.SignatureMldsa87 = sig.MLDSA87
			}

			return nil
		})
		if rErr != nil {
			return rErr
		}

		var uErr error
		updateRes, uErr = a.client.UpdateWrappedKey(ctx, req)
		return uErr
	})
	if err != nil {
		return nil, err
	}

	for _, d := range devices {
		result.Rewrapped = append(result.Rewrapped, d.CredentialID)
	}

	var writtenEpoch int64
	if updateRes != nil {
		writtenEpoch = updateRes.WrappedKeyEpoch
	}

	a.lock.Lock()
	if a.sessionGen != sessionGen {
		a.lock.Unlock()
		return result, nil
	}

	if writtenEpoch <= 0 {
		a.wrappedPrimaryKey = own.WrappedPrimaryKey
		a.wrappedAnchorKey = own.WrappedAnchorKey
		a.credentialEpoch = 0
		a.needsWrapperRefresh = true
		a.unlockPasswordRequired = newPassword != ""
	} else if a.credentialEpoch <= writtenEpoch {
		a.wrappedPrimaryKey = own.WrappedPrimaryKey
		a.wrappedAnchorKey = own.WrappedAnchorKey
		a.credentialEpoch = writtenEpoch
		a.unlockPasswordRequired = newPassword != ""
		if a.serverCredentialEpoch > writtenEpoch {
			a.needsWrapperRefresh = true
			a.stale = true
		} else {
			a.serverCredentialEpoch = writtenEpoch
			a.stale = false
			a.needsWrapperRefresh = false
		}
	}
	a.lock.Unlock()

	a.saveStateHint(func(st *AccountState) {
		r := newPassword != ""
		st.PasswordRequired = &r
	})

	return result, nil
}

func verifyDeviceAttestation(anchor *cryptocore.Anchor, userID string, cred *api.Credential) error {
	if cred.PublicKeys == nil {
		return errors.New("missing device public keys")
	}
	_, err := cred.PublicKeys.Parse()
	if err != nil {
		return err
	}

	payload, err := protocolv2.ParseAttestationPayloadV2(cred.AttestationPayload)
	if err != nil {
		return err
	}
	sigEs, sigMl, err := clientcore.DecodeHybridSignatures(cred.AttestationSignatureEs384, cred.AttestationSignatureMldsa87)
	if err != nil {
		return err
	}
	err = protocolv2.VerifyHybridAttestationV2(anchor.ES384PublicKey(), anchor.MLDSA87PublicKey(), &payload, sigEs, sigMl)
	if err != nil {
		return err
	}

	if payload.UserID != userID ||
		payload.CredentialID != cred.CredentialID ||
		payload.CredentialType != protocolv2.CredentialTypeDevice ||
		payload.CredentialPublicKeyHash != cred.PublicKeys.Hash() {
		return errors.New("attestation does not match credential")
	}

	return nil
}

func (a *Account) ListSigningKeys(ctx context.Context) ([]api.SigningKey, error) {
	var out []api.SigningKey
	err := a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.ListSigningKeys(ctx)
		return rErr
	})
	return out, err
}

func (a *Account) GetSigningKey(ctx context.Context, id string) (*api.SigningKeyDetail, error) {
	var out *api.SigningKeyDetail
	err := a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.GetSigningKey(ctx, id)
		return rErr
	})
	return out, err
}

// DerivedSigningKey holds a locally derived signing public key in JWK, PEM, and OpenSSH formats
type DerivedSigningKey struct {
	ID           string          `json:"id"`
	KeyLabel     string          `json:"keyLabel"`
	Algorithm    string          `json:"algorithm"`
	JWK          json.RawMessage `json:"jwk"`
	PEM          string          `json:"pem"`
	SSHPublicKey string          `json:"sshPublicKey,omitempty"`
}

// DeriveSigningKey derives a signing key locally, registers it unpublished if not yet stored, and verifies stored server metadata matches
// Mirrors doDeriveSigningKey in client/web/src/components/App.svelte
func (a *Account) DeriveSigningKey(ctx context.Context, keyLabel string, algorithm string) (*DerivedSigningKey, error) {
	derived, err := a.SigningPublicKey(keyLabel, algorithm)
	if err != nil {
		return nil, err
	}
	req := &api.CreateSigningKeyRequest{
		Algorithm: derived.Algorithm,
		KeyLabel:  derived.KeyLabel,
		JWK:       derived.JWK,
		PEM:       derived.PEM,
		Published: false,
	}

	err = a.withSession(ctx, func() error {
		_, cErr := a.client.CreateSigningKey(ctx, req)
		if api.StatusCode(cErr) == http.StatusConflict {
			return nil
		}
		return cErr
	})
	if err != nil {
		return nil, err
	}

	keys, err := a.ListSigningKeys(ctx)
	if err != nil {
		return nil, err
	}
	for i := range keys {
		if keys[i].Algorithm == derived.Algorithm && keys[i].KeyLabel == derived.KeyLabel && keys[i].ID != derived.ID {
			return nil, fmt.Errorf("stored %s key %q has mismatched ID %q (expected %q)", derived.Algorithm, derived.KeyLabel, keys[i].ID, derived.ID)
		}
	}

	return derived, nil
}

// SigningPublicKey derives a signing key's public forms from the unlocked primary key, without contacting the server
// Showing these instead of the server's copy means a compromised server can't substitute its own public key
func (a *Account) SigningPublicKey(keyLabel string, algorithm string) (*DerivedSigningKey, error) {
	canonicalLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(keyLabel)
	if !ok {
		return nil, fmt.Errorf("keyLabel must be 1-%d bytes and contain only [A-Za-z0-9_.+-]", protocolv2.MaxKeyLabelLength)
	}
	canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(algorithm)
	if !ok {
		return nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	var derived *DerivedSigningKey
	err := a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		key, dErr := cryptocore.DeriveSigningKey(keys.PrimaryKey, a.userID, canonicalLabel, canonicalAlg)
		if dErr != nil {
			return dErr
		}
		defer key.Destroy()

		id, dErr := key.Thumbprint()
		if dErr != nil {
			return dErr
		}
		pub, dErr := key.PublicKey()
		if dErr != nil {
			return dErr
		}
		sshPub, dErr := key.SSHPublicKey(canonicalLabel)
		if dErr != nil {
			return dErr
		}

		derived = &DerivedSigningKey{
			ID:           id,
			KeyLabel:     canonicalLabel,
			Algorithm:    canonicalAlg,
			JWK:          pub.JWK,
			PEM:          pub.PEM,
			SSHPublicKey: sshPub,
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	return derived, nil
}

// CreateSigningKey derives a signing key, signs its publication proof when published is true, and stores it on the server
func (a *Account) CreateSigningKey(ctx context.Context, keyLabel string, algorithm string, published bool) (*api.SigningKey, error) {
	var wrappedKeyEpoch int64
	if published {
		info, err := a.Info(ctx)
		if err != nil {
			return nil, err
		}
		wrappedKeyEpoch = info.WrappedKeyEpoch
	}

	var req *api.CreateSigningKeyRequest
	err := a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
		canonicalLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(keyLabel)
		if !ok {
			return fmt.Errorf("keyLabel must be 1-%d bytes and contain only [A-Za-z0-9_.+-]", protocolv2.MaxKeyLabelLength)
		}
		canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(algorithm)
		if !ok {
			return fmt.Errorf("unsupported signing algorithm %q", algorithm)
		}

		var (
			key   *cryptocore.SigningKey
			proof *api.SigningKeyPublicationProof
			rErr  error
		)
		if published {
			key, proof, rErr = a.signingKeyWithProof(keys, canonicalLabel, canonicalAlg, wrappedKeyEpoch)
		} else {
			key, rErr = cryptocore.DeriveSigningKey(keys.PrimaryKey, a.userID, canonicalLabel, canonicalAlg)
		}
		if rErr != nil {
			return rErr
		}
		defer key.Destroy()

		pub, rErr := key.PublicKey()
		if rErr != nil {
			return rErr
		}

		req = &api.CreateSigningKeyRequest{
			Algorithm: key.Algorithm,
			KeyLabel:  key.KeyLabel,
			JWK:       pub.JWK,
			PEM:       pub.PEM,
			Published: published,
		}
		if proof != nil {
			req.SigningKeyPublicationProof = *proof
		}
		return nil
	})
	if err != nil {
		return nil, err
	}

	var out *api.SigningKey
	err = a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.CreateSigningKey(ctx, req)
		return rErr
	})
	return out, err
}

// SetSigningKeyPublished publishes or unpublishes a signing key, verifying stored key metadata against PrimaryKey before signing or publishing
func (a *Account) SetSigningKeyPublished(ctx context.Context, id string, published bool) (*api.SigningKey, error) {
	detail, err := a.GetSigningKey(ctx, id)
	if err != nil {
		return nil, err
	}
	if detail.ID != id {
		return nil, errors.New("server returned a signing key with a different ID")
	}

	var proof *api.SigningKeyPublicationProof
	if published {
		needsFreshProof := !detail.HasProof || !detail.PossessionVerified
		var wrappedKeyEpoch int64
		if needsFreshProof {
			info, iErr := a.Info(ctx)
			if iErr != nil {
				return nil, iErr
			}
			wrappedKeyEpoch = info.WrappedKeyEpoch
		}

		err = a.withKeys(func(keys *cryptocore.UnlockedKeys) error {
			canonicalLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(detail.KeyLabel)
			if !ok || canonicalLabel != detail.KeyLabel {
				return errors.New("server returned a non-canonical signing key label")
			}
			canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(detail.Algorithm)
			if !ok || canonicalAlg != detail.Algorithm {
				return errors.New("server returned a non-canonical signing algorithm")
			}

			var (
				key  *cryptocore.SigningKey
				p    *api.SigningKeyPublicationProof
				rErr error
			)
			if needsFreshProof {
				key, p, rErr = a.signingKeyWithProof(keys, detail.KeyLabel, detail.Algorithm, wrappedKeyEpoch)
			} else {
				key, rErr = cryptocore.DeriveSigningKey(keys.PrimaryKey, a.userID, detail.KeyLabel, detail.Algorithm)
			}
			if rErr != nil {
				return rErr
			}
			defer key.Destroy()

			derivedID, rErr := key.Thumbprint()
			if rErr != nil {
				return rErr
			}
			if derivedID != id {
				return errors.New("stored signing key does not match the key derived from primaryKey")
			}

			pub, rErr := key.PublicKey()
			if rErr != nil {
				return rErr
			}
			if strings.TrimSpace(detail.PEM) != strings.TrimSpace(pub.PEM) || !jsonEqual(detail.JWK, pub.JWK) {
				return errors.New("stored signing key public material does not match primaryKey")
			}

			proof = p
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	var out *api.SigningKey
	err = a.withSession(ctx, func() error {
		var rErr error
		out, rErr = a.client.SetSigningKeyPublished(ctx, id, published, proof)
		return rErr
	})
	return out, err
}

func jsonEqual(a json.RawMessage, b json.RawMessage) bool {
	var va, vb any
	errA := json.Unmarshal(a, &va)
	errB := json.Unmarshal(b, &vb)
	if errA != nil || errB != nil {
		return false
	}

	ca, errA := json.Marshal(va)
	cb, errB := json.Marshal(vb)
	if errA != nil || errB != nil {
		return false
	}

	return bytes.Equal(ca, cb)
}

func (a *Account) DeleteSigningKey(ctx context.Context, id string) error {
	return a.withSession(ctx, func() error {
		return a.client.DeleteSigningKey(ctx, id)
	})
}

// signingKeyWithProof derives a signing key and signs its publication proof (mirrors createSigningKeyPublicationProof in client/web/src/lib/key-ceremonies.ts)
func (a *Account) signingKeyWithProof(keys *cryptocore.UnlockedKeys, keyLabel string, algorithm string, wrappedKeyEpoch int64) (*cryptocore.SigningKey, *api.SigningKeyPublicationProof, error) {
	canonicalLabel, ok := protocolv2.NormalizeAndValidateKeyLabel(keyLabel)
	if !ok {
		return nil, nil, fmt.Errorf("keyLabel must be 1-%d bytes and contain only [A-Za-z0-9_.+-]", protocolv2.MaxKeyLabelLength)
	}
	canonicalAlg, ok := protocolv2.NormalizeSigningAlgorithm(algorithm)
	if !ok {
		return nil, nil, fmt.Errorf("unsupported signing algorithm %q", algorithm)
	}

	key, err := cryptocore.DeriveSigningKey(keys.PrimaryKey, a.userID, canonicalLabel, canonicalAlg)
	if err != nil {
		return nil, nil, err
	}

	keyID, err := key.Thumbprint()
	if err != nil {
		key.Destroy()
		return nil, nil, err
	}

	payload := &protocolv2.SigningKeyPublicationPayload{
		UserID:          a.userID,
		Algorithm:       canonicalAlg,
		KeyLabel:        canonicalLabel,
		KeyID:           keyID,
		WrappedKeyEpoch: wrappedKeyEpoch,
		CreatedAt:       a.cfg.now().Unix(),
		V:               protocolv2.SigningKeyPublicationVersion,
	}
	sig, err := keys.Anchor.SignSigningKeyPublication(payload)
	if err != nil {
		key.Destroy()
		return nil, nil, err
	}
	possession, err := key.SignPossession(payload)
	if err != nil {
		key.Destroy()
		return nil, nil, err
	}

	return key, &api.SigningKeyPublicationProof{
		PublicationPayload:          payload.CanonicalBody(),
		PublicationSignatureEs384:   sig.ES384,
		PublicationSignatureMldsa87: sig.MLDSA87,
		PossessionSignature:         base64.RawURLEncoding.EncodeToString(possession),
	}, nil
}
