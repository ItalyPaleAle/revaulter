-- 'passkey' for WebAuthn credentials, or 'device' for native app keys added by pairing
-- For devices, public_key holds the JSON of the four device public keys instead of a go-webauthn credential
ALTER TABLE v2_user_credentials ADD COLUMN credential_type text NOT NULL DEFAULT 'passkey';
