-- Revaulter v3 replaces the P-256 and ML-KEM-768 request keys with a single X-Wing (MLKEM768-X25519) key, covered by a new pubkey bundle
-- The browser publishes the new key and bundle at signup, or the first time the user signs in after upgrading
ALTER TABLE v2_users ADD COLUMN request_enc_xwing_pubkey TEXT NOT NULL DEFAULT '';
ALTER TABLE v2_users DROP COLUMN request_enc_ecdh_pubkey;
ALTER TABLE v2_users DROP COLUMN request_enc_mlkem_pubkey;

-- The bundle columns hold the v3 bundle too, which the browser stores at signup or on the first sign-in after upgrading
-- Bundles of earlier versions cover the keys dropped above, so they're cleared
UPDATE v2_users SET
	pubkey_bundle_signature_es384 = '',
	pubkey_bundle_signature_mldsa87 = '',
	pubkey_bundle_version = 0;
