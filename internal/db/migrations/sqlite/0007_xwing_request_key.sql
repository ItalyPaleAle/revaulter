-- Replace P-256 and ML-KEM-768 request keys with a single X-Wing (MLKEM768-X25519) key
ALTER TABLE v2_users ADD COLUMN request_enc_xwing_pubkey TEXT NOT NULL DEFAULT '';
ALTER TABLE v2_users DROP COLUMN request_enc_ecdh_pubkey;
ALTER TABLE v2_users DROP COLUMN request_enc_mlkem_pubkey;

-- Clear pre-v3 pubkey bundles, which signed the dropped columns
UPDATE v2_users SET
	pubkey_bundle_signature_es384 = '',
	pubkey_bundle_signature_mldsa87 = '',
	pubkey_bundle_version = 0;
