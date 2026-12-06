-- Rebuild v2_published_signing_keys so a signing key is unique per user rather than across all users
-- The key ID comes first in the primary key so the public endpoint can still look keys up by ID
CREATE TABLE v2_published_signing_keys_new (
	id TEXT NOT NULL,
	user_id TEXT NOT NULL REFERENCES v2_users(id) ON DELETE CASCADE,
	algorithm TEXT NOT NULL,
	key_label TEXT NOT NULL,
	jwk TEXT NOT NULL,
	pem TEXT NOT NULL,
	published INTEGER NOT NULL DEFAULT 0,
	publication_payload TEXT NOT NULL DEFAULT '',
	publication_signature_es384 TEXT NOT NULL DEFAULT '',
	publication_signature_mldsa87 TEXT NOT NULL DEFAULT '',
	created_at INTEGER NOT NULL,
	updated_at INTEGER NOT NULL,
	possession_verified INTEGER NOT NULL DEFAULT 0,
	PRIMARY KEY (id, user_id)
);

INSERT INTO v2_published_signing_keys_new
	(id, user_id, algorithm, key_label, jwk, pem, published, publication_payload, publication_signature_es384, publication_signature_mldsa87, created_at, updated_at)
SELECT id, user_id, algorithm, key_label, jwk, pem, published, publication_payload, publication_signature_es384, publication_signature_mldsa87, created_at, updated_at
FROM v2_published_signing_keys;

DROP TABLE v2_published_signing_keys;

ALTER TABLE v2_published_signing_keys_new RENAME TO v2_published_signing_keys;

CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_published_signing_keys_user_alg_label ON v2_published_signing_keys(user_id, algorithm, key_label);

-- The public endpoint serves keys by ID, so only one user can publish a given key
CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_published_signing_keys_published_id ON v2_published_signing_keys(id) WHERE published = 1;
