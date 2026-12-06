-- Make a signing key unique per user rather than across all users
-- The key ID comes first in the primary key so the public endpoint can still look keys up by ID
ALTER TABLE v2_published_signing_keys DROP CONSTRAINT v2_published_signing_keys_pkey;

ALTER TABLE v2_published_signing_keys ADD PRIMARY KEY (id, user_id);

-- Proofs stored before v3 did not verify possession of the signing private key
ALTER TABLE v2_published_signing_keys ADD COLUMN possession_verified boolean NOT NULL DEFAULT false;

-- The public endpoint serves keys by ID, so only one user can publish a given key
CREATE UNIQUE INDEX IF NOT EXISTS idx_v2_published_signing_keys_published_id ON v2_published_signing_keys(id) WHERE published;
