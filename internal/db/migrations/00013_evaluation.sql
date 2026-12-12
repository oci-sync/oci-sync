-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- US-C2: signing, mail and webhooks are switched on in the builder's
-- configuration. It writes what it was started with here, at every start, for
-- the API to show; sign_images is no longer changed through the API.
ALTER TABLE platform_settings ALTER COLUMN sign_images SET DEFAULT false;
-- A new installation is off until its builder says otherwise. An existing one
-- keeps its setting: a builder of the version before may still be running.
UPDATE platform_settings SET sign_images = false
WHERE NOT EXISTS (SELECT FROM signing_keys) AND NOT EXISTS (SELECT FROM rules);
ALTER TABLE platform_settings
    ADD COLUMN email_enabled    boolean NOT NULL DEFAULT false,
    ADD COLUMN webhooks_enabled boolean NOT NULL DEFAULT false,
    ADD COLUMN builder_started_at timestamptz;

-- An attestation issued while signing is off is attached unsigned, and has no
-- key. Signing it later issues a signed one that supersedes it.
ALTER TABLE attestations ALTER COLUMN key_id DROP NOT NULL;

-- Key files, for testing: OCISYNC_SIGN_KEY_DIR.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_source_check,
    ADD CONSTRAINT signing_keys_source_check CHECK (source IN ('vault', 'pkcs11', 'awskms', 'azurekv', 'file'));

-- A request to sign what was admitted while signing was off, and its progress.
-- One at a time.
CREATE TABLE signing_backfills (
    id           uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    requested_by uuid REFERENCES users ON DELETE SET NULL,
    key_id       uuid NOT NULL REFERENCES signing_keys ON DELETE CASCADE,
    status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued', 'running', 'done', 'failed')),
    total        integer NOT NULL DEFAULT 0,
    signed       integer NOT NULL DEFAULT 0, -- images that got the key's signature
    attested     integer NOT NULL DEFAULT 0, -- unsigned attestations replaced by signed ones
    failed       integer NOT NULL DEFAULT 0,
    message      text NOT NULL DEFAULT '',
    created_at   timestamptz NOT NULL DEFAULT now(),
    started_at   timestamptz,
    finished_at  timestamptz
);
CREATE UNIQUE INDEX signing_backfills_one ON signing_backfills ((true)) WHERE status IN ('queued', 'running');

-- +goose Down
DROP TABLE signing_backfills;
-- Fails while a key file is registered.
ALTER TABLE signing_keys DROP CONSTRAINT signing_keys_source_check,
    ADD CONSTRAINT signing_keys_source_check CHECK (source IN ('vault', 'pkcs11', 'awskms', 'azurekv'));
-- Fails once an unsigned attestation was issued: they are never deleted.
ALTER TABLE attestations ALTER COLUMN key_id SET NOT NULL;
ALTER TABLE platform_settings DROP COLUMN email_enabled, DROP COLUMN webhooks_enabled, DROP COLUMN builder_started_at;
ALTER TABLE platform_settings ALTER COLUMN sign_images SET DEFAULT true;
