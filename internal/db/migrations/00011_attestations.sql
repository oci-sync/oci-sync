-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- Every admission attestation ever issued (US-03). A row is never deleted, and
-- only ever changes once: when a newer attestation of the same image
-- supersedes it. No foreign key to what may be deleted.
CREATE TABLE attestations (
    id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    project_id        uuid NOT NULL REFERENCES projects,
    registry_id       uuid NOT NULL,
    repository        text NOT NULL,       -- upstream, as risks are keyed
    destination       text NOT NULL,       -- repository path in the internal registry
    subject           text NOT NULL,       -- digest of the image it is about
    statement         bytea NOT NULL,      -- byte for byte as it was signed
    statement_digest  text NOT NULL,       -- sha256 of it
    admitted          boolean NOT NULL,
    risks             uuid[] NOT NULL,     -- the accepted risks it relies on
    findings          jsonb NOT NULL,      -- Critical and High findings per platform, to decide again
    key_id            uuid NOT NULL,
    manifest          text NOT NULL DEFAULT '', -- the referrer Notation signed
    signature         text NOT NULL DEFAULT '', -- Notation's signature of it
    bundle            text NOT NULL DEFAULT '', -- the cosign bundle
    issued_at         timestamptz NOT NULL,
    valid_until       timestamptz NOT NULL CHECK (valid_until > issued_at),
    supersedes        uuid REFERENCES attestations,
    superseded_at     timestamptz,
    superseded_reason text NOT NULL DEFAULT ''
);
-- One attestation of an image is current: the newest.
CREATE UNIQUE INDEX attestations_current ON attestations (destination, subject) WHERE superseded_at IS NULL;
CREATE INDEX attestations_due ON attestations (valid_until) WHERE superseded_at IS NULL;

-- +goose StatementBegin
CREATE FUNCTION attestations_append_only() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF TG_OP = 'UPDATE' AND OLD.superseded_at IS NULL AND NEW.superseded_at IS NOT NULL AND NEW.superseded_reason <> ''
        AND (to_jsonb(NEW) - 'superseded_at' - 'superseded_reason') = (to_jsonb(OLD) - 'superseded_at' - 'superseded_reason') THEN
        RETURN NEW;
    END IF;
    RAISE EXCEPTION 'attestations are append-only: one can only be marked as superseded, once';
END $$;
-- +goose StatementEnd
CREATE TRIGGER attestations_no_change BEFORE UPDATE OR DELETE ON attestations
    FOR EACH ROW EXECUTE FUNCTION attestations_append_only();
CREATE TRIGGER attestations_no_truncate BEFORE TRUNCATE ON attestations
    FOR EACH STATEMENT EXECUTE FUNCTION audit_log_immutable();

-- +goose Down
DROP TABLE attestations;
DROP FUNCTION attestations_append_only();
