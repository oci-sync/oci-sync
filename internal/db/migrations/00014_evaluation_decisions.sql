-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- US-C2: without a directory, the one account decides on its own requests. The
-- trigger of 00006 refused that; it now lets it through only for a decision
-- recorded as one of evaluation mode, which the audit log marks as well.
ALTER TABLE risk_decisions ADD COLUMN evaluation boolean NOT NULL DEFAULT false;
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_decision_not_own() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.action IN ('validated', 'rejected') AND NOT NEW.evaluation
       AND NEW.actor_id = (SELECT requested_by FROM risk_entries WHERE id = NEW.entry_id) THEN
        RAISE EXCEPTION 'the requester cannot decide';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd

-- +goose Down
-- +goose StatementBegin
CREATE OR REPLACE FUNCTION risk_decision_not_own() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.action IN ('validated', 'rejected') AND NEW.actor_id = (SELECT requested_by FROM risk_entries WHERE id = NEW.entry_id) THEN
        RAISE EXCEPTION 'the requester cannot decide';
    END IF;
    RETURN NEW;
END $$;
-- +goose StatementEnd
ALTER TABLE risk_decisions DROP COLUMN evaluation;
