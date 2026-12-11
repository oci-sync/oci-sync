-- SPDX-License-Identifier: Apache-2.0

-- +goose Up
-- US-04: risk entries are VEX statements. The identifier is risk_entries.vuln,
-- the author its requester, the approvers the validations in risk_decisions,
-- the dates created_at and expires_on. What VEX adds is below.

-- The packages a finding is about, as purls: for a distribution, the binary
-- packages of one source package. Entries made before this are built from
-- the finding when exported.
ALTER TABLE risk_entries ADD COLUMN components text[] NOT NULL DEFAULT '{}';

-- What the requester says, versioned with the rest of the assessment. A request
-- says affected, not_affected or fixed; under_investigation is how an open
-- request is exported. Only not_affected has a normalized justification, and
-- it must have one. The free text stays in justification.
ALTER TABLE risk_assessments
    ADD COLUMN status text NOT NULL DEFAULT 'affected'
        CHECK (status IN ('not_affected', 'affected', 'fixed', 'under_investigation')),
    ADD COLUMN vex_justification text NOT NULL DEFAULT ''
        CHECK (vex_justification IN ('', 'component_not_present', 'vulnerable_code_not_present', 'vulnerable_code_not_in_execute_path',
            'vulnerable_code_cannot_be_controlled_by_adversary', 'inline_mitigations_already_exist')),
    ADD CONSTRAINT risk_assessments_vex_justification CHECK ((status = 'not_affected') = (vex_justification <> ''));

-- The OpenVEX attestation issued with an admission attestation: the referrer
-- Notation signed, its signature, and the cosign bundle. Empty when the
-- admission relied on no accepted risk.
ALTER TABLE attestations
    ADD COLUMN vex_manifest  text NOT NULL DEFAULT '',
    ADD COLUMN vex_signature text NOT NULL DEFAULT '',
    ADD COLUMN vex_bundle    text NOT NULL DEFAULT '';

-- +goose Down
ALTER TABLE attestations DROP COLUMN vex_bundle, DROP COLUMN vex_signature, DROP COLUMN vex_manifest;
ALTER TABLE risk_assessments DROP CONSTRAINT risk_assessments_vex_justification, DROP COLUMN vex_justification, DROP COLUMN status;
ALTER TABLE risk_entries DROP COLUMN components;
