-- name: AddAttestation :one
INSERT INTO attestations (project_id, registry_id, repository, destination, subject, statement, statement_digest, admitted, risks, findings,
    key_id, manifest, signature, bundle, issued_at, valid_until, supersedes, vex_manifest, vex_signature, vex_bundle, malware_overrides)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21) RETURNING id;
-- name: CurrentAttestation :one
SELECT * FROM attestations WHERE destination = $1 AND subject = $2 AND superseded_at IS NULL;
-- name: LockCurrentAttestation :one
SELECT * FROM attestations WHERE destination = $1 AND subject = $2 AND superseded_at IS NULL FOR UPDATE;
-- name: SupersedeAttestation :exec
UPDATE attestations SET superseded_at = now(), superseded_reason = $2 WHERE id = $1 AND superseded_at IS NULL;
-- name: AttestationsToCheck :many
-- The current attestation of every image still in the internal registry.
SELECT a.id, a.destination, a.subject FROM attestations a
WHERE a.superseded_at IS NULL AND (a.destination, a.subject) > (sqlc.arg(after_destination)::text, sqlc.arg(after_subject)::text)
  AND (EXISTS (SELECT FROM signatures s WHERE s.destination = a.destination AND s.digest = a.subject AND s.missing_at IS NULL)
    OR EXISTS (SELECT FROM pushed_tags t WHERE t.destination = a.destination AND t.digest = a.subject AND t.missing_at IS NULL))
ORDER BY a.destination, a.subject LIMIT 200;
-- name: UnsignedAttestations :many
-- Admissions attested while signing was off, still current, of images still in
-- the internal registry.
SELECT a.id, a.destination, a.subject FROM attestations a
WHERE a.superseded_at IS NULL AND a.key_id IS NULL AND a.admitted
  AND (a.destination, a.subject) > (sqlc.arg(after_destination)::text, sqlc.arg(after_subject)::text)
  AND EXISTS (SELECT FROM pushed_tags t WHERE t.destination = a.destination AND t.digest = a.subject AND t.missing_at IS NULL)
ORDER BY a.destination, a.subject LIMIT 200;
-- name: AcceptedRiskDetails :many
-- What an attestation says about each accepted risk it relies on.
SELECT e.id, e.vuln, e.family, e.package, e.version, e.fixed, e.severity, e.kev, e.expires_on, e.requester, e.components, e.created_at, e.decided_at,
    a.justification, a.status, a.vex_justification, a.treatment, a.mitigations,
    array(SELECT d.actor FROM risk_decisions d WHERE d.entry_id = e.id AND d.action = 'validated' ORDER BY d.id)::text[] AS approvers
FROM risk_entries e
JOIN risk_assessments a ON a.entry_id = e.id AND a.version = (SELECT max(x.version) FROM risk_assessments x WHERE x.entry_id = e.id)
WHERE e.id = ANY(sqlc.arg(ids)::uuid[]) ORDER BY e.vuln, e.package, e.version, e.id;
-- name: AttestationsOf :many
SELECT * FROM attestations WHERE destination = $1 AND subject = $2 ORDER BY issued_at, id;
