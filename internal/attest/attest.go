// SPDX-License-Identifier: Apache-2.0

// Package attest describes an admission decision as a signed in-toto
// statement: what was admitted, from where, under which rules, and why each
// gate let it through. It is pure.
//
// Attestations are short-lived. Each one is valid until a fixed lifetime ends,
// or until the first accepted risk it relies on expires, whichever comes first.
// OCI Sync issues a new one before that, and whenever the decision changes. A
// new one names the one it supersedes. Nothing is ever deleted: an attestation
// that is no longer current simply stops verifying when its validity ends.
// Kyverno checks only one attestation of a type, the first that verifies, so a
// cluster sees a change once the previous attestation has expired.
package attest

import (
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"time"

	"github.com/google/uuid"
)

const (
	// StatementType is in-toto's Statement, version 1.
	StatementType = "https://in-toto.io/Statement/v1"
	// PredicateType names this predicate and its version. The schema is
	// docs/attestation/admission-v1.schema.json.
	PredicateType = "https://github.com/oci-sync/oci-sync/attestation/admission/v1"
	// ArtifactType is that of the referrer that holds the statement, and that
	// Notation signs. Kyverno's referrer attestations select it.
	ArtifactType = "application/vnd.oci-sync.admission.v1+json"
	// PayloadType is the statement's media type, as its layer and in DSSE.
	PayloadType = "application/vnd.in-toto+json"
)

// Formats an attestation can be signed in.
const (
	Notation = "notation"
	Cosign   = "cosign"
)

// Gates, in the order they are decided.
const (
	GateScan     = "scan"               // every platform scanned completely, with fresh databases
	GateVulns    = "vulnerabilities"    // every Critical and High finding has a valid accepted risk
	GateUpstream = "upstream-signature" // the trust policies in scope are satisfied
	GateMalware  = "malware"            // no detection without an override (US-06); only when malware scanning is on
)

// Statement is an in-toto Statement v1 with this predicate.
type Statement struct {
	Type          string    `json:"_type"`
	Subject       []Subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     Predicate `json:"predicate"`
}

// Subject is the image in the internal registry.
type Subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

// Predicate is the admission decision.
type Predicate struct {
	// Admitted is true when every gate passed. A cluster needs only this, once
	// the signature verifies.
	Admitted bool `json:"admitted"`
	// Signed is false when it was issued while signing was off (US-C2): it is
	// then attached with no signature, and proves nothing to a cluster.
	Signed   bool       `json:"signed"`
	Image    Image      `json:"image"`
	Project  Project    `json:"project"`
	Rule     Rule       `json:"rule"`
	Source   Source     `json:"source"`
	Policy   Policy     `json:"policy"`
	Gates    []Gate     `json:"gates"`
	Evidence []Evidence `json:"evidence"`
	Risks    []Risk     `json:"acceptedRisks"`
	// VEX is the OpenVEX attestation of the accepted risks, attached with this
	// one: the digest of its in-toto statement. Absent when none is relied on.
	VEX *Ref `json:"vex,omitempty"`
	// MalwareOverrides are the risk managers' overrides of detections that the
	// malware gate relies on. Absent when malware scanning is off.
	MalwareOverrides []MalwareOverride `json:"malwareOverrides,omitempty"`
	// Timestamp is when this decision was made. Kyverno's cosign verifier uses
	// it to pick the newest attestation.
	Timestamp  time.Time   `json:"timestamp"`
	ValidUntil time.Time   `json:"validUntil"`
	Supersedes *Supersedes `json:"supersedes,omitempty"`
	OCISync    OCISync     `json:"ociSync"`
}

// Image is where the subject is, and under which tag it was admitted.
type Image struct {
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	MediaType  string `json:"mediaType"`
}

type Project struct {
	ID   uuid.UUID `json:"id"`
	Slug string    `json:"slug"`
}

// Rule is the sync rule, at the version that selected the image.
type Rule struct {
	ID      uuid.UUID `json:"id"`
	Version int32     `json:"version"`
}

// Source is the upstream image.
type Source struct {
	Registry string `json:"registry"` // the registry's alias in OCI Sync
	Image    string `json:"image"`    // its full upstream name
	Tag      string `json:"tag"`
	Digest   string `json:"digest"` // what the tag resolved to upstream
	// Repackaged is true for a chart whose dependencies were vendored: its
	// digest then differs from the subject's.
	Repackaged bool `json:"repackaged,omitempty"`
}

// Policy is what the decision was made under. Version changes whenever any
// part of it does.
type Policy struct {
	Version string          `json:"version"`
	Risk    json.RawMessage `json:"risk"`
	Trust   Trust           `json:"trust"`
}

// Trust lists the upstream trust policies in scope.
type Trust struct {
	Version  string   `json:"version"`
	Policies []string `json:"policies"`
}

// Gate is one check's result. The malware gate says what it scanned with.
type Gate struct {
	Gate         string `json:"gate"`
	Passed       bool   `json:"passed"`
	Reason       string `json:"reason"`
	Engine       string `json:"engine,omitempty"`
	DBVersion    string `json:"dbVersion,omitempty"`
	ScannedFiles *int   `json:"scannedFiles,omitempty"`
	SkippedFiles *int   `json:"skippedFiles,omitempty"`
}

// MalwareOverride lets one detection through: one file of one layer, flagged
// by one signature.
type MalwareOverride struct {
	ID            uuid.UUID `json:"id"`
	Layer         string    `json:"layer"`
	Path          string    `json:"path"`
	Signature     string    `json:"signature"`
	Justification string    `json:"justification"`
	Requester     string    `json:"requester"`
	Approvers     []string  `json:"approvers"`
	// Expires is the last day it is valid, in UTC.
	Expires string `json:"expires"`
}

// Evidence is what was attached to one platform image, by digest.
type Evidence struct {
	Platform   string `json:"platform"`
	Digest     string `json:"digest"`
	SBOMs      []Ref  `json:"sboms"`
	ScanReport *Ref   `json:"scanReport,omitempty"`
	// MalwareReport is the malware scan's report, when malware scanning is on.
	MalwareReport *Ref `json:"malwareReport,omitempty"`
}

// Ref is a referrer in the internal registry.
type Ref struct {
	MediaType string `json:"mediaType"`
	Digest    string `json:"digest"`
}

// Risk is an accepted risk the decision relies on.
type Risk struct {
	ID       uuid.UUID `json:"id"`
	CVE      string    `json:"cve"`
	Family   string    `json:"family"`
	Package  string    `json:"package"`
	Version  string    `json:"version"`
	Severity string    `json:"severity"`
	KEV      bool      `json:"kev"`
	// Status is what VEX says of it: affected, not_affected or fixed.
	Status           string   `json:"status"`
	VEXJustification string   `json:"vexJustification,omitempty"`
	Components       []string `json:"components"`
	Justification    string   `json:"justification"`
	Requester        string   `json:"requester"`
	Approvers        []string `json:"approvers"`
	// Expires is the last day the acceptance is valid, in UTC.
	Expires string `json:"expires"`
}

// Supersedes names the attestation this one replaces.
type Supersedes struct {
	Digest string `json:"digest"`
	Reason string `json:"reason"`
}

type OCISync struct {
	Version string `json:"version"`
}

var hex64 = regexp.MustCompile(`^[a-f0-9]{64}$`)

// Marshal checks a statement and encodes it.
func Marshal(s Statement) ([]byte, error) {
	s.Type, s.PredicateType = StatementType, PredicateType
	p := s.Predicate
	switch {
	case len(s.Subject) != 1 || !hex64.MatchString(s.Subject[0].Digest["sha256"]):
		return nil, errors.New("an attestation needs one subject with a sha256 digest")
	case len(p.Gates) == 0:
		return nil, errors.New("an attestation needs the result of every gate")
	case p.Admitted != !slices.ContainsFunc(p.Gates, func(g Gate) bool { return !g.Passed }):
		return nil, errors.New("an attestation is admitted exactly when every gate passed")
	case !p.ValidUntil.After(p.Timestamp):
		return nil, errors.New("an attestation must be valid after it is issued")
	}
	for _, r := range p.Risks {
		switch {
		case r.Status != "affected" && r.Status != "not_affected" && r.Status != "fixed":
			return nil, fmt.Errorf("%s: an accepted risk is affected, not_affected or fixed", r.CVE)
		case (r.Status == "not_affected") != (r.VEXJustification != ""):
			return nil, fmt.Errorf("%s: a justification code is for not_affected, and only for it", r.CVE)
		case len(r.Components) == 0:
			return nil, fmt.Errorf("%s: an accepted risk names its packages", r.CVE)
		}
	}
	if s.Predicate.Evidence == nil {
		s.Predicate.Evidence = []Evidence{}
	}
	for _, o := range p.MalwareOverrides {
		if o.Layer == "" || o.Signature == "" || len(o.Approvers) == 0 {
			return nil, fmt.Errorf("%s: a malware override names its layer and signature, and who validated it", o.ID)
		}
	}
	if s.Predicate.Risks == nil {
		s.Predicate.Risks = []Risk{}
	}
	if s.Predicate.Policy.Trust.Policies == nil {
		s.Predicate.Policy.Trust.Policies = []string{}
	}
	return json.Marshal(s)
}

// Unmarshal reads a statement that this package wrote.
func Unmarshal(raw []byte) (Statement, error) {
	var s Statement
	if err := json.Unmarshal(raw, &s); err != nil {
		return s, err
	}
	if s.Type != StatementType || s.PredicateType != PredicateType {
		return s, errors.New("not an admission attestation")
	}
	return s, nil
}

// ValidUntil is when an attestation issued now stops being valid: after its
// lifetime, at the end of the last day of the first accepted risk to expire,
// or when the signing certificate expires, whichever comes first.
func ValidUntil(now time.Time, lifetime time.Duration, risks []Risk, certificate time.Time) time.Time {
	until := now.Add(lifetime).UTC().Truncate(time.Second)
	for _, r := range risks {
		day, err := time.Parse(time.DateOnly, r.Expires)
		if end := day.AddDate(0, 0, 1); err == nil && end.Before(until) {
			until = end
		}
	}
	if c := certificate.UTC().Truncate(time.Second); !certificate.IsZero() && c.Before(until) {
		until = c
	}
	return until
}

// RenewBefore is how long before its end a valid attestation is replaced: a
// tenth of its lifetime, at least an hour, and at most three days.
func RenewBefore(lifetime time.Duration) time.Duration {
	return min(max(lifetime/10, time.Hour), 72*time.Hour)
}

// Current is what an attestation in use says, as far as replacing it goes.
type Current struct {
	Admitted   bool
	Risks      []uuid.UUID
	Overrides  []uuid.UUID // malware overrides
	Key        uuid.UUID
	ValidUntil time.Time
}

// Next is what a new attestation would say now.
type Next struct {
	Admitted  bool
	Risks     []uuid.UUID
	Overrides []uuid.UUID
	// Refusal says why it is no longer admitted, when it is not for a risk.
	Refusal    string
	Key        uuid.UUID
	ValidUntil time.Time
}

// Due reports whether to issue a new attestation, and why. A decision that
// changed is always reissued. An unchanged admission is renewed shortly before
// it ends, if the new one would last longer. A refusal is not renewed: once it
// expires, nothing admits the image, which is what it says.
func Due(c Current, n Next, now time.Time, lifetime time.Duration) (bool, string) {
	switch {
	case c.Admitted && !n.Admitted:
		if n.Refusal != "" {
			return true, n.Refusal
		}
		return true, "an accepted risk it relied on expired or was revoked"
	case !c.Admitted && n.Admitted:
		return true, "it is admitted again"
	case n.Admitted && !sameSet(c.Risks, n.Risks):
		return true, "the accepted risks it relies on changed"
	case n.Admitted && !sameSet(c.Overrides, n.Overrides):
		return true, "the malware overrides it relies on changed"
	case n.Admitted && c.Key == uuid.Nil && n.Key != uuid.Nil:
		return true, "signing was turned on"
	case n.Admitted && c.Key != n.Key && n.Key != uuid.Nil:
		return true, "the signing key was rotated"
	case n.Admitted && !now.Before(c.ValidUntil.Add(-RenewBefore(lifetime))) && n.ValidUntil.After(c.ValidUntil):
		return true, "renewed before it expires"
	}
	return false, ""
}

func sameSet(a, b []uuid.UUID) bool {
	key := func(l []uuid.UUID) []string {
		out := make([]string, 0, len(l))
		for _, x := range l {
			out = append(out, x.String())
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return slices.Equal(key(a), key(b))
}
