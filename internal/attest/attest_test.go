// SPDX-License-Identifier: Apache-2.0

package attest

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/santhosh-tekuri/jsonschema/v6"
)

const day = 24 * time.Hour

var now = time.Date(2026, 12, 11, 15, 4, 5, 0, time.UTC)

func full() Statement {
	return Statement{
		Subject: []Subject{{Name: "registry.internal/team/up/library/nginx", Digest: map[string]string{"sha256": strings.Repeat("a", 64)}}},
		Predicate: Predicate{
			Admitted: true,
			Image:    Image{Repository: "team/up/library/nginx", Tag: "1.29", MediaType: "application/vnd.oci.image.index.v1+json"},
			Project:  Project{ID: uuid.MustParse("6f1d2a3b-0c4d-4e5f-8a9b-0c1d2e3f4a5b"), Slug: "team"},
			Rule:     Rule{ID: uuid.MustParse("7f1d2a3b-0c4d-4e5f-8a9b-0c1d2e3f4a5b"), Version: 3},
			Source:   Source{Registry: "up", Image: "docker.io/library/nginx", Tag: "1.29", Digest: "sha256:" + strings.Repeat("a", 64)},
			Policy: Policy{Version: "sha256:" + strings.Repeat("b", 64), Risk: json.RawMessage(`{"maxMonthsHigh":8}`),
				Trust: Trust{Version: "sha256:" + strings.Repeat("c", 64), Policies: []string{"docker-official"}}},
			Gates: []Gate{{Gate: GateScan, Passed: true, Reason: "2 platform(s) scanned completely"}, {Gate: GateVulns, Passed: true, Reason: "1 finding, accepted"},
				{Gate: GateUpstream, Passed: true, Reason: "docker-official: verified"},
				{Gate: GateMalware, Passed: true, Reason: "812 file(s) scanned; 1 detection(s), each overridden by a risk manager", Engine: "ClamAV 1.4.2", DBVersion: "27500", ScannedFiles: ptr(812), SkippedFiles: ptr(0)}},
			Evidence: []Evidence{{Platform: "linux/amd64", Digest: "sha256:" + strings.Repeat("d", 64),
				SBOMs:         []Ref{{"application/vnd.cyclonedx+json", "sha256:" + strings.Repeat("e", 64)}, {"application/spdx+json", "sha256:" + strings.Repeat("f", 64)}},
				ScanReport:    &Ref{"application/vnd.ocisync.scan-report.v1+json", "sha256:" + strings.Repeat("1", 64)},
				MalwareReport: &Ref{"application/vnd.ocisync.malware-report.v1+json", "sha256:" + strings.Repeat("4", 64)}}},
			Risks: []Risk{{ID: uuid.MustParse("8f1d2a3b-0c4d-4e5f-8a9b-0c1d2e3f4a5b"), CVE: "CVE-2026-1001", Family: "os", Package: "openssl", Version: "3.1.0-r0",
				Severity: "high", Status: "affected", Components: []string{"pkg:apk/alpine/libssl3@3.1.0-r0"}, Justification: "The service has no TLS listener.",
				Requester: "olivia", Approvers: []string{"rene"}, Expires: "2027-01-31"},
				{ID: uuid.MustParse("9f1d2a3b-0c4d-4e5f-8a9b-0c1d2e3f4a5b"), CVE: "CVE-2026-1002", Family: "npm", Package: "lodash", Version: "4.17.0", Severity: "critical", KEV: true,
					Status: "not_affected", VEXJustification: "vulnerable_code_not_in_execute_path", Components: []string{"pkg:npm/lodash@4.17.0"},
					Justification: "Only the CLI imports it.", Requester: "olivia", Approvers: []string{"rene", "rita"}, Expires: "2027-01-31"}},
			VEX: &Ref{"application/vnd.in-toto+json", "sha256:" + strings.Repeat("3", 64)},
			MalwareOverrides: []MalwareOverride{{ID: uuid.MustParse("af1d2a3b-0c4d-4e5f-8a9b-0c1d2e3f4a5b"), Layer: "sha256:" + strings.Repeat("5", 64),
				Path: "/usr/share/test/eicar.com", Signature: "Win.Test.EICAR_HDB-1", Justification: "The antivirus test file, on purpose.",
				Requester: "olivia", Approvers: []string{"rene"}, Expires: "2027-01-31"}},
			Timestamp: now, ValidUntil: now.Add(30 * day),
			Supersedes: &Supersedes{Digest: "sha256:" + strings.Repeat("2", 64), Reason: "renewed before it expires"},
			OCISync:    OCISync{Version: "1.4.0"},
		},
	}
}

func schema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	raw, err := os.ReadFile("../../docs/attestation/admission-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("admission-v1.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("admission-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// What OCI Sync writes is what the published schema describes, with nothing
// left out and nothing more.
func TestSchema(t *testing.T) {
	s := schema(t)
	minimal := full()
	minimal.Predicate.Evidence, minimal.Predicate.Risks, minimal.Predicate.Supersedes, minimal.Predicate.Policy.Trust.Policies, minimal.Predicate.VEX = nil, nil, nil, nil, nil
	minimal.Predicate.MalwareOverrides = nil
	minimal.Predicate.Gates = []Gate{{Gate: GateVulns, Passed: false, Reason: "1 finding without a valid accepted risk"}}
	minimal.Predicate.Admitted = false
	for name, st := range map[string]Statement{"full": full(), "minimal": minimal} {
		raw, err := Marshal(st)
		if err != nil {
			t.Fatal(name, err)
		}
		doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if err := s.Validate(doc); err != nil {
			t.Errorf("%s: %v", name, err)
		}
		back, err := Unmarshal(raw)
		if err != nil || back.Predicate.Admitted != st.Predicate.Admitted || back.PredicateType != PredicateType {
			t.Errorf("%s: read back %+v %v", name, back, err)
		}
	}
	// The schema is strict: a field nobody declared is refused, and a
	// justification code goes with not_affected only.
	good, _ := Marshal(full())
	for name, change := range map[string][2]string{
		"an undeclared field":         {`"admitted":true`, `"admitted":true,"extra":1`},
		"not_affected without a code": {`"vexJustification":"vulnerable_code_not_in_execute_path",`, ``},
		"affected with a code":        {`"status":"affected",`, `"status":"affected","vexJustification":"component_not_present",`},
		"an unknown status":           {`"status":"affected"`, `"status":"accepted"`},
		"no packages":                 {`"components":["pkg:npm/lodash@4.17.0"]`, `"components":[]`},
		"an override with no layer":   {`"layer":"sha256:5555`, `"layer":"5555`},
		"an unknown gate":             {`"gate":"malware"`, `"gate":"antivirus"`},
	} {
		raw := bytes.Replace(good, []byte(change[0]), []byte(change[1]), 1)
		if bytes.Equal(raw, good) {
			t.Fatalf("%s: nothing was changed", name)
		}
		doc, _ := jsonschema.UnmarshalJSON(bytes.NewReader(raw))
		if s.Validate(doc) == nil {
			t.Errorf("%s passes the schema", name)
		}
	}
}

func TestMarshalRefuses(t *testing.T) {
	for name, edit := range map[string]func(*Statement){
		"no subject":            func(s *Statement) { s.Subject = nil },
		"two subjects":          func(s *Statement) { s.Subject = append(s.Subject, s.Subject[0]) },
		"a short digest":        func(s *Statement) { s.Subject[0].Digest["sha256"] = "abc" },
		"no gate":               func(s *Statement) { s.Predicate.Gates = nil },
		"admitted with a fail":  func(s *Statement) { s.Predicate.Gates[1].Passed = false },
		"refused without fail":  func(s *Statement) { s.Predicate.Admitted = false },
		"valid before issued":   func(s *Statement) { s.Predicate.ValidUntil = s.Predicate.Timestamp },
		"a risk without status": func(s *Statement) { s.Predicate.Risks[0].Status = "" },
		"not_affected, no code": func(s *Statement) { s.Predicate.Risks[1].VEXJustification = "" },
		"affected with a code":  func(s *Statement) { s.Predicate.Risks[0].VEXJustification = "component_not_present" },
		"a risk without purl":   func(s *Statement) { s.Predicate.Risks[0].Components = nil },
		"an override, unproved": func(s *Statement) { s.Predicate.MalwareOverrides[0].Approvers = nil },
	} {
		s := full()
		edit(&s)
		if _, err := Marshal(s); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := Unmarshal([]byte(`{"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1"}`)); err == nil {
		t.Error("another predicate type is read as ours")
	}
}

func TestValidUntil(t *testing.T) {
	risk := func(expires string) Risk { return Risk{Expires: expires} }
	for name, c := range map[string]struct {
		risks []Risk
		cert  time.Time
		want  time.Time
	}{
		"the lifetime":                 {nil, time.Time{}, now.Add(30 * day)},
		"a risk ends sooner":           {[]Risk{risk("2027-01-31"), risk("2026-12-20")}, time.Time{}, time.Date(2026, 12, 21, 0, 0, 0, 0, time.UTC)},
		"a risk that ends later":       {[]Risk{risk("2027-06-30")}, time.Time{}, now.Add(30 * day)},
		"the certificate ends sooner":  {nil, now.Add(2*day + 500*time.Millisecond), now.Add(2 * day)},
		"the risk's last day is today": {[]Risk{risk("2026-12-11")}, time.Time{}, time.Date(2026, 12, 12, 0, 0, 0, 0, time.UTC)},
	} {
		if got := ValidUntil(now, 30*day, c.risks, c.cert); !got.Equal(c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

func TestRenewBefore(t *testing.T) {
	for life, want := range map[time.Duration]time.Duration{day: 144 * time.Minute, 7 * day: 16*time.Hour + 48*time.Minute, 30 * day: 72 * time.Hour, 90 * day: 72 * time.Hour, time.Hour: time.Hour} {
		if got := RenewBefore(life); got != want {
			t.Errorf("%v: %v, want %v", life, got, want)
		}
	}
}

func TestDue(t *testing.T) {
	k1, k2, r1, r2 := uuid.New(), uuid.New(), uuid.New(), uuid.New()
	life := 30 * day
	valid := now.Add(10 * day)
	cur := Current{Admitted: true, Risks: []uuid.UUID{r1}, Key: k1, ValidUntil: valid}
	same := Next{Admitted: true, Risks: []uuid.UUID{r1}, Key: k1, ValidUntil: now.Add(life)}
	for name, c := range map[string]struct {
		cur  Current
		next Next
		at   time.Time
		want string
	}{
		"nothing changed, not yet due":      {cur, same, now, ""},
		"due for renewal":                   {cur, same, valid.Add(-71 * time.Hour), "renewed before it expires"},
		"due, but it would not last longer": {cur, Next{Admitted: true, Risks: []uuid.UUID{r1}, Key: k1, ValidUntil: valid}, valid.Add(-time.Hour), ""},
		"a risk expired or was revoked":     {cur, Next{Admitted: false, Key: k1, ValidUntil: now.Add(life)}, now, "an accepted risk it relied on expired or was revoked"},
		"admitted again":                    {Current{Key: k1, ValidUntil: valid}, same, now, "it is admitted again"},
		"a risk was renewed":                {cur, Next{Admitted: true, Risks: []uuid.UUID{r2}, Key: k1, ValidUntil: now.Add(life)}, now, "the accepted risks it relies on changed"},
		"same risks, in another order":      {Current{Admitted: true, Risks: []uuid.UUID{r1, r2}, Key: k1, ValidUntil: valid}, Next{Admitted: true, Risks: []uuid.UUID{r2, r1}, Key: k1, ValidUntil: now.Add(life)}, now, ""},
		"the key was rotated":               {cur, Next{Admitted: true, Risks: []uuid.UUID{r1}, Key: k2, ValidUntil: now.Add(life)}, now, "the signing key was rotated"},
		"a refusal is not renewed":          {Current{Key: k1, ValidUntil: now.Add(time.Hour)}, Next{Key: k2, ValidUntil: now.Add(life)}, now, ""},
		"expired, and still admitted":       {cur, same, valid.Add(time.Hour), "renewed before it expires"},
	} {
		due, why := Due(c.cur, c.next, c.at, life)
		if due != (c.want != "") || why != c.want {
			t.Errorf("%s: %v %q, want %q", name, due, why, c.want)
		}
	}
}

func ptr[T any](v T) *T { return &v }
