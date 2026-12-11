// SPDX-License-Identifier: Apache-2.0

package vex

import (
	"bytes"
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/aquasecurity/trivy/pkg/attestation"
	"github.com/in-toto/in-toto-golang/in_toto"
	ovex "github.com/openvex/go-vex/pkg/vex"

	"ocisync/internal/attest"
	"ocisync/internal/scan"
)

var t0 = time.Date(2026, 12, 11, 10, 0, 0, 0, time.UTC)

const product = "pkg:oci/app?repository_url=registry.internal%2Fteam%2Fup%2Fapp"

func stmt(status, justification string) Statement {
	return Statement{Vuln: "CVE-2026-1001", Product: Product("registry.internal", "team/up/app"), Components: []string{"pkg:apk/alpine/libcrypto3@3.1.0-r0", "pkg:apk/alpine/libssl3@3.1.0-r0"},
		Status: status, Justification: justification, Detail: "The service has no TLS listener.", Treatment: Accept, Author: "olivia", Approvers: []string{"rene"},
		Created: t0, Updated: t0.Add(time.Hour), Expires: time.Date(2027, 1, 31, 0, 0, 0, 0, time.UTC)}
}

func TestProduct(t *testing.T) {
	if got := Product("registry.internal", "team/up/app"); got != product {
		t.Errorf("%s", got)
	}
	if got := Product("10.0.0.5:5000", "team/hub/Library-X"); got != "pkg:oci/library-x?repository_url=10.0.0.5:5000%2Fteam%2Fhub%2FLibrary-X" {
		t.Errorf("%s", got)
	}
}

// Trivy suppresses what OpenVEX says is not_affected or fixed, matched with the
// purls it makes itself: the image by digest, with its architecture, and each
// package with its distribution and architecture.
func TestTrivyMatches(t *testing.T) {
	image := "pkg:oci/app@sha256:" + strings.Repeat("a", 64) + "?arch=amd64&repository_url=registry.internal%2Fteam%2Fup%2Fapp"
	pkg := "pkg:apk/alpine/libssl3@3.1.0-r0?arch=x86_64&distro=3.18.4"
	for status, suppressed := range map[string]bool{NotAffected: true, Fixed: true, Affected: false} {
		j := ""
		if status == NotAffected {
			j = string(ovex.VulnerableCodeNotInExecutePath)
		}
		doc, err := OpenVEX(Document{Author: "OCI Sync", Issued: t0, Statements: []Statement{stmt(status, j)}})
		if err != nil {
			t.Fatal(status, err)
		}
		m := doc.Matches("CVE-2026-1001", image, []string{pkg})
		if len(m) != 1 {
			t.Fatalf("%s: %d statements match", status, len(m))
		}
		if got := m[0].Status == ovex.StatusNotAffected || m[0].Status == ovex.StatusFixed; got != suppressed {
			t.Errorf("%s: suppressed %v", status, got)
		}
		for name, c := range map[string][3]string{
			"another CVE":        {"CVE-2026-9999", image, pkg},
			"another repository": {"CVE-2026-1001", strings.Replace(image, "team%2Fup%2Fapp", "team%2Fup%2Fother", 1), pkg},
			"another version":    {"CVE-2026-1001", image, strings.Replace(pkg, "3.1.0-r0", "3.1.4-r5", 1)},
			"another package":    {"CVE-2026-1001", image, strings.Replace(pkg, "libssl3", "busybox", 1)},
		} {
			if len(doc.Matches(c[0], c[1], []string{c[2]})) != 0 {
				t.Errorf("%s: %s matches", status, name)
			}
		}
	}
}

func TestOpenVEX(t *testing.T) {
	d := Document{Author: "OCI Sync, project team", Issued: t0, Statements: []Statement{
		stmt(NotAffected, string(ovex.VulnerableCodeNotInExecutePath)), stmt(Affected, ""), stmt(Fixed, ""), stmt(UnderInvestigation, "")}}
	d.Statements[1].Treatment, d.Statements[1].Mitigations = Mitigate, "A WAF drops TLS renegotiation."
	raw, err := OpenVEXJSON(d)
	if err != nil {
		t.Fatal(err)
	}
	back, err := ovex.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	if back.Context != "https://openvex.dev/ns/v0.2.0" || back.Author != d.Author || !strings.HasPrefix(back.ID, "urn:uuid:") || len(back.Statements) != 4 {
		t.Fatalf("%+v", back.Metadata)
	}
	for _, s := range back.Statements {
		if err := s.Validate(); err != nil {
			t.Errorf("%s: %v", s.Status, err)
		}
		if !strings.Contains(s.StatusNotes, "Requested by olivia on 2026-12-11") || !strings.Contains(s.StatusNotes, "valid until 2027-01-31") {
			t.Errorf("%s: %q", s.Status, s.StatusNotes)
		}
		if got := len(s.Products[0].Subcomponents); got != 2 {
			t.Errorf("%s: %d subcomponents", s.Status, got)
		}
	}
	na, af, un := back.Statements[0], back.Statements[1], back.Statements[3]
	if na.Justification != ovex.VulnerableCodeNotInExecutePath || na.ImpactStatement != "The service has no TLS listener." || !strings.Contains(na.StatusNotes, "approved by rene") {
		t.Errorf("%+v", na)
	}
	if !strings.Contains(af.ActionStatement, "A WAF drops TLS renegotiation.") || !strings.Contains(af.ActionStatement, "2027-01-31") {
		t.Errorf("%q", af.ActionStatement)
	}
	if strings.Contains(un.StatusNotes, "approved") || !strings.Contains(un.StatusNotes, "waiting for validation") {
		t.Errorf("%q", un.StatusNotes)
	}
	again, _ := OpenVEXJSON(d)
	if !bytes.Equal(raw, again) {
		t.Error("the same statements are not the same document")
	}
}

func TestCycloneDX(t *testing.T) {
	d := Document{Author: "OCI Sync", Issued: t0, Statements: []Statement{stmt(NotAffected, string(ovex.ComponentNotPresent)), stmt(Affected, "")}}
	d.Statements[1].Vuln, d.Statements[1].Treatment = "CVE-2026-2002", UntilFix
	raw, err := CycloneDX(d)
	if err != nil {
		t.Fatal(err)
	}
	var bom cdx.BOM
	if err := cdx.NewBOMDecoder(bytes.NewReader(raw), cdx.BOMFileFormatJSON).Decode(&bom); err != nil {
		t.Fatal(err)
	}
	if bom.SpecVersion != cdx.SpecVersion1_6 || !strings.HasPrefix(bom.SerialNumber, "urn:uuid:") || len(*bom.Components) != 3 || len(*bom.Vulnerabilities) != 2 {
		t.Fatalf("%s %s %d %d", bom.SpecVersion, bom.SerialNumber, len(*bom.Components), len(*bom.Vulnerabilities))
	}
	refs := map[string]bool{}
	for _, c := range *bom.Components {
		refs[c.BOMRef] = c.PackageURL == c.BOMRef
	}
	for _, v := range *bom.Vulnerabilities {
		for _, a := range *v.Affects {
			if !refs[a.Ref] {
				t.Errorf("%s affects %s, which is not a component", v.ID, a.Ref)
			}
		}
	}
	na, af := (*bom.Vulnerabilities)[0].Analysis, (*bom.Vulnerabilities)[1].Analysis
	if na.State != cdx.IASNotAffected || na.Justification != cdx.IAJRequiresDependency || !strings.Contains(na.Detail, "no TLS listener") {
		t.Errorf("%+v", na)
	}
	if af.State != cdx.IASExploitable || af.Response == nil || (*af.Response)[0] != cdx.IARUpdate || !strings.Contains(af.Detail, "approved by rene") {
		t.Errorf("%+v", af)
	}
	var generic map[string]any
	if json.Unmarshal(raw, &generic) != nil || generic["bomFormat"] != "CycloneDX" {
		t.Errorf("%s", raw)
	}
}

func TestRefused(t *testing.T) {
	for name, s := range map[string]Statement{
		"not_affected without a justification": stmt(NotAffected, ""),
		"an unknown justification":             stmt(NotAffected, "trust_me"),
		"affected with a justification":        stmt(Affected, string(ovex.ComponentNotPresent)),
		"an unknown status":                    stmt("accepted", ""),
		"no component":                         func() Statement { s := stmt(Fixed, ""); s.Components = nil; return s }(),
	} {
		d := Document{Author: "a", Issued: t0, Statements: []Statement{s}}
		if _, err := OpenVEX(d); err == nil {
			t.Errorf("%s: OpenVEX", name)
		}
		if _, err := CycloneDX(d); err == nil {
			t.Errorf("%s: CycloneDX", name)
		}
	}
}

func TestComponents(t *testing.T) {
	inv := []scan.Package{
		{Name: "libssl3", Version: "3.1.0-r0", PURL: "pkg:apk/alpine/libssl3@3.1.0-r0?arch=x86_64&distro=alpine-3.18.4&upstream=openssl", Source: "openssl", SourceVers: "3.1.0-r0"},
		{Name: "libcrypto3", Version: "3.1.0-r0", PURL: "pkg:apk/alpine/libcrypto3@3.1.0-r0?arch=x86_64&distro=alpine-3.18.4&upstream=openssl", Source: "openssl", SourceVers: "3.1.0-r0"},
		{Name: "busybox", Version: "1.36.1-r5", PURL: "pkg:apk/alpine/busybox@1.36.1-r5?arch=x86_64&distro=alpine-3.18.4"},
		{Name: "libssl3", Version: "3.0.0-r0", PURL: "pkg:deb/debian/libssl3@3.0.0-r0?upstream=openssl", Source: "openssl", SourceVers: "3.0.0-r0"},
		{Name: "jackson-databind", Version: "2.9.0", PURL: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.0?package-id=1"},
		{Name: "jackson-databind", Version: "2.9.0", PURL: "pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.0#BOOT-INF/lib/x.jar"},
		{Name: "@babel/traverse", Version: "7.0.0", PURL: "pkg:npm/%40babel/traverse@7.0.0"},
		{Name: "golang.org/x/net", Version: "v0.1.0", PURL: "pkg:golang/golang.org/x/net@v0.1.0"},
	}
	for name, c := range map[string]struct {
		f    scan.Finding
		want []string
	}{
		"a source package, two binaries": {scan.Finding{Family: "os", Package: "openssl", Version: "3.1.0-r0"}, []string{"pkg:apk/alpine/libcrypto3@3.1.0-r0", "pkg:apk/alpine/libssl3@3.1.0-r0"}},
		"by its binary":                  {scan.Finding{Family: "os", Package: "openssl-src", Binaries: []string{"busybox"}, Version: "1.36.1-r5"}, []string{"pkg:apk/alpine/busybox@1.36.1-r5"}},
		"maven, once":                    {scan.Finding{Family: "maven", Package: "com.fasterxml.jackson.core:jackson-databind", Version: "2.9.0"}, []string{"pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.9.0"}},
		"a scoped npm package":           {scan.Finding{Family: "npm", Package: "@babel/traverse", Version: "7.0.0"}, []string{"pkg:npm/%40babel/traverse@7.0.0"}},
		"a go module":                    {scan.Finding{Family: "golang", Package: "golang.org/x/net", Version: "v0.1.0"}, []string{"pkg:golang/golang.org/x/net@v0.1.0"}},
		"not in the inventory":           {scan.Finding{Family: "pypi", Package: "requests", Version: "2.0.0"}, []string{"pkg:pypi/requests@2.0.0"}},
		"an OS package without it":       {scan.Finding{Family: "os", Package: "zlib", Version: "1.2"}, []string{"pkg:generic/zlib@1.2"}},
		"maven without it":               {scan.Finding{Family: "maven", Package: "org.x:y", Version: "1"}, []string{"pkg:maven/org.x/y@1"}},
	} {
		if got := Components(c.f, inv); !slices.Equal(got, c.want) {
			t.Errorf("%s: %v, want %v", name, got, c.want)
		}
	}
}

// Trivy reads the statement as OCI Sync attaches it: bare, signed by Notation,
// or in a cosign bundle.
func TestInToto(t *testing.T) {
	d := Document{Author: "OCI Sync", Issued: t0, Statements: []Statement{stmt(NotAffected, string(ovex.ComponentNotPresent))}}
	raw, err := InToto("registry.internal/team/up/app", strings.Repeat("a", 64), d)
	if err != nil {
		t.Fatal(err)
	}
	var bare ovex.VEX
	st := in_toto.Statement{Predicate: &bare}
	if err := json.Unmarshal(raw, &st); err != nil {
		t.Fatal(err)
	}
	if st.PredicateType != "https://openvex.dev/ns" || st.Subject[0].Digest["sha256"] != strings.Repeat("a", 64) || len(bare.Statements) != 1 || bare.Statements[0].Status != ovex.StatusNotAffected {
		t.Errorf("%+v %+v", st.StatementHeader, bare)
	}
	b, err := attest.Bundle(raw, []byte("signature"), "hint")
	if err != nil {
		t.Fatal(err)
	}
	var inBundle ovex.VEX
	bundle := attestation.SigstoreBundle{DSSEEnvelope: attestation.Statement{Predicate: &inBundle}}
	if err := json.Unmarshal(b, &bundle); err != nil {
		t.Fatal(err)
	}
	if bundle.DSSEEnvelope.PredicateType != PredicateType || len(inBundle.Statements) != 1 || inBundle.Statements[0].Justification != ovex.ComponentNotPresent {
		t.Errorf("%+v", inBundle)
	}
}
