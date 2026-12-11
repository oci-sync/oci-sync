// SPDX-License-Identifier: Apache-2.0

// Package vex writes risk decisions as VEX: OpenVEX, which scanners read from
// the registry, and CycloneDX VEX, which Dependency-Track imports. It is pure.
package vex

import (
	"bytes"
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"
	ovex "github.com/openvex/go-vex/pkg/vex"
	"github.com/package-url/packageurl-go"

	"ocisync/internal/scan"
)

// The statuses a statement can have. A request says affected, not_affected
// or fixed; under_investigation is what an open request is exported as.
const (
	NotAffected        = string(ovex.StatusNotAffected)
	Affected           = string(ovex.StatusAffected)
	Fixed              = string(ovex.StatusFixed)
	UnderInvestigation = string(ovex.StatusUnderInvestigation)
)

// PredicateType is OpenVEX's in-toto predicate type, as cosign and Trivy name it.
const PredicateType = ovex.TypeURI

// Justifications are OpenVEX's, for not_affected only.
var Justifications = []string{string(ovex.ComponentNotPresent), string(ovex.VulnerableCodeNotPresent), string(ovex.VulnerableCodeNotInExecutePath),
	string(ovex.VulnerableCodeCannotBeControlledByAdversary), string(ovex.InlineMitigationsAlreadyExist)}

// cdxJustification maps each to the nearest CycloneDX one.
var cdxJustification = map[string]cdx.ImpactAnalysisJustification{
	string(ovex.ComponentNotPresent):                         cdx.IAJRequiresDependency,
	string(ovex.VulnerableCodeNotPresent):                    cdx.IAJCodeNotPresent,
	string(ovex.VulnerableCodeNotInExecutePath):              cdx.IAJCodeNotReachable,
	string(ovex.VulnerableCodeCannotBeControlledByAdversary): cdx.IAJRequiresEnvironment,
	string(ovex.InlineMitigationsAlreadyExist):               cdx.IAJProtectedByMitigatingControl,
}

// Treatments of an affected finding.
const (
	Accept   = "accept"
	Mitigate = "mitigate"
	UntilFix = "until_fix"
)

// Statement is one risk entry, as VEX says it.
type Statement struct {
	Vuln          string
	Product       string   // the image, as a pkg:oci purl
	Components    []string // purls of the packages with the vulnerability
	Status        string
	Justification string // normalized, for not_affected
	Detail        string // the requester's free text
	Treatment     string // for affected
	Mitigations   string
	Fixed         string // the versions that fix it, if any
	Author        string
	Approvers     []string
	Created       time.Time
	Updated       time.Time
	Expires       time.Time // the last day it is valid
}

// Document is what is exported: statements by one author, at one time.
type Document struct {
	Author     string
	Issued     time.Time
	Statements []Statement
}

func day(t time.Time) string { return t.UTC().Format(time.DateOnly) }

// notes records who said it and until when: neither format has a field for
// the approvers or the expiry.
func (s Statement) notes() string {
	var b strings.Builder
	fmt.Fprintf(&b, "Requested by %s on %s", s.Author, day(s.Created))
	if s.Status == UnderInvestigation {
		b.WriteString("; waiting for validation")
	} else {
		fmt.Fprintf(&b, ", approved by %s", strings.Join(s.Approvers, " and "))
	}
	fmt.Fprintf(&b, "; valid until %s.", day(s.Expires))
	return b.String()
}

func (s Statement) action() string {
	switch s.Treatment {
	case Mitigate:
		return "Mitigated, and the remaining risk accepted until " + day(s.Expires) + ": " + s.Mitigations
	case UntilFix:
		if s.Fixed != "" {
			return "Risk accepted until a fixed version (" + s.Fixed + ") is adopted, at the latest " + day(s.Expires) + "."
		}
		return "Risk accepted until a fixed version is available, at the latest " + day(s.Expires) + "."
	}
	return "Risk accepted, without further action, until " + day(s.Expires) + "."
}

// Check refuses what neither format could carry.
func (s Statement) Check() error {
	if s.Vuln == "" || s.Product == "" || len(s.Components) == 0 {
		return errors.New("a statement needs a vulnerability, a product and a component")
	}
	switch s.Status {
	case NotAffected:
		if !slices.Contains(Justifications, s.Justification) {
			return fmt.Errorf("not_affected needs a justification, one of %s", strings.Join(Justifications, ", "))
		}
	case Affected, Fixed, UnderInvestigation:
		if s.Justification != "" {
			return fmt.Errorf("only not_affected has a justification, not %s", s.Status)
		}
	default:
		return fmt.Errorf("unknown status %q", s.Status)
	}
	return nil
}

func (s Statement) openVEX() ovex.Statement {
	created, updated := s.Created.UTC(), cmp.Or(s.Updated, s.Created).UTC()
	out := ovex.Statement{Vulnerability: ovex.Vulnerability{Name: ovex.VulnerabilityID(s.Vuln)}, Timestamp: &created, LastUpdated: &updated, Status: ovex.Status(s.Status),
		Products: []ovex.Product{{Component: ovex.Component{ID: s.Product}}}, StatusNotes: s.notes()}
	for _, c := range s.Components {
		out.Products[0].Subcomponents = append(out.Products[0].Subcomponents, ovex.Subcomponent{Component: ovex.Component{ID: c}})
	}
	switch s.Status {
	case NotAffected:
		out.Justification, out.ImpactStatement = ovex.Justification(s.Justification), s.Detail
	case Affected:
		out.ActionStatement, out.ActionStatementTimestamp = s.action(), &updated
		out.StatusNotes = s.Detail + "\n" + out.StatusNotes
	default:
		out.StatusNotes = s.Detail + "\n" + out.StatusNotes
	}
	return out
}

func check(d Document) error {
	if d.Author == "" || d.Issued.IsZero() {
		return errors.New("a document needs an author and a time")
	}
	for _, s := range d.Statements {
		if err := s.Check(); err != nil {
			return fmt.Errorf("%s: %w", s.Vuln, err)
		}
	}
	return nil
}

// id names a document by its content, so that the same statements are the
// same document.
func id(kind string, d Document) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\n%s\n%s\n", kind, d.Author, d.Issued.UTC().Format(time.RFC3339Nano))
	for _, s := range d.Statements {
		fmt.Fprintf(h, "%q %q %q %q %q %q %q %s %s\n", s.Vuln, s.Product, s.Components, s.Status, s.Justification, s.Detail, s.Approvers, day(s.Expires), s.Updated.UTC())
	}
	return uuid.NewSHA1(uuid.NameSpaceURL, []byte(hex.EncodeToString(h.Sum(nil)))).URN()
}

// OpenVEX is the document as OpenVEX 0.2.0, which Trivy and vexctl read.
func OpenVEX(d Document) (ovex.VEX, error) {
	if err := check(d); err != nil {
		return ovex.VEX{}, err
	}
	issued := d.Issued.UTC()
	out := ovex.VEX{Metadata: ovex.Metadata{Context: ovex.ContextLocator(), ID: id("openvex", d), Author: d.Author, Timestamp: &issued, Version: 1, Tooling: "OCI Sync"},
		Statements: []ovex.Statement{}}
	for _, s := range d.Statements {
		st := s.openVEX()
		if err := st.Validate(); err != nil {
			return ovex.VEX{}, fmt.Errorf("%s: %w", s.Vuln, err)
		}
		out.Statements = append(out.Statements, st)
	}
	return out, nil
}

// OpenVEXJSON is the OpenVEX document, serialized.
func OpenVEXJSON(d Document) ([]byte, error) {
	doc, err := OpenVEX(d)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	err = doc.ToJSON(&b)
	return b.Bytes(), err
}

var cdxState = map[string]cdx.ImpactAnalysisState{NotAffected: cdx.IASNotAffected, Affected: cdx.IASExploitable, Fixed: cdx.IASResolved, UnderInvestigation: cdx.IASInTriage}

var cdxResponse = map[string]cdx.ImpactAnalysisResponse{Accept: cdx.IARWillNotFix, Mitigate: cdx.IARWorkaroundAvailable, UntilFix: cdx.IARUpdate}

// CycloneDX is the document as a CycloneDX 1.6 VEX, which Dependency-Track
// imports. Components are referred to by their purl.
func CycloneDX(d Document) ([]byte, error) {
	if err := check(d); err != nil {
		return nil, err
	}
	bom := cdx.NewBOM()
	bom.SerialNumber = id("cyclonedx", d)
	bom.Metadata = &cdx.Metadata{Timestamp: d.Issued.UTC().Format(time.RFC3339),
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{Type: cdx.ComponentTypeApplication, Name: "OCI Sync"}}}}
	var comps []cdx.Component
	var vulns []cdx.Vulnerability
	known := map[string]bool{}
	add := func(t cdx.ComponentType, purl string) {
		if known[purl] {
			return
		}
		known[purl] = true
		name := purl
		if u, err := packageurl.FromString(purl); err == nil {
			name = u.Name
		}
		comps = append(comps, cdx.Component{BOMRef: purl, Type: t, Name: name, PackageURL: purl})
	}
	for _, s := range d.Statements {
		add(cdx.ComponentTypeContainer, s.Product)
		a := &cdx.VulnerabilityAnalysis{State: cdxState[s.Status], Detail: strings.TrimSpace(s.Detail + "\n" + s.notes()),
			FirstIssued: s.Created.UTC().Format(time.RFC3339), LastUpdated: cmp.Or(s.Updated, s.Created).UTC().Format(time.RFC3339)}
		switch s.Status {
		case NotAffected:
			a.Justification = cdxJustification[s.Justification]
		case Affected:
			a.Response = &[]cdx.ImpactAnalysisResponse{cdxResponse[cmp.Or(s.Treatment, Accept)]}
			a.Detail = strings.TrimSpace(s.Detail + "\n" + s.action() + "\n" + s.notes())
		}
		affects := []cdx.Affects{}
		for _, c := range s.Components {
			add(cdx.ComponentTypeLibrary, c)
			affects = append(affects, cdx.Affects{Ref: c})
		}
		vulns = append(vulns, cdx.Vulnerability{ID: s.Vuln, Analysis: a, Affects: &affects,
			Properties: &[]cdx.Property{{Name: "oci-sync:product", Value: s.Product}, {Name: "oci-sync:expires", Value: day(s.Expires)}}})
	}
	bom.Components, bom.Vulnerabilities = &comps, &vulns
	var b bytes.Buffer
	enc := cdx.NewBOMEncoder(&b, cdx.BOMFileFormatJSON)
	enc.SetPretty(true)
	if err := enc.EncodeVersion(bom, cdx.SpecVersion1_6); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// Product names an image of the internal registry as scanners do: by
// repository, so that it covers every digest there. Each statement is about
// one package version, whichever image has it.
func Product(host, destination string) string {
	name := strings.ToLower(destination)
	if i := strings.LastIndex(name, "/"); i >= 0 {
		name = name[i+1:]
	}
	return packageurl.NewPackageURL(packageurl.TypeOCI, "", name, "", packageurl.Qualifiers{{Key: "repository_url", Value: host + "/" + destination}}, "").ToString()
}

var osTypes = []string{"apk", "deb", "rpm", "alpm"}

// name is a package's name as findings have it: OSV's.
func name(u packageurl.PackageURL) string {
	switch {
	case u.Namespace == "":
		return u.Name
	case u.Type == packageurl.TypeMaven:
		return u.Namespace + ":" + u.Name
	}
	return u.Namespace + "/" + u.Name
}

// bare drops qualifiers and subpath: scanners do not write them alike, and a
// statement's qualifiers must all be on what it is matched with.
func bare(u packageurl.PackageURL) string {
	u.Qualifiers, u.Subpath = nil, ""
	return u.ToString()
}

// Components are the purls of the packages a finding is about, from an
// image's inventory. For a distribution, a finding is about a source package,
// so it may be several binary packages. Without a match, it is built from the
// finding alone.
func Components(f scan.Finding, pkgs []scan.Package) []string {
	var out []string
	for _, p := range pkgs {
		u, err := packageurl.FromString(p.PURL)
		if err != nil {
			continue
		}
		if f.Family == "os" {
			if !slices.Contains(osTypes, u.Type) {
				continue
			}
			src, srcVersion := cmp.Or(p.Source, p.Name), cmp.Or(p.SourceVers, p.Version)
			named := src == f.Package || p.Name == f.Package || slices.Contains(f.Binaries, p.Name)
			if !named || p.Version != f.Version && srcVersion != f.Version {
				continue
			}
		} else if u.Type != f.Family || !strings.EqualFold(name(u), f.Package) || u.Version != f.Version {
			continue
		}
		out = append(out, bare(u))
	}
	if len(out) == 0 {
		out = append(out, Fallback(f.Family, f.Package, f.Version))
	}
	slices.Sort(out)
	return slices.Compact(out)
}

// Fallback builds a purl from what a finding says, when the inventory does not
// have the package. A distribution's packages need the distribution, which a
// finding lacks: those become generic.
func Fallback(family, pkg, version string) string {
	if family == "os" || family == "" {
		return packageurl.NewPackageURL(packageurl.TypeGeneric, "", pkg, version, nil, "").ToString()
	}
	ns, n := "", pkg
	sep := "/"
	if family == packageurl.TypeMaven {
		sep = ":"
	}
	if i := strings.LastIndex(pkg, sep); i > 0 {
		ns, n = pkg[:i], pkg[i+1:]
	}
	return packageurl.NewPackageURL(family, ns, n, version, nil, "").ToString()
}

const statementType = "https://in-toto.io/Statement/v1"

type subject struct {
	Name   string            `json:"name"`
	Digest map[string]string `json:"digest"`
}

type statement struct {
	Type          string    `json:"_type"`
	Subject       []subject `json:"subject"`
	PredicateType string    `json:"predicateType"`
	Predicate     *ovex.VEX `json:"predicate"`
}

// InToto wraps the OpenVEX document in an in-toto statement about one image,
// as cosign attest --type openvex does, for signing and attaching.
func InToto(name, sha256Hex string, d Document) ([]byte, error) {
	doc, err := OpenVEX(d)
	if err != nil {
		return nil, err
	}
	return json.Marshal(statement{Type: statementType, Subject: []subject{{name, map[string]string{"sha256": sha256Hex}}}, PredicateType: PredicateType, Predicate: &doc})
}
