// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"bytes"
	"context"
	"encoding/csv"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/go-pdf/fpdf"
	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	openapi_types "github.com/oapi-codegen/runtime/types"
	"golang.org/x/image/font/gofont/gobold"
	"golang.org/x/image/font/gofont/goregular"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
	"ocisync/internal/notify"
	"ocisync/internal/pipeline"
	"ocisync/internal/policy"
	"ocisync/internal/registry"
	"ocisync/internal/risk"
	"ocisync/internal/scan"
	"ocisync/internal/vex"
)

const maxBulk = 200

func invalidRisk(err error) error { return unprocessable("invalid_risk", err.Error()) }

func date(t time.Time) openapi_types.Date { return openapi_types.Date{Time: t} }

func fromAssessment(a oas.Assessment) risk.Assessment {
	out := risk.Assessment{Status: vex.Affected, Exposure: string(a.Exposure), Likelihood: a.Likelihood, Impact: a.Impact, Mitigations: strings.TrimSpace(str(a.Mitigations)),
		Treatment: string(a.Treatment), Justification: strings.TrimSpace(a.Justification), Expires: risk.Day(a.ExpiresOn.Time)}
	if a.Status != nil {
		out.Status = string(*a.Status)
	}
	if a.VexJustification != nil {
		out.VEXJustification = string(*a.VexJustification)
	}
	return out
}

func rowAssessment(a gen.RiskAssessment) risk.Assessment {
	return risk.Assessment{Status: a.Status, VEXJustification: a.VexJustification, Exposure: a.Exposure, Likelihood: int(a.Likelihood), Impact: int(a.Impact),
		Mitigations: a.Mitigations, Treatment: a.Treatment, Justification: a.Justification, Expires: a.ExpiresOn}
}

func toAssessment(a risk.Assessment) oas.Assessment {
	status := oas.AssessmentStatus(a.Status)
	out := oas.Assessment{Status: &status, Exposure: oas.AssessmentExposure(a.Exposure), Likelihood: a.Likelihood, Impact: a.Impact, Mitigations: opt(a.Mitigations),
		Treatment: oas.AssessmentTreatment(a.Treatment), Justification: a.Justification, ExpiresOn: date(a.Expires)}
	if a.VEXJustification != "" {
		j := oas.AssessmentVexJustification(a.VEXJustification)
		out.VexJustification = &j
	}
	return out
}

func addAssessment(ctx context.Context, q *gen.Queries, entry uuid.UUID, a risk.Assessment, manager bool) error {
	p := principal(ctx)
	return q.AddAssessment(ctx, gen.AddAssessmentParams{EntryID: entry, AuthorID: p.UserID, Author: p.Username, ByManager: manager, Exposure: a.Exposure,
		Likelihood: int32(a.Likelihood), Impact: int32(a.Impact), Mitigations: a.Mitigations, Treatment: a.Treatment, Justification: a.Justification, ExpiresOn: a.Expires,
		Status: a.Status, VexJustification: a.VEXJustification})
}

// components are the purls of what a finding is about, from the inventories
// of the images that have it.
func components(ctx context.Context, q *gen.Queries, f *risk.Seen) ([]string, error) {
	var pkgs []scan.Package
	done := map[uuid.UUID]bool{}
	for _, pl := range f.Places {
		if done[pl.Image] {
			continue
		}
		done[pl.Image] = true
		raw, err := q.ImageInventory(ctx, pl.Image)
		if err != nil {
			return nil, err
		}
		list, err := pipeline.Packages(raw)
		if err != nil {
			return nil, err
		}
		pkgs = append(pkgs, list...)
	}
	return vex.Components(f.Finding, pkgs), nil
}

// entryComponents are an entry's purls; those made before US-04 have none
// stored, and are built from the finding.
func entryComponents(e gen.RiskEntry) []string {
	if len(e.Components) > 0 {
		return e.Components
	}
	return []string{vex.Fallback(e.Family, e.Package, e.Version)}
}

func decide(ctx context.Context, q *gen.Queries, entry uuid.UUID, action, comment string) error {
	p := principal(ctx)
	// Evaluation mode lets the one account decide on its own requests; the
	// database refuses that for any other decision.
	return q.AddDecision(ctx, gen.AddDecisionParams{EntryID: entry, ActorID: p.UserID, Actor: p.Username, Action: action, Comment: comment, Evaluation: p.Evaluation})
}

func auditEntry(e gen.RiskEntry, a risk.Assessment) audit.State {
	return audit.State{"id": e.ID, "cve": e.Vuln, "image": e.Registry + "/" + e.Repository, "package": e.Package, "version": e.Version, "state": e.State,
		"vexStatus": a.Status, "vexJustification": a.VEXJustification, "likelihood": a.Likelihood, "impact": a.Impact, "exposure": a.Exposure, "treatment": a.Treatment, "expiresOn": a.Expires.Format(time.DateOnly)}
}

func describeEntry(e gen.RiskEntry, a risk.Assessment, p policy.Policy) string {
	return fmt.Sprintf("%s in %s %s\nImage: %s/%s\nResidual risk: %d (%s)\nExpires: %s\nRequested by: %s", e.Vuln, e.Package, e.Version, e.Registry, e.Repository,
		a.Score(), p.Level(a.Score()), a.Expires.Format(time.DateOnly), e.Requester)
}

// --- whitelist

func (s *server) toEntry(r gen.RiskRowsRow, p policy.Policy, today time.Time) oas.RiskEntry {
	e, a := r.RiskEntry, rowAssessment(r.RiskAssessment)
	x := risk.FromRow(e, r.ValidatorIds)
	status := x.Status(today)
	out := oas.RiskEntry{Id: e.ID, ProjectId: e.ProjectID, ProjectSlug: r.Slug, RegistryId: e.RegistryID, Registry: e.Registry, Repository: e.Repository, Vuln: e.Vuln,
		Family: e.Family, Package: e.Package, Version: e.Version, Components: entryComponents(e), Fixed: opt(e.Fixed), Severity: oas.RiskEntrySeverity(scan.Severity(e.Severity).String()), Kev: e.Kev || r.KevNow,
		Status: oas.RiskStatus(status), Assessment: toAssessment(a), Score: a.Score(), Level: oas.RiskLevel(p.Level(a.Score())), ByManager: r.RiskAssessment.ByManager,
		Requester: e.Requester, CreatedAt: e.CreatedAt, Validators: r.Validators, LastComment: r.LastComment, Renews: e.Renews}
	out.NeedsSecond = status == risk.PendingSecond || status == risk.Validated && len(x.Validators) < 2 && risk.NeedsSecond(p, r.KevNow, x.Severity)
	return out
}

func (s *server) rows(ctx context.Context, q *gen.Queries, project uuid.UUID) ([]gen.RiskRowsRow, error) {
	return q.RiskRows(ctx, gen.RiskRowsParams{Projects: []uuid.UUID{project}, AllStates: true})
}

func (s *server) ListRisks(ctx context.Context, r oas.ListRisksRequestObject) (oas.ListRisksResponseObject, error) {
	rows, err := s.rows(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	p, err := pipeline.Policy(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	out := oas.ListRisks200JSONResponse{Entries: []oas.RiskEntry{}}
	for _, row := range rows {
		e := s.toEntry(row, p, now)
		out.Entries = append(out.Entries, e)
		switch e.Status {
		case risk.Pending, risk.PendingSecond:
			out.Counters.Pending++
		case risk.Validated:
			out.Counters.Validated++
			if row.RiskEntry.ExpiresOn.Before(risk.Day(now).AddDate(0, 0, 31)) {
				out.Counters.Expiring++
			}
		case risk.Expired, risk.Rejected:
			out.Counters.ExpiredOrRejected++
		}
	}
	return out, nil
}

func (s *server) GetRisk(ctx context.Context, r oas.GetRiskRequestObject) (oas.GetRiskResponseObject, error) {
	if _, err := s.Store.ProjectRiskEntry(ctx, gen.ProjectRiskEntryParams{ID: r.RiskId, ProjectID: r.ProjectId}); err != nil {
		return nil, err
	}
	rows, err := s.rows(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	p, err := pipeline.Policy(ctx, s.Store.Queries, r.ProjectId)
	if err != nil {
		return nil, err
	}
	out := oas.GetRisk200JSONResponse{Assessments: []oas.AssessmentVersion{}, Decisions: []oas.RiskDecision{}}
	for _, row := range rows {
		if row.RiskEntry.ID == r.RiskId {
			out.Entry = s.toEntry(row, p, time.Now())
		}
	}
	versions, err := s.Store.Assessments(ctx, r.RiskId)
	if err != nil {
		return nil, err
	}
	for _, v := range versions {
		a := rowAssessment(v)
		out.Assessments = append(out.Assessments, oas.AssessmentVersion{Version: v.Version, Author: v.Author, ByManager: v.ByManager, Assessment: toAssessment(a),
			Score: a.Score(), Level: oas.RiskLevel(p.Level(a.Score())), CreatedAt: v.CreatedAt})
	}
	decisions, err := s.Store.Decisions(ctx, r.RiskId)
	if err != nil {
		return nil, err
	}
	for _, d := range decisions {
		out.Decisions = append(out.Decisions, oas.RiskDecision{Actor: d.Actor, Action: oas.RiskDecisionAction(d.Action), Comment: d.Comment, CreatedAt: d.CreatedAt})
	}
	return out, nil
}

// --- inbox

func (s *server) GetRiskInbox(ctx context.Context, r oas.GetRiskInboxRequestObject) (oas.GetRiskInboxResponseObject, error) {
	q := s.Store.Queries
	seen, _, err := risk.Current(ctx, q, r.ProjectId, "")
	if err != nil {
		return nil, err
	}
	rows, err := s.rows(ctx, q, r.ProjectId)
	if err != nil {
		return nil, err
	}
	p, err := pipeline.Policy(ctx, q, r.ProjectId)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	standings := risk.Standings(rows, now)
	var list []*risk.Seen
	status := map[risk.Key]string{}
	for k, f := range seen {
		st, known := standings[k]
		if why := risk.InboxStatus(f, st, known, p, now); why != "" {
			status[k] = why
			list = append(list, f)
		}
	}
	risk.SortSeen(list)
	out := oas.GetRiskInbox200JSONResponse{}
	for _, f := range list {
		i := oas.InboxItem{RegistryId: f.Registry, Registry: f.Alias, Repository: f.Repository, Vuln: f.Vuln, Family: f.Family, Package: f.Package, Version: f.Version,
			Severity: oas.InboxItemSeverity(f.Finding.Severity.String()), Rated: f.Finding.Rated, Kev: f.Finding.KEV, Fixed: opt(f.Finding.Fixed), Title: opt(f.Finding.Title),
			Sources: f.Finding.Sources, Why: oas.InboxItemWhy(status[f.Key]), Places: []oas.Place{}}
		if f.Finding.EPSS > 0 {
			i.Epss = &f.Finding.EPSS
		}
		for _, pl := range f.Places {
			i.Places = append(i.Places, oas.Place{Tag: pl.Tag, Platform: pl.Platform, ImageId: pl.Image})
		}
		// Start from what was said before, else from what the scan suggests.
		a := risk.Suggest(f.Finding)
		if st, ok := standings[f.Key]; ok && i.Why != risk.New {
			a = rowAssessment(st.Row.RiskAssessment)
			id := st.Row.RiskEntry.ID
			i.EntryId = &id
			if f.Finding.KEV {
				a.Likelihood = max(a.Likelihood, 4)
			}
		}
		months := p.MaxMonths(p.Level(a.Score()))
		if months == 0 {
			months = p.MaxMonthsHigh
		}
		a.Expires = risk.AddMonths(risk.Day(now), min(months, 3))
		i.Suggested = toAssessment(a)
		out = append(out, i)
	}
	return out, nil
}

// --- requests

// A request needs a person behind it: the requester can never validate.
var errLocalRequester = apiError{http.StatusForbidden, "local_account", "the break-glass account cannot request risks; sign in with your own account"}

var errOpen = apiError{http.StatusConflict, "already_open", "this risk is already waiting for a decision"}

// submit files a request. It is a renewal when a valid entry exists.
func (s *server) submit(ctx context.Context, project uuid.UUID, k risk.Key, a risk.Assessment) (uuid.UUID, error) {
	var id uuid.UUID
	if principal(ctx).Local {
		return id, errLocalRequester
	}
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		pr, err := lockActive(ctx, q, project)
		if err != nil {
			return nil, err
		}
		p, err := pipeline.Policy(ctx, q, project)
		if err != nil {
			return nil, err
		}
		seen, _, err := risk.Current(ctx, q, project, k.Repository)
		if err != nil {
			return nil, err
		}
		f, ok := seen[k]
		if !ok {
			return nil, unprocessable("no_finding", risk.ErrNotFound.Error())
		}
		now := time.Now()
		if err := a.Check(p, now); err != nil {
			return nil, invalidRisk(err)
		}
		closed, err := q.CloseExpiredPending(ctx, gen.CloseExpiredPendingParams{ProjectID: project, RegistryID: k.Registry, Repository: k.Repository,
			Vuln: k.Vuln, Family: k.Family, Package: k.Package, Version: k.Version, Today: risk.Day(now)})
		if err != nil {
			return nil, err
		}
		for _, c := range closed {
			if err := decide(ctx, q, c, "withdrawn", "nobody decided before it expired"); err != nil {
				return nil, err
			}
		}
		rows, err := s.rows(ctx, q, project)
		if err != nil {
			return nil, err
		}
		comps, err := components(ctx, q, f)
		if err != nil {
			return nil, err
		}
		in := gen.CreateRiskEntryParams{ProjectID: project, RegistryID: k.Registry, Registry: f.Alias, Repository: k.Repository, Vuln: k.Vuln, Family: k.Family,
			Package: k.Package, Version: k.Version, Fixed: f.Finding.Fixed, Severity: int32(f.Finding.Severity), Kev: f.Finding.KEV, ExpiresOn: a.Expires,
			RequestedBy: principal(ctx).UserID, Requester: principal(ctx).Username, Components: comps}
		for _, row := range rows {
			if risk.KeyOf(row.RiskEntry) == k && row.RiskEntry.State == risk.Validated {
				in.Renews = &row.RiskEntry.ID
			}
		}
		e, err := q.CreateRiskEntry(ctx, in)
		if db.IsConflict(err) {
			return nil, errOpen
		} else if err != nil {
			return nil, err
		}
		id = e.ID
		if err := addAssessment(ctx, q, id, a, false); err != nil {
			return nil, err
		}
		if err := decide(ctx, q, id, "submitted", a.Justification); err != nil {
			return nil, err
		}
		if err := jobs.Post(ctx, s.Jobs, tx, q, pr, notify.RiskSubmitted, e.Vuln+" waits for validation", describeEntry(e, a, p)); err != nil {
			return nil, err
		}
		return &audit.Entry{Project: &project, Action: "risk.submitted", Target: e.Vuln, After: auditEntry(e, a)}, nil
	})
	return id, err
}

func (s *server) SubmitRisk(ctx context.Context, r oas.SubmitRiskRequestObject) (oas.SubmitRiskResponseObject, error) {
	b := r.Body
	id, err := s.submit(ctx, r.ProjectId, risk.Key{Registry: b.RegistryId, Repository: b.Repository, Vuln: b.Vuln, Family: b.Family, Package: b.Package, Version: b.Version}, fromAssessment(b.Assessment))
	if err != nil {
		return nil, err
	}
	return oas.SubmitRisk201JSONResponse{RiskId: id}, nil
}

func (s *server) RenewRisk(ctx context.Context, r oas.RenewRiskRequestObject) (oas.RenewRiskResponseObject, error) {
	e, err := s.Store.ProjectRiskEntry(ctx, gen.ProjectRiskEntryParams{ID: r.RiskId, ProjectID: r.ProjectId})
	if err != nil {
		return nil, err
	}
	id, err := s.submit(ctx, r.ProjectId, risk.KeyOf(e), fromAssessment(*r.Body))
	if err != nil {
		return nil, err
	}
	return oas.RenewRisk201JSONResponse{RiskId: id}, nil
}

func (s *server) WithdrawRisk(ctx context.Context, r oas.WithdrawRiskRequestObject) (oas.WithdrawRiskResponseObject, error) {
	err := audit.Change(ctx, s.Store, func(q *gen.Queries) (*audit.Entry, error) {
		if _, err := lockActive(ctx, q, r.ProjectId); err != nil {
			return nil, err
		}
		e, err := q.LockRiskEntry(ctx, r.RiskId)
		if err != nil {
			return nil, err
		}
		p := principal(ctx)
		switch {
		case e.ProjectID != r.ProjectId:
			return nil, errNotFound
		case e.RequestedBy != p.UserID && !p.Owns(r.ProjectId):
			return nil, errForbidden
		case e.State != risk.Pending && e.State != risk.PendingSecond:
			return nil, apiError{http.StatusConflict, "decided", risk.ErrDecided.Error()}
		}
		a, err := q.LatestAssessment(ctx, e.ID)
		if err != nil {
			return nil, err
		}
		before := auditEntry(e, rowAssessment(a))
		if err := q.SetRiskState(ctx, gen.SetRiskStateParams{ID: e.ID, State: risk.Withdrawn, ExpiresOn: e.ExpiresOn}); err != nil {
			return nil, err
		}
		return &audit.Entry{Project: &r.ProjectId, Action: "risk.withdrawn", Target: e.Vuln, Before: before}, decide(ctx, q, e.ID, "withdrawn", "")
	})
	if err != nil {
		return nil, err
	}
	return oas.WithdrawRisk204Response{}, nil
}

// --- decisions

// decideRisk applies one risk manager's decision. Every entry is its own
// transaction and keeps its own record, in bulk too.
func (s *server) decideRisk(ctx context.Context, project, id uuid.UUID, validate bool, comment string, likelihood, impact *int) error {
	comment = strings.TrimSpace(comment)
	if comment == "" {
		return unprocessable("comment_required", "a decision needs a comment")
	}
	return audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		pr, err := lockActive(ctx, q, project)
		if err != nil {
			return nil, err
		}
		row, err := q.LockRiskEntry(ctx, id)
		if err != nil {
			return nil, err
		}
		if row.ProjectID != project {
			return nil, errNotFound
		}
		validators, err := q.Validators(ctx, id)
		if err != nil {
			return nil, err
		}
		latest, err := q.LatestAssessment(ctx, id)
		if err != nil {
			return nil, err
		}
		p, err := pipeline.Policy(ctx, q, project)
		if err != nil {
			return nil, err
		}
		me, now := principal(ctx).UserID, time.Now()
		e, a := risk.FromRow(row, validators), rowAssessment(latest)
		before := auditEntry(row, a)
		// Without a directory, the one account decides alone; the record says so.
		alone := principal(ctx).Evaluation
		after := func() audit.State {
			st := auditEntry(row, a)
			if alone {
				st["evaluationMode"] = true
			}
			return st
		}

		conflict := func(err error) error {
			switch {
			case errors.Is(err, risk.ErrOwn):
				return apiError{http.StatusForbidden, "own_request", err.Error()}
			case errors.Is(err, risk.ErrNoChange):
				return unprocessable("no_adjustment", err.Error())
			}
			return apiError{http.StatusConflict, "decided", err.Error()}
		}
		if !validate {
			if err := e.Reject(me); err != nil && !(alone && errors.Is(err, risk.ErrOwn)) {
				return nil, conflict(err)
			}
			if err := q.SetRiskState(ctx, gen.SetRiskStateParams{ID: id, State: risk.Rejected, ExpiresOn: row.ExpiresOn}); err != nil {
				return nil, err
			}
			if err := decide(ctx, q, id, "rejected", comment); err != nil {
				return nil, err
			}
			if err := jobs.Post(ctx, s.Jobs, tx, q, pr, notify.RiskRejected, row.Vuln+" was rejected", describeEntry(row, a, p)+"\nComment: "+comment); err != nil {
				return nil, err
			}
			// Rejecting a validated entry revokes it: what it let through is attested again.
			if _, err := s.Jobs.InsertTx(ctx, tx, jobs.Reattest{}, nil); err != nil {
				return nil, err
			}
			row.State = risk.Rejected
			return &audit.Entry{Project: &project, Action: "risk.rejected", Target: row.Vuln, Before: before, After: after()}, nil
		}

		adjusted := false
		if likelihood != nil && *likelihood != a.Likelihood {
			a.Likelihood, adjusted = *likelihood, true
		}
		if impact != nil && *impact != a.Impact {
			a.Impact, adjusted = *impact, true
		}
		// The CVE may have become known exploited since it was submitted.
		kev, err := s.kevNow(ctx, q, row.Vuln)
		if err != nil {
			return nil, err
		}
		var next string
		if alone {
			next, err = e.ValidateAlone(now)
		} else {
			next, err = e.Validate(me, adjusted, risk.NeedsSecond(p, kev || row.Kev, scan.Severity(row.Severity)), now)
		}
		if err != nil {
			return nil, conflict(err)
		}
		// The policy may have been tightened since, and the adjustment may have
		// raised the risk.
		if err := a.CheckLimits(p, now); err != nil {
			return nil, invalidRisk(err)
		}
		if adjusted {
			if err := addAssessment(ctx, q, id, a, true); err != nil {
				return nil, err
			}
		}
		if err := decide(ctx, q, id, "validated", comment); err != nil {
			return nil, err
		}
		if next == risk.Validated {
			gone, err := q.SupersedeRisk(ctx, id)
			if err != nil {
				return nil, err
			}
			for _, g := range gone {
				if err := decide(ctx, q, g, "superseded", "renewed"); err != nil {
					return nil, err
				}
			}
		}
		if err := q.SetRiskState(ctx, gen.SetRiskStateParams{ID: id, State: next, ExpiresOn: a.Expires}); err != nil {
			return nil, err
		}
		row.State = next
		if next == risk.Validated {
			if err := jobs.Post(ctx, s.Jobs, tx, q, pr, notify.RiskValidated, row.Vuln+" was validated", describeEntry(row, a, p)+"\nComment: "+comment); err != nil {
				return nil, err
			}
			if err := s.requeue(ctx, tx, q, project, row.RegistryID, row.Repository, p, now); err != nil {
				return nil, err
			}
			// A renewal changes what the attestations of pushed images rely on.
			if _, err := s.Jobs.InsertTx(ctx, tx, jobs.Reattest{}, nil); err != nil {
				return nil, err
			}
		}
		return &audit.Entry{Project: &project, Action: "risk.validated", Target: row.Vuln, Before: before, After: after()}, nil
	})
}

func (s *server) kevNow(ctx context.Context, q *gen.Queries, vuln string) (bool, error) {
	rows, err := q.Enrichment(ctx, []string{vuln})
	return len(rows) == 1 && rows[0].Kev, err
}

// requeue runs the rules whose images the last decision unblocked.
func (s *server) requeue(ctx context.Context, tx pgx.Tx, q *gen.Queries, project, registry uuid.UUID, repository string, p policy.Policy, now time.Time) error {
	_, tags, err := risk.Current(ctx, q, project, repository)
	if err != nil {
		return err
	}
	rows, err := s.rows(ctx, q, project)
	if err != nil {
		return err
	}
	standings := risk.Standings(rows, now)
	if !slices.ContainsFunc(tags, func(t *risk.Tag) bool { return t.Registry == registry && risk.Unblocked(t, standings, p, now) }) {
		return nil
	}
	list, err := q.BlockedRules(ctx, gen.BlockedRulesParams{ProjectID: project, RegistryID: registry, Repository: repository})
	if err != nil {
		return err
	}
	for _, r := range list {
		_, err := jobs.Enqueue(ctx, s.Jobs, tx, q, r, "risk", principal(ctx).Username)
		if errors.Is(err, jobs.ErrAlreadyRunning) {
			// That run may have passed this image already. Run again soon.
			soon := now.Add(2 * time.Minute)
			err = q.SetNextRun(ctx, gen.SetNextRunParams{ID: r.ID, NextRunAt: &soon})
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func (s *server) DecideRisk(ctx context.Context, r oas.DecideRiskRequestObject) (oas.DecideRiskResponseObject, error) {
	if err := s.decideRisk(ctx, r.ProjectId, r.RiskId, r.Body.Action == "validate", r.Body.Comment, r.Body.Likelihood, r.Body.Impact); err != nil {
		return nil, err
	}
	return oas.DecideRisk204Response{}, nil
}

func (s *server) ListMyDecisions(ctx context.Context, _ oas.ListMyDecisionsRequestObject) (oas.ListMyDecisionsResponseObject, error) {
	me := principal(ctx)
	out := oas.ListMyDecisions200JSONResponse{}
	now := time.Now()
	for project := range me.RiskManager {
		rows, err := s.Store.RiskRows(ctx, gen.RiskRowsParams{Projects: []uuid.UUID{project}})
		if err != nil {
			return nil, err
		}
		p, err := pipeline.Policy(ctx, s.Store.Queries, project)
		if err != nil {
			return nil, err
		}
		for _, row := range rows {
			e := s.toEntry(row, p, now)
			if me.Evaluation { // one validation is enough, its own requests included
				if e.Status == risk.Pending || e.Status == risk.PendingSecond {
					out = append(out, e)
				}
				continue
			}
			open := e.Status == risk.Pending || e.Status == risk.PendingSecond || e.NeedsSecond
			if open && row.RiskEntry.RequestedBy != me.UserID && !slices.Contains(row.ValidatorIds, me.UserID) {
				out = append(out, e)
			}
		}
	}
	slices.SortFunc(out, func(a, b oas.RiskEntry) int { return a.CreatedAt.Compare(b.CreatedAt) })
	return out, nil
}

func (s *server) BulkValidate(ctx context.Context, r oas.BulkValidateRequestObject) (oas.BulkValidateResponseObject, error) {
	if len(r.Body.Entries) > maxBulk {
		return nil, unprocessable("too_many", fmt.Sprintf("at most %d at once", maxBulk))
	}
	me := principal(ctx)
	out := oas.BulkValidate200JSONResponse{}
	for _, id := range r.Body.Entries {
		res := oas.BulkResult{RiskId: id, Ok: true}
		e, err := s.Store.RiskEntry(ctx, id)
		if err == nil && !me.RiskManager[e.ProjectID] || db.IsNotFound(err) {
			err = errForbidden
		}
		if err == nil {
			err = s.decideRisk(ctx, e.ProjectID, id, true, r.Body.Comment, nil, nil)
		}
		if err != nil {
			a := classify(err)
			if a.status == http.StatusInternalServerError {
				return nil, err
			}
			res.Ok, res.Message = false, &a.message
		}
		out = append(out, res)
	}
	return out, nil
}

// --- register

func (s *server) register(ctx context.Context, project uuid.UUID) (gen.Project, []oas.RiskEntry, error) {
	pr, err := s.Store.ProjectByID(ctx, project)
	if err != nil {
		return pr, nil, err
	}
	rows, err := s.rows(ctx, s.Store.Queries, project)
	if err != nil {
		return pr, nil, err
	}
	p, err := pipeline.Policy(ctx, s.Store.Queries, project)
	if err != nil {
		return pr, nil, err
	}
	var out []oas.RiskEntry
	for _, row := range rows {
		out = append(out, s.toEntry(row, p, time.Now()))
	}
	return pr, out, nil
}

func yes(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func (s *server) ExportRegisterCSV(ctx context.Context, r oas.ExportRegisterCSVRequestObject) (oas.ExportRegisterCSVResponseObject, error) {
	_, list, err := s.register(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	var b bytes.Buffer
	w := csv.NewWriter(&b)
	_ = w.Write([]string{"cve", "registry", "repository", "ecosystem", "package", "version", "components", "fixed", "severity", "kev", "status", "vex_status", "vex_justification",
		"exposure", "likelihood", "impact", "score", "level", "adjusted_by_manager", "treatment", "mitigations", "justification", "expires", "requester", "requested_at", "validators", "last_comment"})
	for _, e := range list {
		a := e.Assessment
		vs, vj := "", ""
		if a.Status != nil {
			vs = string(*a.Status)
		}
		if a.VexJustification != nil {
			vj = string(*a.VexJustification)
		}
		rec := []string{e.Vuln, e.Registry, e.Repository, e.Family, e.Package, e.Version, strings.Join(e.Components, " "), str(e.Fixed), string(e.Severity), yes(e.Kev),
			string(e.Status), vs, vj, string(a.Exposure),
			strconv.Itoa(a.Likelihood), strconv.Itoa(a.Impact), strconv.Itoa(e.Score), string(e.Level), yes(e.ByManager), string(a.Treatment), str(a.Mitigations), a.Justification,
			a.ExpiresOn.Format(time.DateOnly), e.Requester, e.CreatedAt.UTC().Format(time.RFC3339), strings.Join(e.Validators, ", "), e.LastComment}
		for i := range rec {
			rec[i] = csvSafe(rec[i])
		}
		_ = w.Write(rec)
	}
	w.Flush()
	return oas.ExportRegisterCSV200TextcsvResponse{Body: &b, ContentLength: int64(b.Len())}, w.Error()
}

func (s *server) ExportRegisterPDF(ctx context.Context, r oas.ExportRegisterPDFRequestObject) (oas.ExportRegisterPDFResponseObject, error) {
	pr, list, err := s.register(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	b, err := registerPDF(pr.DisplayName, list, time.Now())
	if err != nil {
		return nil, err
	}
	return oas.ExportRegisterPDF200ApplicationpdfResponse{Body: bytes.NewReader(b), ContentLength: int64(len(b))}, nil
}

func registerPDF(project string, list []oas.RiskEntry, now time.Time) ([]byte, error) {
	f := fpdf.New("L", "mm", "A4", "")
	f.AddUTF8FontFromBytes("go", "", goregular.TTF)
	f.AddUTF8FontFromBytes("go", "B", gobold.TTF)
	f.SetTitle("Risk register", true)
	cols := []struct {
		name  string
		width float64
	}{{"CVE", 34}, {"Image", 46}, {"Package", 42}, {"Severity", 16}, {"Status", 22}, {"Risk", 22}, {"Expires", 20}, {"Requester", 24}, {"Validated by", 30}, {"Justification", 21}}
	f.SetHeaderFunc(func() {
		f.SetFont("go", "B", 8)
		f.CellFormat(0, 6, "Risk register: "+project+"  ("+now.UTC().Format("2006-01-02 15:04")+" UTC)", "", 1, "L", false, 0, "")
		for _, c := range cols {
			f.CellFormat(c.width, 5, c.name, "B", 0, "L", false, 0, "")
		}
		f.Ln(6)
		f.SetFont("go", "", 6.5)
	})
	f.SetFooterFunc(func() {
		f.SetY(-10)
		f.CellFormat(0, 5, fmt.Sprintf("Page %d", f.PageNo()), "", 0, "R", false, 0, "")
	})
	f.AddPage()
	for _, e := range list {
		cells := []string{e.Vuln, e.Registry + "/" + e.Repository, e.Package + " " + e.Version, string(e.Severity), string(e.Status),
			fmt.Sprintf("%s (%d×%d)", e.Level, e.Assessment.Likelihood, e.Assessment.Impact), e.Assessment.ExpiresOn.Format(time.DateOnly), e.Requester,
			strings.Join(e.Validators, ", "), e.Assessment.Justification}
		for i, c := range cols {
			f.CellFormat(c.width, 4.5, fit(f, cells[i], c.width-1), "", 0, "L", false, 0, "")
		}
		f.Ln(4.5)
	}
	if len(list) == 0 {
		f.CellFormat(0, 6, "No entries.", "", 1, "L", false, 0, "")
	}
	var b bytes.Buffer
	err := f.Output(&b)
	return b.Bytes(), err
}

// fit shortens text to a cell, and drops what the font or the format cannot hold.
func fit(f *fpdf.Fpdf, s string, width float64) string {
	r := []rune(strings.Map(func(c rune) rune {
		if c < ' ' || c > 0xffff {
			return ' '
		}
		return c
	}, s))
	if len(r) > 200 {
		r = r[:200]
	}
	if f.GetStringWidth(string(r)) <= width {
		return string(r)
	}
	for len(r) > 0 && f.GetStringWidth(string(r)+"…") > width {
		r = r[:len(r)-1]
	}
	return string(r) + "…"
}

// --- VEX (US-04)

// vexDocument is sent as the format's encoder wrote it.
type vexDocument struct {
	body              []byte
	contentType, name string
}

func (d vexDocument) VisitExportVEXResponse(w http.ResponseWriter) error {
	w.Header().Set("Content-Type", d.contentType)
	w.Header().Set("Content-Disposition", `attachment; filename="`+d.name+`"`)
	w.Header().Set("Content-Length", strconv.Itoa(len(d.body)))
	w.WriteHeader(http.StatusOK)
	_, err := w.Write(d.body)
	return err
}

// vexStatement is what an entry says. An open request says nothing yet: it is
// under investigation.
func (s *server) vexStatement(slug string, r gen.VEXStatementsRow) vex.Statement {
	out := vex.Statement{Vuln: r.Vuln, Product: vex.Product(s.RegistryHost, registry.Destination(slug, r.Alias, r.Url, r.Repository)),
		Components: entryComponents(gen.RiskEntry{Components: r.Components, Family: r.Family, Package: r.Package, Version: r.Version}),
		Status:     r.Status, Justification: r.VexJustification, Detail: r.Justification, Treatment: r.Treatment, Mitigations: r.Mitigations, Fixed: r.Fixed,
		Author: r.Requester, Approvers: r.Approvers, Created: r.CreatedAt, Expires: r.ExpiresOn}
	if r.DecidedAt != nil {
		out.Updated = *r.DecidedAt
	}
	if r.State != risk.Validated {
		out.Status, out.Justification = vex.UnderInvestigation, ""
	}
	return out
}

func (s *server) ExportVEX(ctx context.Context, r oas.ExportVEXRequestObject) (oas.ExportVEXResponseObject, error) {
	format := "openvex"
	if r.Params.Format != nil {
		format = *r.Params.Format
	}
	if format != "openvex" && format != "cyclonedx" {
		return nil, unprocessable("invalid_format", "the format is openvex or cyclonedx")
	}
	pr, err := s.Store.ProjectByID(ctx, r.ProjectId)
	if err != nil {
		return nil, err
	}
	now := time.Now()
	rows, err := s.Store.VEXStatements(ctx, gen.VEXStatementsParams{ProjectID: r.ProjectId, Today: risk.Day(now)})
	if err != nil {
		return nil, err
	}
	doc := vex.Document{Author: "OCI Sync, project " + pr.Slug, Issued: now}
	for _, row := range rows {
		doc.Statements = append(doc.Statements, s.vexStatement(pr.Slug, row))
	}
	if format == "cyclonedx" {
		b, err := vex.CycloneDX(doc)
		return vexDocument{b, "application/vnd.cyclonedx+json", pr.Slug + ".vex.cdx.json"}, err
	}
	b, err := vex.OpenVEXJSON(doc)
	return vexDocument{b, "application/json", pr.Slug + ".openvex.json"}, err
}
