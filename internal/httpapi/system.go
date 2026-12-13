// SPDX-License-Identifier: Apache-2.0

package httpapi

import (
	"context"
	"net/http"

	"github.com/jackc/pgx/v5"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/httpapi/oas"
	"ocisync/internal/jobs"
)

// GetSystemStatus says which services are on (US-C2). The builder reports its
// switches at every start; the API knows its own.
func (s *server) GetSystemStatus(ctx context.Context, _ oas.GetSystemStatusRequestObject) (oas.GetSystemStatusResponseObject, error) {
	set, err := s.Store.PlatformSettings(ctx)
	if err != nil {
		return nil, err
	}
	mal, err := s.Store.MalwareSettings(ctx)
	if err != nil {
		return nil, err
	}
	_, err = s.Store.ActiveSigningKey(ctx)
	if err != nil && !db.IsNotFound(err) {
		return nil, err
	}
	return oas.GetSystemStatus200JSONResponse{EvaluationMode: !set.SignImages, Signing: set.SignImages, SigningKeyActive: err == nil,
		Email: set.EmailEnabled, Webhooks: set.WebhooksEnabled, Ldap: !s.Auth.Alone(), BuilderStartedAt: set.BuilderStartedAt, MalwareScan: mal.Enabled}, nil
}

func (s *server) toBackfill(ctx context.Context, b gen.SigningBackfill) (oas.SigningBackfill, error) {
	out := oas.SigningBackfill{Id: b.ID, Status: oas.SigningBackfillStatus(b.Status), Total: int(b.Total), Signed: int(b.Signed), Attested: int(b.Attested),
		Failed: int(b.Failed), Message: b.Message, CreatedAt: b.CreatedAt, StartedAt: b.StartedAt, FinishedAt: b.FinishedAt}
	if b.RequestedBy != nil {
		u, err := s.Store.UserByID(ctx, *b.RequestedBy)
		if err != nil && !db.IsNotFound(err) {
			return out, err
		}
		if err == nil {
			out.RequestedBy = &u.Username
		}
	}
	return out, nil
}

func (s *server) GetSigningBackfill(ctx context.Context, _ oas.GetSigningBackfillRequestObject) (oas.GetSigningBackfillResponseObject, error) {
	total, err := s.Store.BackfillTotal(ctx)
	if err != nil {
		return nil, err
	}
	out := oas.GetSigningBackfill200JSONResponse{UnsignedImages: int(total.Images), UnsignedAttestations: int(total.Attestations)}
	b, err := s.Store.LatestBackfill(ctx)
	if db.IsNotFound(err) {
		return out, nil
	} else if err != nil {
		return nil, err
	}
	latest, err := s.toBackfill(ctx, b)
	out.Latest = &latest
	return out, err
}

var (
	errSigningOff = apiError{http.StatusConflict, "signing_off", "signing is off: set OCISYNC_SIGNING_ENABLED=true and a key service in the builder's configuration, and restart it"}
	errNoKey      = apiError{http.StatusConflict, "no_key", "no signing key is active: add one first"}
	errBackfill   = apiError{http.StatusConflict, "running", "a backfill is already queued or running"}
)

// StartSigningBackfill queues the signing of what was admitted while signing
// was off. It holds the signing lock, so that the key it names is the active
// one when it is queued.
func (s *server) StartSigningBackfill(ctx context.Context, _ oas.StartSigningBackfillRequestObject) (oas.StartSigningBackfillResponseObject, error) {
	var b gen.SigningBackfill
	err := audit.ChangeTx(ctx, s.Store, func(tx pgx.Tx, q *gen.Queries) (*audit.Entry, error) {
		if err := q.LockSigning(ctx); err != nil {
			return nil, err
		}
		set, err := q.PlatformSettings(ctx)
		if err != nil {
			return nil, err
		}
		if !set.SignImages {
			return nil, errSigningOff
		}
		key, err := q.ActiveSigningKey(ctx)
		if db.IsNotFound(err) {
			return nil, errNoKey
		} else if err != nil {
			return nil, err
		}
		total, err := q.BackfillTotal(ctx)
		if err != nil {
			return nil, err
		}
		me := principal(ctx).UserID
		if b, err = q.CreateBackfill(ctx, gen.CreateBackfillParams{RequestedBy: &me, KeyID: key.ID, Total: total.Images + total.Attestations}); db.IsConflict(err) {
			return nil, errBackfill
		} else if err != nil {
			return nil, err
		}
		if _, err := s.Jobs.InsertTx(ctx, tx, jobs.Backfill{BackfillID: b.ID}, nil); err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "signing.backfill_requested", Target: "platform",
			After: audit.State{"key": key.Name, "images": total.Images, "attestations": total.Attestations}}, nil
	})
	if err != nil {
		return nil, err
	}
	out, err := s.toBackfill(ctx, b)
	return oas.StartSigningBackfill202JSONResponse(out), err
}
