// SPDX-License-Identifier: Apache-2.0

package pipeline

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/opencontainers/go-digest"
	ocispec "github.com/opencontainers/image-spec/specs-go/v1"

	"ocisync/internal/audit"
	"ocisync/internal/db"
	"ocisync/internal/db/gen"
	"ocisync/internal/registry"
)

// Backfill signs what was admitted while signing was off, without pulling it
// again (US-C2). Every image still tagged that no key of ours signed is signed
// by its digest: OCI Sync pushed exactly that, after its gates. Every
// attestation issued unsigned is issued again, signed, on the decision as it is
// now. Older signatures and attestations stay. It records its progress, and
// what it did in the audit log.
func (p *Pipeline) Backfill(ctx context.Context, id uuid.UUID) error {
	b, err := p.Store.StartBackfill(ctx, id)
	if db.IsNotFound(err) {
		return nil // finished, or never queued
	} else if err != nil {
		return err
	}
	fail := func(msg string) error { return p.finishBackfill(ctx, b.ID, "failed", msg) }
	key, err := p.Store.ActiveSigningKey(ctx)
	if db.IsNotFound(err) || err == nil && key.ID != b.KeyID {
		return fail("the signing key changed: start the backfill again")
	} else if err != nil {
		return err
	}
	set, err := p.Store.PlatformSettings(ctx)
	if err != nil {
		return err
	}
	if !set.SignImages {
		return fail("signing was turned off")
	}
	k, err := p.keyring(key)
	if err != nil {
		return fail(registry.Reason(err))
	}
	progress := func(signed, attested, failed int32) error {
		return p.Store.BackfillProgress(ctx, gen.BackfillProgressParams{ID: b.ID, Signed: signed, Attested: attested, Failed: failed})
	}

	var failed int
	after := gen.UnsignedDigestsParams{}
	for {
		rows, err := p.Store.UnsignedDigests(ctx, after)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			after.AfterDestination, after.AfterDigest = r.Destination, r.Digest
			err := p.backfillImage(ctx, k, r)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errRotated) {
				return fail("signing was turned off, or the key changed: start the backfill again")
			}
			if err != nil {
				failed++
				slog.ErrorContext(ctx, "not signed", "image", r.Destination+"@"+r.Digest, "reason", registry.Reason(err))
				err = progress(0, 0, 1)
			} else {
				err = progress(1, 0, 0)
			}
			if err != nil {
				return err
			}
		}
	}

	at := gen.UnsignedAttestationsParams{}
	for p.Attest.on() {
		rows, err := p.Store.UnsignedAttestations(ctx, at)
		if err != nil {
			return err
		}
		if len(rows) == 0 {
			break
		}
		for _, r := range rows {
			at.AfterDestination, at.AfterSubject = r.Destination, r.Subject
			_, err := p.reattest(ctx, k, r.Destination, r.Subject)
			if ctx.Err() != nil {
				return ctx.Err()
			}
			if errors.Is(err, errRotated) {
				return fail("signing was turned off, or the key changed: start the backfill again")
			}
			if err != nil {
				failed++
				slog.ErrorContext(ctx, "attestation not signed", "image", r.Destination+"@"+r.Subject, "reason", registry.Reason(err))
				err = progress(0, 0, 1)
			} else {
				err = progress(0, 1, 0)
			}
			if err != nil {
				return err
			}
		}
	}
	if failed > 0 {
		return fail(fmt.Sprintf("%d image(s) or attestation(s) could not be signed: the log says why; start the backfill again", failed))
	}
	return p.finishBackfill(ctx, b.ID, "done", "")
}

// backfillImage signs one image by digest, if it is still in the registry.
func (p *Pipeline) backfillImage(ctx context.Context, k *keyring, r gen.UnsignedDigestsRow) error {
	repo, err := p.Target.Repo(ctx, r.Destination)
	if err != nil {
		return err
	}
	if have, err := repo.Digest(ctx, r.Digest); err != nil {
		return err
	} else if have != r.Digest {
		return nil // gone: Reconcile records that
	}
	return p.Store.InTxRaw(ctx, func(_ pgx.Tx, q *gen.Queries) error {
		if err := q.LockSigningShared(ctx); err != nil {
			return err
		}
		if set, err := q.PlatformSettings(ctx); err != nil || !set.SignImages {
			return errRotated
		}
		if a, err := q.ActiveSigningKey(ctx); err != nil || a.ID != k.key.ID {
			return errRotated
		}
		d := ocispec.Descriptor{MediaType: r.MediaType, Digest: digest.Digest(r.Digest), Size: r.Size}
		id, err := repo.Sign(ctx, d, k.notation, k.chain)
		if err != nil {
			return fmt.Errorf("signing: %w", err)
		}
		return q.SaveSignature(ctx, gen.SaveSignatureParams{Destination: r.Destination, Digest: r.Digest, KeyID: k.key.ID, MediaType: r.MediaType, Size: r.Size, Signature: id})
	})
}

func (p *Pipeline) finishBackfill(ctx context.Context, id uuid.UUID, status, message string) error {
	return audit.Change(audit.System(ctx), p.Store, func(q *gen.Queries) (*audit.Entry, error) {
		b, err := q.FinishBackfill(ctx, gen.FinishBackfillParams{ID: id, Status: status, Message: message})
		if db.IsNotFound(err) {
			return nil, nil
		} else if err != nil {
			return nil, err
		}
		return &audit.Entry{Action: "signing.backfill_" + status, Target: "platform",
			After: audit.State{"total": b.Total, "signed": b.Signed, "attested": b.Attested, "failed": b.Failed, "message": b.Message}}, nil
	})
}
