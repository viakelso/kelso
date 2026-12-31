package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/keywrap"
)

// cmdKeysRotateSigning rotates the workspace's signing keys of one purpose, or of all three (ADR-0047):
//
//   - token-sign and grant-sign: a new key becomes active at once and the previous key keeps verifying for the
//     overlap (--overlap, default 1h for tokens and 7d for grants), so nothing in flight fails;
//   - log-sign: a new key is staged; the running gateway's next checkpoint is signed by both keys and then makes it
//     active, which closes the previous key's window in the audit pins.
//
// --revoke-previous is the incident path (docs/security/host-compromise.md): the previous keys stop verifying at once,
// with no overlap. Clients get new access tokens by refreshing; every broker needs a local re-pin of the grant keyset,
// as after any theft of a grant key (06 Gateway keys).
//
// The keys live in the database, so this runs while the gateway serves: it reads its key records on every call. It
// writes one audit entry per purpose (key.rotated).
func cmdKeysRotateSigning(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys rotate-signing", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	purpose := fs.String("purpose", "", "token-sign, grant-sign, log-sign, or all (required)")
	overlapArg := fs.String("overlap", "", "how long the previous key keeps verifying, e.g. 2h or 7d (default: 1h for token-sign, 7d for grant-sign)")
	revoke := fs.Bool("revoke-previous", false, "incident response: stop the previous keys verifying now, with no overlap")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keys rotate-signing --purpose token-sign|grant-sign|log-sign|all [--overlap D] [--revoke-previous]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	purposes, err := signingPurposes(*purpose)
	if err != nil {
		fs.Usage()
		return err
	}
	var overlap time.Duration
	if *overlapArg != "" {
		if *revoke {
			return errors.New("--overlap and --revoke-previous exclude each other: a revoked key has no overlap")
		}
		if overlap, err = parseOverlap(*overlapArg); err != nil {
			return err
		}
		if len(purposes) == 1 && purposes[0] == keywrap.PurposeLogSign {
			return errors.New("--overlap: log-sign has none; the previous log key retires at the checkpoint both keys sign")
		}
		if slices.Contains(purposes, keywrap.PurposeLogSign) {
			fmt.Fprintln(stderr, "note: --overlap applies to token-sign and grant-sign; log-sign has none (the previous log key "+
				"retires at the checkpoint both keys sign)")
		}
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsp := h.cfg.Workspace
	for _, p := range purposes {
		o := keys.RotateSigningOptions{Overlap: overlap, RevokePrevious: *revoke}
		if p == keywrap.PurposeLogSign {
			o.Overlap = 0
		}
		var r keys.SigningRotation
		rotate := func(ctx context.Context) (err error) {
			if r, err = h.km.RotateSigning(ctx, wsp, p, o); err != nil {
				return err
			}
			if err := auditRotation(ctx, h, p, r, *revoke, now()); err != nil {
				return fmt.Errorf("nothing changed, because the audit entry failed: %w", err)
			}
			return nil
		}
		if p == keywrap.PurposeGrantSign {
			err = tunnelhub.GrantKeyChange{Tx: h.db.WithWorkspace, Grant: h.km, Now: now, Revoke: *revoke}.Do(ctx, wsp, rotate)
		} else {
			err = h.db.WithWorkspace(ctx, wsp, func(q *store.Queries) error { return rotate(store.Join(ctx, q)) })
		}
		if errors.Is(err, keys.ErrOverlap) {
			return fmt.Errorf("%s: --overlap %s is shorter than %s, the life of what the key signs plus skew; "+
				"use --revoke-previous to cut it after a compromise", p, overlap, keys.MinOverlap[p])
		}
		if errors.Is(err, keys.ErrNotBegun) {
			return notBegun(ctx, h, p, now())
		}
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		printRotation(stdout, p, r, *revoke)
	}
	if *revoke && slices.Contains(purposes, keywrap.PurposeGrantSign) {
		fmt.Fprintln(stdout, "brokers: the new grant key signs the next keyset and no broker pins it yet, so every broker refuses")
		fmt.Fprintln(stdout, "  grants until it is re-pinned. On each broker host, first kelso-broker trust revoke-key <revoked kid>")
		fmt.Fprintln(stdout, "  for each revoked grant kid, so no keyset can bring one back; then re-pin: kelso-gateway admin join-token")
		fmt.Fprintln(stdout, "  prints a join command; stop the broker and run it on the broker host with --rejoin added (it keeps the")
		fmt.Fprintln(stdout, "  broker's identity and state and pins the new keyset); see docs/security/host-compromise.md")
	}
	return nil
}

// notBegun says when the active key begins, and what the person can do. Which clock is or was wrong isn't known here.
func notBegun(ctx context.Context, h *host, p keywrap.Purpose, now time.Time) error {
	k, err := h.km.Current(ctx, h.cfg.Workspace, p)
	if err != nil {
		return fmt.Errorf("%s: %w", p, err)
	}
	return fmt.Errorf("%s: the active key begins at %s, which is after the present time of this machine (%s), so nothing changed. "+
		"Check the machine's clock first. If it is right, wait until then: the gateway signs with the key before, while it has one. "+
		"As the last way, --revoke-previous replaces the key now, and every broker must join again",
		p, k.NotBefore.UTC().Format(time.RFC3339), now.UTC().Format(time.RFC3339))
}

func signingPurposes(s string) ([]keywrap.Purpose, error) {
	switch s {
	case "all":
		return slices.Clone(keys.SigningPurposes), nil
	case "":
		return nil, errors.New("--purpose is required: token-sign, grant-sign, log-sign or all")
	}
	p := keywrap.Purpose(s)
	if !slices.Contains(keys.SigningPurposes, p) {
		return nil, fmt.Errorf("--purpose %q: want token-sign, grant-sign, log-sign or all (the gateway identity key "+
			"rotates with kelso-gateway identity rotate)", s)
	}
	return []keywrap.Purpose{p}, nil
}

// parseOverlap reads a Go duration (90m, 2h) or a number of days (7d).
func parseOverlap(s string) (time.Duration, error) {
	d, err := parseRetention(s)
	if err != nil || d <= 0 {
		return 0, fmt.Errorf("--overlap %q: want a positive number of days (7d) or a duration (2h)", s)
	}
	return d, nil
}

func printRotation(w io.Writer, p keywrap.Purpose, r keys.SigningRotation, revoked bool) {
	switch {
	case !r.Activated:
		fmt.Fprintf(w, "%s: new key %s (version %d) staged; the gateway's next audit checkpoint is signed by both keys "+
			"and makes it active (the gateway must be running)\n", p, r.New.ID, r.New.Version)
	default:
		fmt.Fprintf(w, "%s: new key %s (version %d) active\n", p, r.New.ID, r.New.Version)
	}
	if r.RetireAfter != nil {
		fmt.Fprintf(w, "%s: the previous key verifies until %s\n", p, r.RetireAfter.UTC().Format(time.RFC3339))
	}
	for _, k := range r.Revoked {
		fmt.Fprintf(w, "%s: revoked %s (version %d)\n", p, k.ID, k.Version)
	}
	if revoked && p == keywrap.PurposeTokenSign {
		fmt.Fprintln(w, "token-sign: access tokens signed by the revoked keys stop verifying within 30 seconds; clients refresh")
	}
}

func auditRotation(ctx context.Context, h *host, p keywrap.Purpose, r keys.SigningRotation, revoke bool, now time.Time) error {
	f := map[string]any{"purpose": string(p), "kid": r.New.ID, "version": r.New.Version, "active": r.Activated,
		"revoke_previous": revoke, "backend": r.New.Ref.Backend, "via": "host"}
	if r.RetireAfter != nil {
		f["previous_until"] = r.RetireAfter.UTC().Format(time.RFC3339)
	}
	var gone []string
	for _, k := range r.Revoked {
		gone = append(gone, k.ID)
	}
	if len(gone) > 0 {
		f["revoked"] = strings.Join(gone, ",")
	}
	return h.db.WithWorkspace(ctx, h.cfg.Workspace, func(q *store.Queries) error {
		return h.alog.Append(ctx, q, core.AuditEntry{Workspace: h.cfg.Workspace, Kind: core.AuditAdmin, Event: "key.rotated",
			Time: now, Fields: f})
	})
}
