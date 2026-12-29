package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/keys/rewrap"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
)

// The symmetric workspace keys (ADR-0053): the MAC keys (keys rotate-mac) and the keys that wrap stored data keys
// (keys rotate-workspace, then the re-wrap job: keys rewrap status, keys rewrap run). All of them run while the
// gateway serves: the keys are in the database, read on every call.

// workspaceFlags are --workspace and --all: one workspace (default: the gateway's own) or every workspace with keys.
type workspaceFlags struct {
	one *string
	all *bool
}

func addWorkspaceFlags(fs *flag.FlagSet) workspaceFlags {
	return workspaceFlags{
		one: fs.String("workspace", "", "the workspace (wsp_…; default: the gateway's own)"),
		all: fs.Bool("all", false, "every workspace that has keys (lists them through kelso_root_key_usage, which briefly locks the key table)"),
	}
}

func (w workspaceFlags) resolve(ctx context.Context, h *host) ([]core.WorkspaceID, error) {
	switch {
	case *w.all && *w.one != "":
		return nil, errors.New("--workspace and --all exclude each other")
	case *w.one != "":
		if ids.Check(ids.PrefixWorkspace, *w.one) != nil {
			return nil, fmt.Errorf("--workspace %q is not a workspace id (wsp_…)", *w.one)
		}
		return []core.WorkspaceID{core.WorkspaceID(*w.one)}, nil
	case !*w.all:
		return []core.WorkspaceID{h.cfg.Workspace}, nil
	}
	usage, err := h.db.RootKeyUsage(ctx)
	if err != nil {
		return nil, fmt.Errorf("list the workspaces: %w", err)
	}
	var out []core.WorkspaceID
	for _, u := range usage {
		if w := core.WorkspaceID(u.Workspace); !slices.Contains(out, w) {
			out = append(out, w)
		}
	}
	return out, nil
}

func purposesFrom(s string, all []keywrap.Purpose, flagName string) ([]keywrap.Purpose, error) {
	if s == "all" {
		return slices.Clone(all), nil
	}
	if p := keywrap.Purpose(s); slices.Contains(all, p) {
		return []keywrap.Purpose{p}, nil
	}
	names := make([]string, 0, len(all))
	for _, p := range all {
		names = append(names, string(p))
	}
	return nil, fmt.Errorf("--%s %q: want %s or all", flagName, s, strings.Join(names, ", "))
}

// cmdKeysRotateMAC rotates the workspace MAC keys (ADR-0053): mac (list cursors, remote sign-in tickets, step-up
// challenges, DPoP nonces, audit keyed hashes) and event-cursor (subscription cursors). The new key is active at
// once; whatever the previous key made keeps checking for the overlap (default 24h, at least 15m). --revoke-previous
// is the incident path: everything the previous keys made stops checking at once (cursors restart their listing,
// tickets and nonces are asked for again).
func cmdKeysRotateMAC(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys rotate-mac", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	purpose := fs.String("purpose", "all", "mac, event-cursor, or all")
	overlapArg := fs.String("overlap", "", "how long what the previous key made keeps checking, e.g. 2h or 1d (default 24h)")
	revoke := fs.Bool("revoke-previous", false, "incident response: stop the previous keys checking now, with no overlap")
	wf := addWorkspaceFlags(fs)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keys rotate-mac [--purpose mac|event-cursor|all] [--overlap D] [--revoke-previous] [--workspace W | --all]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	purposes, err := purposesFrom(*purpose, keys.MACPurposes, "purpose")
	if err != nil {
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
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsps, err := wf.resolve(ctx, h)
	if err != nil {
		return err
	}
	for _, wsp := range wsps {
		for _, p := range purposes {
			r, err := h.km.RotateMAC(ctx, wsp, p, keys.RotateSigningOptions{Overlap: overlap, RevokePrevious: *revoke})
			if errors.Is(err, keys.ErrOverlap) {
				return fmt.Errorf("%s: --overlap %s is shorter than %s, the life of what the key makes plus skew; "+
					"use --revoke-previous to cut it after a compromise", p, overlap, keys.MinOverlap[p])
			}
			if err != nil {
				return fmt.Errorf("%s %s: %w", wsp, p, err)
			}
			if err := auditKeyRotation(ctx, h, wsp, p, r, *revoke, now()); err != nil {
				return fmt.Errorf("%s %s: rotated, but the audit entry failed: %w", wsp, p, err)
			}
			fmt.Fprintf(stdout, "%s ", wsp)
			printRotation(stdout, p, r, *revoke)
		}
	}
	if *revoke {
		fmt.Fprintln(stdout, "list and event cursors, remote sign-in tickets and DPoP nonces made by the revoked keys no longer check:")
		fmt.Fprintln(stdout, "  listings start again, and clients ask for a new nonce or ticket")
	}
	return nil
}

// cmdKeysRotateWorkspace rotates the keys that wrap a workspace's stored data keys (ADR-0053): data (approval inputs,
// withheld values, the broker CA key, the audit pin), event-queue (subscription keys) and file-handle (file handles'
// sealed inputs). The new version wraps every new data key at once; the serving gateway's re-wrap job then moves the
// stored ones onto it and retires the previous versions (keys rewrap status shows how far it is).
func cmdKeysRotateWorkspace(ctx context.Context, args []string, now func() time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys rotate-workspace", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	purpose := fs.String("purpose", "all", "data, event-queue, file-handle, or all")
	wf := addWorkspaceFlags(fs)
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keys rotate-workspace [--purpose data|event-queue|file-handle|all] [--workspace W | --all]")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	purposes, err := purposesFrom(*purpose, keys.KEKPurposes, "purpose")
	if err != nil {
		return err
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsps, err := wf.resolve(ctx, h)
	if err != nil {
		return err
	}
	for _, wsp := range wsps {
		for _, p := range purposes {
			k, err := rewrap.Start(ctx, h.db, h.km, wsp, p, now())
			if err != nil {
				return fmt.Errorf("%s %s: %w", wsp, p, err)
			}
			if err := auditKeyRotation(ctx, h, wsp, p, keys.SigningRotation{New: k, Activated: true}, false, now()); err != nil {
				return fmt.Errorf("%s %s: rotated, but the audit entry failed: %w", wsp, p, err)
			}
			fmt.Fprintf(stdout, "%s %s: new key %s (version %d) active; the previous versions open what they wrapped until the "+
				"re-wrap job has moved it\n", wsp, p, k.ID, k.Version)
		}
	}
	fmt.Fprintln(stdout, "the running gateway re-wraps the stored data keys in its sweep and then retires the previous versions;")
	fmt.Fprintln(stdout, "  follow it with kelso-gateway keys rewrap status (with the gateway stopped: kelso-gateway keys rewrap run)")
	return nil
}

// auditKeyRotation writes key.rotated in the workspace's log, as keys rotate-signing does.
func auditKeyRotation(ctx context.Context, h *host, wsp core.WorkspaceID, p keywrap.Purpose, r keys.SigningRotation, revoke bool, now time.Time) error {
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
	return h.db.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
		return h.alog.Append(ctx, q, core.AuditEntry{Workspace: wsp, Kind: core.AuditAdmin, Event: "key.rotated", Time: now, Fields: f})
	})
}

// cmdKeysRewrap is keys rewrap status (the jobs' progress) and keys rewrap run (run them here, to the end, for a
// gateway that is stopped or a workspace no running gateway serves; it also resumes stuck jobs).
// rewrapUsage lists the keys rewrap subcommands.
const rewrapUsage = `usage: kelso-gateway keys rewrap <command> [flags]

commands:
  status  the re-wrap jobs' progress [--workspace W | --all] [--json]
  run     run the re-wrap jobs here to the end, resuming stuck ones [--workspace W | --all] [--json]
`

func cmdKeysRewrap(ctx context.Context, sub string, args []string, now func() time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys rewrap "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	asJSON := fs.Bool("json", false, "print the jobs as JSON")
	wf := addWorkspaceFlags(fs)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: keys rewrap %s [--workspace W | --all] [--json]\n", sub)
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() > 0 {
		fs.Usage()
		return fmt.Errorf("unexpected argument %q", fs.Arg(0))
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	wsps, err := wf.resolve(ctx, h)
	if err != nil {
		return err
	}
	var out []rewrapStatus
	for _, wsp := range wsps {
		if sub == "run" {
			if n, err := rewrap.Resume(ctx, h.db, wsp, now()); err != nil {
				return err
			} else if n > 0 {
				fmt.Fprintf(stderr, "%s: %d stuck jobs resumed\n", wsp, n)
			}
			r, err := newRewrapRunner(h.db, h.km, h.alog, h.pins, false, nowClock(now), nil)
			if err != nil {
				return err
			}
			if _, err := r.Run(ctx, wsp, 0); err != nil {
				return fmt.Errorf("%s: %w", wsp, err)
			}
		}
		s, err := statusOf(ctx, h, wsp, now())
		if err != nil {
			return fmt.Errorf("%s: %w", wsp, err)
		}
		out = append(out, s...)
	}
	if *asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if out == nil {
			out = []rewrapStatus{}
		}
		return enc.Encode(out)
	}
	if len(out) == 0 {
		fmt.Fprintln(stdout, "no re-wrap jobs")
	}
	for _, s := range out {
		printRewrapStatus(stdout, s)
	}
	return nil
}

// nowClock is a core.Clock over a now function.
type nowClock func() time.Time

func (f nowClock) Now() time.Time { return f() }

// rewrapStatus is one job as keys rewrap status shows it.
type rewrapStatus struct {
	Workspace       string           `json:"workspace"`
	Purpose         string           `json:"purpose"`
	ToVersion       uint32           `json:"to_version"`
	State           string           `json:"state"`
	Moved           int64            `json:"moved"`
	Pass            int              `json:"pass"`
	Left            map[string]int64 `json:"left,omitempty"` // per source, now (live jobs)
	LastError       string           `json:"last_error,omitempty"`
	RetiredVersions []uint32         `json:"retired_versions,omitempty"`
	Runner          string           `json:"runner,omitempty"`
	UpdatedAt       time.Time        `json:"updated_at"`
	RetireAfter     *time.Time       `json:"retire_after,omitempty"`
	RetiredAt       *time.Time       `json:"retired_at,omitempty"`
}

func statusOf(ctx context.Context, h *host, wsp core.WorkspaceID, now time.Time) ([]rewrapStatus, error) {
	jobs, err := rewrap.Jobs(ctx, h.db, wsp)
	if err != nil {
		return nil, err
	}
	var out []rewrapStatus
	for _, j := range jobs {
		s := rewrapStatus{Workspace: string(wsp), Purpose: string(j.Purpose), ToVersion: j.ToVersion, State: j.State, Moved: j.Moved,
			Pass: j.Pass, LastError: j.LastError, RetiredVersions: j.RetiredVersions, Runner: j.Runner, UpdatedAt: j.UpdatedAt,
			RetireAfter: j.RetireAfter, RetiredAt: j.RetiredAt}
		if j.Live() || j.State == rewrap.StateStuck {
			if s.Left, err = rewrap.Left(ctx, h.db, h.km, rewrapSources(), wsp, j.Purpose, now); err != nil {
				return nil, err
			}
		}
		out = append(out, s)
	}
	return out, nil
}

func printRewrapStatus(w io.Writer, s rewrapStatus) {
	fmt.Fprintf(w, "%s %s → v%d: %s, %d moved", s.Workspace, s.Purpose, s.ToVersion, s.State, s.Moved)
	switch s.State {
	case rewrap.StateRetired:
		vs := make([]string, 0, len(s.RetiredVersions))
		for _, v := range s.RetiredVersions {
			vs = append(vs, fmt.Sprintf("v%d", v))
		}
		fmt.Fprintf(w, ", retired %s at %s", strings.Join(vs, " "), s.RetiredAt.UTC().Format(time.RFC3339))
	case rewrap.StateRewrapped:
		if s.RetireAfter != nil {
			fmt.Fprintf(w, ", retires the previous versions after %s", s.RetireAfter.UTC().Format(time.RFC3339))
		}
	}
	fmt.Fprintln(w)
	if len(s.Left) > 0 {
		names := make([]string, 0, len(s.Left))
		for n := range s.Left {
			names = append(names, n)
		}
		slices.Sort(names)
		for _, n := range names {
			fmt.Fprintf(w, "  %s: %d left under older versions\n", n, s.Left[n])
		}
	}
	if s.LastError != "" {
		fmt.Fprintf(w, "  %s\n", s.LastError)
	}
}
