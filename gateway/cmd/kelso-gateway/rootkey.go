package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// checkKeyModel refuses a state directory set up before ADR-0046: its keyring has no root key, or still holds the
// workspace's own keys, which this release keeps in the database. Such a gateway would start and then fail on every
// key, and running init or keys rotate-root on it would only add a root key that wraps nothing. kelso is pre-release,
// so there is no migration: wipe and redeploy.
func checkKeyModel(ctx context.Context, kr *localfile.Keyring, dir string, wsp core.WorkspaceID) error {
	stale := false
	for _, p := range keys.Purposes {
		if len(kr.Versions(keywrap.WorkspaceID(wsp), p)) > 0 {
			stale = true
		}
	}
	_, err := rootkey.FromKeyring(kr).Current(ctx)
	switch {
	case stale || errors.Is(err, rootkey.ErrNotFound):
		return fmt.Errorf("the state directory %s was set up by an older release: its keyring holds the workspace's keys "+
			"and no root key, and this release keeps workspace keys in the database, wrapped by a root key (ADR-0046). "+
			"There is no upgrade path before the first release: wipe and redeploy (remove the state directory and drop "+
			"the database, then run kelso-gateway init)", dir)
	case err != nil:
		return fmt.Errorf("root key: %w", err)
	}
	return nil
}

// ensureRoot makes the keyring's root key when it has none (ADR-0046): the key that wraps every workspace key the
// database keeps. Made once, at init; rotated only by keys rotate-root.
func ensureRoot(ctx context.Context, kr keywrap.KeyWrapper) error {
	r := rootkey.FromKeyring(kr)
	_, err := r.Current(ctx)
	if errors.Is(err, rootkey.ErrNotFound) {
		_, err = r.Rotate(ctx)
	}
	if err != nil {
		return fmt.Errorf("root key: %w", err)
	}
	return nil
}

// cmdKeysRotateRoot rotates the root key and rewraps every workspace's stored keys under the new version (ADR-0046
// Rotation): each workspace that has keys in the database, not only the one this host bootstrapped. Nothing a
// workspace key protects changes: DEKs, tokens, grants and checkpoints keep verifying. The old root version stays in
// the keyring, unused once every key moved; keys prune-root retires it once no backup needs it either.
//
// It is safe to interrupt and to run again: the rotation is written to the keyring before any key moves, each key
// moves by a compare-and-set on the root version that wrapped it, and a workspace that fails doesn't stop the others.
// --rewrap-only finishes an interrupted run without rotating again; a plain second run rotates again and moves every
// key, from either older version, to the newest.
//
// Run it with the gateway stopped: a running gateway holds the keyring it read at start, without the new root
// version, so it can't open the keys rewrapped under it until it restarts. The keyring's writer lock keeps a second
// rotate-root, a prune-root or an identity rotate from writing the keyring at the same time.
func cmdKeysRotateRoot(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys rotate-root", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	rewrapOnly := fs.Bool("rewrap-only", false, "don't rotate: move keys still under an older root version (after an interrupted run)")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keys rotate-root [--rewrap-only], with the gateway stopped")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	h, err := openHostLocked(ctx, *dir, stderr)
	if err != nil {
		return err
	}
	defer h.close()
	root := rootkey.FromKeyring(h.kr)
	if !*rewrapOnly {
		ref, err := root.Rotate(ctx)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "new root key version %d\n", ref.Version)
	}
	if err := rewrapEveryWorkspace(ctx, h, time.Now, stdout); err != nil {
		return err
	}
	fmt.Fprintln(stdout, "make a new keyring export now (keys export --to-recovery-key): older exports hold only the old root version")
	fmt.Fprintln(stdout, "then start the gateway: it reads the new root version at start")
	return nil
}

// rewrapEveryWorkspace moves the stored keys of every workspace onto the current root version, then checks that none
// is left under an older one and records when that check passed (rootRewrapped), which is when keys prune-root starts
// counting the backup retention of the older versions. A workspace that fails is reported and skipped, so one bad row
// doesn't hold up the rest; the run then fails, and --rewrap-only picks up what is left.
func rewrapEveryWorkspace(ctx context.Context, h *host, now func() time.Time, stdout io.Writer) error {
	usage, err := h.db.RootKeyUsage(ctx)
	if err != nil {
		return fmt.Errorf("list the workspaces with stored keys (run keys rotate-root --rewrap-only to finish): %w", err)
	}
	var wsps []string
	for _, u := range usage {
		if !slices.Contains(wsps, u.Workspace) {
			wsps = append(wsps, u.Workspace)
		}
	}
	env := keys.Envelope(h.kr, h.db)
	var total envelope.Rewrapped
	var failed []string
	for _, w := range wsps {
		res, err := env.Workspaces.RewrapRoot(ctx, keywrap.WorkspaceID(w))
		if err != nil {
			fmt.Fprintf(stdout, "workspace %s: failed: %v\n", w, err)
			failed = append(failed, w)
			continue
		}
		fmt.Fprintf(stdout, "workspace %s: %d keys rewrapped, %d already current, %d destroyed\n", w, res.Moved, res.Current, res.Destroyed)
		total.Moved, total.Current, total.Destroyed = total.Moved+res.Moved, total.Current+res.Current, total.Destroyed+res.Destroyed
	}
	fmt.Fprintf(stdout, "%d workspaces: %d keys rewrapped, %d already current, %d destroyed\n", len(wsps)-len(failed), total.Moved, total.Current, total.Destroyed)
	if len(failed) > 0 {
		return fmt.Errorf("the keys of %d workspaces were not rewrapped (%s); fix the cause and run keys rotate-root --rewrap-only to finish",
			len(failed), strings.Join(failed, ", "))
	}
	cur, err := rootkey.FromKeyring(h.kr).Current(ctx)
	if err != nil {
		return err
	}
	usage, err = h.db.RootKeyUsage(ctx)
	if err != nil {
		return fmt.Errorf("check the rewrap (run keys rotate-root --rewrap-only to finish): %w", err)
	}
	left := 0
	for _, u := range usage {
		if r, err := parseRootRef(u.RootRef); err != nil || r != cur {
			left += int(u.Keys)
		}
	}
	if left > 0 {
		return fmt.Errorf("%d stored keys are still under an older root version (a gateway running during the rotation may "+
			"have made them); stop it and run keys rotate-root --rewrap-only", left)
	}
	return h.st.saveRootRewrapped(rootRewrapped{Version: cur.Version, At: now().UTC()})
}

// rootRewrapped is the last time keys rotate-root saw every stored key of every workspace wrapped under root version
// Version (state file root-rewrapped.json). Until then a database backup may hold keys wrapped under an older version,
// even long after that version was replaced: a rewrap that failed for a workspace and was finished days later with
// --rewrap-only, or keys a gateway left running made with its old keyring. keys prune-root counts the retention of the
// versions before Version from At, never from the rotation alone.
type rootRewrapped struct {
	Version uint32    `json:"version"`
	At      time.Time `json:"at"`
}

func (s state) loadRootRewrapped() (*rootRewrapped, error) {
	b, err := os.ReadFile(s.path("root-rewrapped.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var r rootRewrapped
	if err := json.Unmarshal(b, &r); err != nil || r.Version == 0 || r.At.IsZero() {
		return nil, fmt.Errorf("%s is malformed", s.path("root-rewrapped.json"))
	}
	return &r, nil
}

func (s state) saveRootRewrapped(r rootRewrapped) error {
	b, err := json.Marshal(r)
	if err != nil {
		return err
	}
	tmp := s.path(".root-rewrapped.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path("root-rewrapped.json"))
}

func parseRootRef(s string) (rootkey.Ref, error) {
	var r rootkey.Ref
	err := json.Unmarshal([]byte(s), &r)
	return r, err
}

// cmdKeysPruneRoot retires the old root key versions from the keyring once nothing needs them (ADR-0046 Rotation,
// Threat model notes: backups and shredding). A version is kept while
//
//   - it is the current one;
//   - any stored key, of any workspace and in any state but destroyed, is still wrapped under it (an unfinished
//     rotate-root: run it with --rewrap-only);
//   - a database backup within the retention may hold keys wrapped under it: one taken before keys rotate-root last
//     confirmed that every stored key had moved to a later version (root-rewrapped.json), less than
//     --backup-retention ago. With no such confirmation (a keyring restored into a new state directory, or rotated by
//     an older release), keys rotate-root --rewrap-only makes one.
//
// The trade-off: once a version is retired, a database backup taken while keys were wrapped under it restores only
// with a keyring export that still holds it. That is also what makes crypto-shredding reach old backups: a shredded
// workspace's keys in such a backup open with nothing once the version is retired and the older exports are deleted.
// Set --backup-retention to how long the database backups are kept; 0 retires every old version nothing in the
// database names.
func cmdKeysPruneRoot(ctx context.Context, args []string, now time.Time, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys prune-root", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	ret := fs.String("backup-retention", "", "how long database backups are kept, e.g. 30d or 720h (required; 0 when none are kept)")
	dry := fs.Bool("dry-run", false, "say what would be retired, and change nothing")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: keys prune-root --backup-retention DURATION [--dry-run], with the gateway stopped")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *ret == "" {
		return errors.New("keys prune-root needs --backup-retention: how long your database backups are kept (e.g. 30d), " +
			"so no root version a backup still needs is retired; 0 if you keep none")
	}
	retention, err := parseRetention(*ret)
	if err != nil {
		return err
	}
	h, err := openHostLocked(ctx, *dir, stderr)
	if err != nil {
		return err
	}
	defer h.close()
	usage, err := h.db.RootKeyUsage(ctx)
	if err != nil {
		return err
	}
	rewrapped, err := h.st.loadRootRewrapped()
	if err != nil {
		return err
	}
	plan, err := planRootPrune(h.kr.History(keywrap.WorkspaceDeployment, keywrap.PurposeRoot), usage, rewrapped, retention, now)
	if err != nil {
		return err
	}
	var retire []uint32
	for _, d := range plan {
		if d.retire {
			retire = append(retire, d.version)
		}
		fmt.Fprintf(stdout, "root key version %d: %s\n", d.version, d.why)
	}
	switch {
	case len(retire) == 0:
		if !*dry { // a change that was interrupted may have left retired versions beside the keyring
			if err := h.kr.Retire(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot, nil); err != nil {
				return err
			}
		}
		fmt.Fprintln(stdout, "nothing to retire")
		return nil
	case *dry:
		fmt.Fprintf(stdout, "dry run: %d versions would be retired\n", len(retire))
		return nil
	}
	if err := h.kr.Retire(ctx, keywrap.WorkspaceDeployment, keywrap.PurposeRoot, retire); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "retired %d root key versions\n", len(retire))
	fmt.Fprintln(stdout, "make a new keyring export now (keys export --to-recovery-key). Older exports still hold the retired "+
		"versions: keep them as long as the backups taken with them, then delete them, or shredded workspaces stay readable "+
		"from those backups")
	return nil
}

// rootPruneDecision is what keys prune-root does with one root version, and why.
type rootPruneDecision struct {
	version uint32
	retire  bool
	why     string
}

// planRootPrune decides, for each root version of the keyring (oldest first, the last one current), whether it can be
// retired: see cmdKeysPruneRoot. A backup taken after rewrapped.At holds no key under a version before
// rewrapped.Version, so that time plus the retention is when no kept backup can need it; the next version's creation
// is a lower bound, since keys moved only after it. A stored key under a root version the keyring doesn't hold any more
// is an error: it can't be opened.
func planRootPrune(hist []localfile.Version, usage []store.RootKeyUse, rewrapped *rootRewrapped, retention time.Duration, now time.Time) ([]rootPruneDecision, error) {
	if len(hist) == 0 {
		return nil, rootkey.ErrNotFound
	}
	type use struct {
		keys int64
		wsps int
	}
	inUse := map[uint32]use{}
	for _, u := range usage {
		r, err := parseRootRef(u.RootRef)
		if err != nil {
			return nil, fmt.Errorf("workspace %s: unreadable root reference: %w", u.Workspace, err)
		}
		k := hist[0].Ref
		if r.Backend != k.Backend || r.KeyID != k.KeyID || !slices.ContainsFunc(hist, func(v localfile.Version) bool { return v.Ref.Version == r.Version }) {
			return nil, fmt.Errorf("workspace %s has %d stored keys wrapped under root key %s, which this keyring doesn't hold", u.Workspace, u.Keys, r)
		}
		x := inUse[r.Version]
		x.keys += u.Keys
		x.wsps++
		inUse[r.Version] = x
	}
	out := make([]rootPruneDecision, 0, len(hist))
	for i, v := range hist {
		d := rootPruneDecision{version: v.Ref.Version}
		switch u := inUse[v.Ref.Version]; {
		case i == len(hist)-1:
			d.why = "current; kept"
		case u.keys > 0:
			d.why = fmt.Sprintf("kept: %d stored keys of %d workspaces are wrapped under it (finish the rotation: keys rotate-root --rewrap-only)", u.keys, u.wsps)
		case rewrapped == nil || rewrapped.Version <= v.Ref.Version:
			d.why = "kept: no keys rotate-root has confirmed that every stored key moved off it (run keys rotate-root --rewrap-only)"
		case now.Before(laterOf(hist[i+1].Created, rewrapped.At).Add(retention)):
			since := laterOf(hist[i+1].Created, rewrapped.At)
			d.why = fmt.Sprintf("kept: a backup taken before %s may hold keys wrapped under it; retirable from %s",
				since.UTC().Format(time.RFC3339), since.Add(retention).UTC().Format(time.RFC3339))
		default:
			d.retire, d.why = true, "no stored key and no backup within the retention needs it; retired"
		}
		out = append(out, d)
	}
	return out, nil
}

func laterOf(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}

// parseRetention reads a backup retention: a Go duration (720h) or a number of days (30d).
func parseRetention(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		d, err := strconv.ParseUint(n, 10, 16)
		if err != nil {
			return 0, fmt.Errorf("--backup-retention %q: want a number of days (30d) or a duration (720h)", s)
		}
		return time.Duration(d) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(s)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("--backup-retention %q: want a number of days (30d) or a duration (720h)", s)
	}
	return d, nil
}
