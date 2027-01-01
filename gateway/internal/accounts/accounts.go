// Package accounts removes the accounts that nobody can reach any more (docs/design/29-workspaces-and-teams.md, Accounts nobody
// can reach): those that belong to no workspace and have no way left to sign in.
package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/jobs"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	// Wait is how long an account must have been unreachable without a break before it is removed.
	Wait = 30 * 24 * time.Hour
	// Every is how often a gateway looks. A gap of more than maxGap between two looks doesn't count: no gateway ran.
	Every  = 30 * time.Minute
	maxGap = 2 * Every

	batch = 100 // accounts that the workspaces are asked about at once

	// firstPause follows the first try to remove an account, and doubles with each that fails, up to mostPause. tryTime is how long
	// one may take.
	firstPause = 5 * time.Minute
	mostPause  = time.Hour
	tryTime    = 20 * time.Second

	maxNamed = 10 // accounts that one error names
)

// EventRemoved is written to the home workspace's log, with the account's id.
const EventRemoved = "account.removed_unreachable"

// Config configures a Remover. Log is optional.
type Config struct {
	Home     core.WorkspaceID
	Store    *store.Store
	Identity *store.Identity
	Log      *slog.Logger
}

// Remover removes accounts nobody can reach. It runs one round at a time.
type Remover struct {
	cfg    Config
	failed map[string]failure // by account
}

// failure is a try that failed. It is told of until the next one.
type failure struct {
	until time.Time
	err   error
}

// New checks cfg and returns a Remover.
func New(cfg Config) (*Remover, error) {
	if ids.Check(ids.PrefixWorkspace, string(cfg.Home)) != nil || cfg.Store == nil || cfg.Identity == nil {
		return nil, errors.New("accounts: Home, Store and Identity are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Remover{cfg: cfg, failed: map[string]failure{}}, nil
}

// Round counts the time of the accounts that nobody can reach, and removes those whose time is over. It returns when to look
// again, as jobs.Job.Run does. An account that can't be removed doesn't keep the others: before each try its next one is put off,
// for longer each time, so it goes behind them also when the try hangs or the gateway dies. The error, a jobs.Partly, names it
// until it is gone.
func (r *Remover) Round(ctx context.Context) (time.Duration, error) {
	found, err := r.cfg.Identity.CountUnreachable(ctx, maxGap)
	if err != nil {
		return 0, fmt.Errorf("accounts nobody can reach: %w", err)
	}
	if found > 0 {
		r.cfg.Log.WarnContext(ctx, "accounts that nobody seems to reach will be removed if that stays so", "count", found, "after", Wait.String(),
			"list", "kelso-gateway admin unreachable-accounts")
	}
	for gone := 0; ; {
		due, err := r.cfg.Identity.DueUnreachable(ctx, Wait, batch)
		if err != nil {
			return 0, fmt.Errorf("accounts nobody can reach: %w", err)
		}
		if len(due) == 0 {
			break
		}
		// Before the transaction that removes an account, since none spans both sides. Somebody who joined a workspace in between needed
		// a way in, and with one the account would not have waited.
		if err := r.settle(ctx, due); err != nil {
			return 0, fmt.Errorf("accounts nobody can reach: a workspace couldn't be asked about the next %d, so they stay; removed before in this round: %d: %w",
				len(due), gone, err)
		}
		for _, acc := range due {
			if ctx.Err() != nil { // the rest is still due
				return 0, ctx.Err()
			}
			removed, err := r.try(ctx, acc)
			if err != nil {
				return 0, fmt.Errorf("accounts nobody can reach: %w", err)
			}
			if removed {
				gone++
			}
		}
	}
	return r.outcome()
}

// try puts the account's next try off and then removes the account. The error is that nothing could be put off; that the account
// couldn't be removed is noted in failed.
func (r *Remover) try(ctx context.Context, acc string) (removed bool, err error) {
	since, pause, mine, err := r.cfg.Identity.PostponeUnreachable(ctx, acc, Wait, firstPause, mostPause)
	if err != nil {
		return false, err
	}
	if delete(r.failed, acc); !mine {
		return false, nil
	}
	until := time.Now().Add(pause)
	raw, err := json.Marshal(core.AuditEntry{Workspace: r.cfg.Home, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: EventRemoved,
		Fields: map[string]any{"account": acc}})
	if err != nil {
		return false, err
	}
	ctx, cancel := context.WithTimeout(ctx, tryTime)
	defer cancel()
	removed, err = r.cfg.Identity.RemoveUnreachable(ctx, acc, Wait, store.HomeEntry{Home: r.cfg.Home, Entry: raw})
	if err != nil {
		r.failed[acc] = failure{until: until, err: fmt.Errorf("remove account %s, due since %s: %w", acc, since.UTC().Format(time.RFC3339), err)}
	}
	if removed {
		r.cfg.Log.InfoContext(ctx, "account nobody could reach removed", "account", acc)
	}
	return removed, nil
}

// outcome is what a round returns: with the next try of an account that couldn't be removed, if that comes before the next look.
func (r *Remover) outcome() (time.Duration, error) {
	next := Every
	var errs []error
	for _, acc := range slices.Sorted(maps.Keys(r.failed)) {
		f := r.failed[acc]
		in := time.Until(f.until)
		if in <= 0 { // it was due and is not here any more, or another gateway tries it now
			delete(r.failed, acc)
			continue
		}
		next = min(next, in)
		errs = append(errs, f.err)
	}
	if len(errs) == 0 {
		return next, nil
	}
	if more := len(errs) - maxNamed; more > 0 {
		errs = append(errs[:maxNamed], fmt.Errorf("and %d more", more))
	}
	return 0, &jobs.Partly{Next: next, Err: errors.Join(errs...)}
}

// settle asks every workspace about the accounts. Without the answer of each one none may be removed.
func (r *Remover) settle(ctx context.Context, accounts []string) error {
	wsps, err := r.cfg.Identity.Workspaces(ctx)
	if err != nil {
		return err
	}
	if !slices.Contains(wsps, r.cfg.Home) {
		wsps = append(wsps, r.cfg.Home)
	}
	for _, wsp := range wsps {
		if err := r.cfg.Identity.SettleUnreachable(ctx, r.cfg.Store, wsp, accounts); err != nil {
			return fmt.Errorf("%s: %w", wsp, err)
		}
	}
	return nil
}
