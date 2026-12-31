// Package accounts removes the accounts that nobody can reach any more (docs/design/29-workspaces-and-teams.md, Accounts nobody
// can reach): those that belong to no workspace and have no way left to sign in.
package accounts

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
)

const (
	// Wait is how long an account must have been unreachable without a break before it is removed.
	Wait = 30 * 24 * time.Hour
	// Every is how often a gateway looks. A gap of more than maxGap between two looks doesn't count: no gateway ran.
	Every  = 30 * time.Minute
	maxGap = 2 * Every

	batch = 100 // accounts that one round removes at most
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

// Remover removes accounts nobody can reach.
type Remover struct{ cfg Config }

// New checks cfg and returns a Remover.
func New(cfg Config) (*Remover, error) {
	if ids.Check(ids.PrefixWorkspace, string(cfg.Home)) != nil || cfg.Store == nil || cfg.Identity == nil {
		return nil, errors.New("accounts: Home, Store and Identity are required")
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.DiscardHandler)
	}
	return &Remover{cfg: cfg}, nil
}

// Round counts the time of the accounts that nobody can reach, and removes those whose time is over. It returns when to look
// again.
func (r *Remover) Round(ctx context.Context) (time.Duration, error) {
	found, err := r.cfg.Identity.CountUnreachable(ctx, maxGap)
	if err != nil {
		return 0, fmt.Errorf("accounts nobody can reach: %w", err)
	}
	if found > 0 {
		r.cfg.Log.WarnContext(ctx, "accounts nobody can reach will be removed", "count", found, "after", Wait.String(),
			"list", "kelso-gateway admin unreachable-accounts")
	}
	due, err := r.cfg.Identity.DueUnreachable(ctx, Wait, batch)
	if err != nil || len(due) == 0 {
		return Every, err
	}
	held, err := r.members(ctx, due)
	if err != nil {
		return 0, fmt.Errorf("accounts nobody can reach: nothing removed, a workspace couldn't be asked: %w", err)
	}
	for _, acc := range due {
		if slices.Contains(held, acc) {
			if err := r.cfg.Identity.ForgetUnreachable(ctx, acc); err != nil {
				return 0, err
			}
			continue
		}
		raw, err := json.Marshal(core.AuditEntry{Workspace: r.cfg.Home, Time: time.Now().UTC(), Kind: core.AuditAdmin, Event: EventRemoved,
			Fields: map[string]any{"account": acc}})
		if err != nil {
			return 0, err
		}
		removed, err := r.cfg.Identity.RemoveUnreachable(ctx, acc, Wait, store.HomeEntry{Home: r.cfg.Home, Entry: raw})
		if err != nil {
			return 0, fmt.Errorf("remove account %s: %w", acc, err)
		}
		if removed {
			r.cfg.Log.InfoContext(ctx, "account nobody could reach removed", "account", acc)
		}
	}
	return Every, nil
}

// members returns those of accounts that a workspace has as a member. Without the answer of every workspace there is none.
func (r *Remover) members(ctx context.Context, accounts []string) (held []string, err error) {
	wsps, err := r.cfg.Identity.Workspaces(ctx)
	if err != nil {
		return nil, err
	}
	if !slices.Contains(wsps, r.cfg.Home) {
		wsps = append(wsps, r.cfg.Home)
	}
	for _, wsp := range wsps {
		in, err := r.cfg.Store.AccountsIn(ctx, wsp, accounts)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", wsp, err)
		}
		held = append(held, in...)
	}
	return held, nil
}
