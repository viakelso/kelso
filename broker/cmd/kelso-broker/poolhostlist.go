package main

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
)

// This file is `kelso-broker pool host-list`: one list for all stores of a pool.

// storesAnswer is how long a command of the pool's host waits for its stores.
const storesAnswer = 15 * time.Second

func poolHostListShow(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	l, err := h.reg.HostList()
	if err != nil {
		return nil, err
	}
	return hostListOut(l), nil
}

func poolHostListApply(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	l, err := hostListIn(raw)
	if err != nil {
		return nil, err
	}
	was, wasErr := h.reg.HostList() // one that can't be read is replaced all the same
	type loss struct {
		lost   []state.LostApps
		unread int
		err    error
	}
	losses := map[string]loss{}
	if wasErr == nil {
		losses = askStores(h, storesAnswer, func(a *app) loss {
			lost, unread, err := a.state.LostApps(ctx, l)
			return loss{lost, unread, err}
		})
	}
	changed, err := h.reg.SetHostList(l)
	if err != nil {
		return nil, err
	}
	if !changed {
		return "host list unchanged", nil
	}
	askStores(h, storesAnswer, func(a *app) error {
		err := a.state.NoteHostList()
		if err != nil {
			a.log.Error("change log: the host's list", "err", err)
		}
		a.notify()
		return err
	})
	const applied = "host list applied: it counts for sign-ins that begin from now on, in every store of this pool."
	if wasErr != nil {
		return applied + lostText(nil, 0, wasErr), nil
	}

	all, err := h.reg.All()
	if err != nil {
		return nil, err
	}
	var sum []state.LostApps
	var in []string
	unread, silent := 0, 0
	for _, e := range all {
		x, ok := losses[e.Workspace]
		switch {
		case e.State == pool.Removed:
			continue
		case !ok || x.err != nil:
			silent++
			continue
		}
		unread += x.unread
		if len(x.lost) > 0 || x.unread > 0 {
			in = append(in, e.Workspace)
		}
		for _, p := range x.lost {
			i := slices.IndexFunc(sum, func(have state.LostApps) bool { return have.Product == p.Product && slices.Equal(have.Apps, p.Apps) })
			if i < 0 {
				sum = append(sum, p)
				continue
			}
			sum[i].SignIns += p.SignIns
			sum[i].Withdrawn += p.Withdrawn
		}
	}
	slices.SortStableFunc(sum, func(a, b state.LostApps) int { return cmp.Compare(a.Product, b.Product) })
	out := applied + lostText(sum, unread, nil)
	if len(in) > 0 {
		const most = 20
		more := ""
		if len(in) > most {
			more = fmt.Sprintf(" and %d more", len(in)-most)
			in = in[:most]
		}
		out += "\nThis is in the stores of " + strings.Join(in, ", ") + more + ". Commands for one store need --state-dir <pool folder>/" + storesDir + "/WORKSPACE."
	}
	if silent > 0 && len(was.Products) > 0 {
		out += fmt.Sprintf("\nWARNING: %d store(s) couldn't be asked which sign-ins this concerns, because they aren't in use or don't answer", silent)
	}
	return out, nil
}

// askStores asks every store in use at once, and returns the answers that came in time, by workspace. One whose disk hangs is
// left behind and holds up nothing.
func askStores[T any](h *poolHost, wait time.Duration, ask func(*app) T) map[string]T {
	h.mu.Lock()
	apps := maps.Clone(h.apps)
	h.mu.Unlock()
	type answer struct {
		workspace string
		is        T
	}
	answers := make(chan answer, len(apps))
	for workspace, a := range apps {
		go func() { answers <- answer{workspace, ask(a)} }()
	}
	out := map[string]T{}
	late := time.After(wait)
	for range apps {
		select {
		case a := <-answers:
			out[a.workspace] = a.is
		case <-late:
			return out
		}
	}
	return out
}
