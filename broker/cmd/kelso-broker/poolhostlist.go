package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// This file is `kelso-broker pool host-list`: one list for all stores of a pool.

// storesAnswer is how long a command of the pool's host waits for its stores in all.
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
	return applyPoolHostList(ctx, h, l, storesAnswer)
}

// loss is what a store says about the sign-ins that a list locks out.
type loss struct {
	lost   []state.LostApps
	unread int
	err    error
}

// applyPoolHostList asks the stores and tells them for as long as wait in all.
func applyPoolHostList(ctx context.Context, h *poolHost, l brokerlocal.HostList, wait time.Duration) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, wait)
	defer cancel()
	var was brokerlocal.HostList
	var wasErr error // one that can't be read is replaced all the same
	losses, changed, err := replaceHostList(h.reg, l, func() (out map[string]loss) {
		if was, wasErr = h.reg.HostList(); wasErr == nil {
			out = askStores(ctx, h, func(a *app) loss { return h.scanHostList(ctx, a, l) })
		}
		return out
	})
	if errors.Is(err, pool.ErrListChanged) {
		return "", errors.New("nothing applied: somebody else is changing the host list too. Look at it with pool host-list show, then apply yours again")
	}
	if err != nil {
		return "", err
	}
	askStores(ctx, h, h.noteChanges) // one that couldn't write the last change down tries again, too
	if !changed {
		return "host list unchanged\n" + signInServersText(l.SignInServers), nil
	}
	applied := "host list applied: it counts for sign-ins that begin from now on, in every store of this pool.\n" + signInServersText(l.SignInServers)
	if wasErr != nil {
		return applied + lostText(nil, 0, wasErr), nil
	}

	all, err := h.reg.All()
	if err != nil {
		return "", err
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
		out += "\nThis is in the stores of " + strings.Join(in, ", ") + more + ". Commands for one store begin with kelso-broker --state-dir <pool folder>/" + storesDir + "/WORKSPACE."
	}
	if silent > 0 && len(was.Products) > 0 {
		out += fmt.Sprintf("\nWARNING: %d store(s) couldn't be asked which sign-ins this concerns, because they aren't in use or don't answer", silent)
	}
	return out, nil
}

// replaceHostList sets l in place of the list that find looked at. When another one came in between, it looks once more.
func replaceHostList[T any](r *pool.Register, l brokerlocal.HostList, find func() T) (found T, changed bool, err error) {
	for range 2 {
		at, err := r.HostListNumber()
		if err != nil {
			return found, false, err
		}
		found = find()
		if changed, err = r.SetHostList(l, at); !errors.Is(err, pool.ErrListChanged) {
			return found, changed, err
		}
	}
	return found, false, pool.ErrListChanged
}

var errStillAsked = errors.New("the store hasn't answered the command before")

// scanHostList asks a store whose sign-ins l locks out, unless it is still at the last question: a store that hangs gets no
// second one.
func (h *poolHost) scanHostList(ctx context.Context, a *app, l brokerlocal.HostList) loss {
	h.mu.Lock()
	busy := a.hostList.scans
	a.hostList.scans = true
	h.mu.Unlock()
	if busy {
		return loss{err: errStillAsked}
	}
	defer func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		a.hostList.scans = false
	}()
	lost, unread, err := a.state.LostApps(ctx, l)
	return loss{lost, unread, err}
}

// noteChanges lets a store write down what changed in the list and in its app's creation cap. One that is still at it
// looks once more afterwards.
func (h *poolHost) noteChanges(a *app) error {
	h.mu.Lock()
	if a.hostList.notes {
		a.hostList.again = true
		h.mu.Unlock()
		return errStillAsked
	}
	a.hostList.notes = true
	h.mu.Unlock()
	for {
		err := a.state.NoteHostList()
		if err != nil {
			a.log.Error("change log: the host's list", "err", err)
		}
		if capErr := a.state.NoteAppCap(); capErr != nil {
			a.log.Error("change log: the managing app's creation cap", "err", capErr)
			err = errors.Join(err, capErr)
		}
		a.notify()
		h.mu.Lock()
		again := a.hostList.again
		a.hostList.again, a.hostList.notes = false, again
		h.mu.Unlock()
		if !again {
			return err
		}
	}
}

// askStores asks every store in use at once, and returns the answers that came before ctx ended, by workspace. One whose disk
// hangs is left behind and holds up nothing.
func askStores[T any](ctx context.Context, h *poolHost, ask func(*app) T) map[string]T {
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
	for range apps {
		select {
		case a := <-answers:
			out[a.workspace] = a.is
		case <-ctx.Done():
			return out
		}
	}
	return out
}
