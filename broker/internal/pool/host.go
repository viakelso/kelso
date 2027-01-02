package pool

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
)

// This file is what the pool's host can ask for and decide.

// Status is how a store stands.
type Status struct {
	Workspace string `json:"workspace"`
	App       string `json:"app,omitempty"` // empty: an ordinary workspace
	Broker    string `json:"broker,omitempty"`
	State     string `json:"state"`             // reserved, bound, removing, removed, or stray: a folder without an enrolment
	InUse     bool   `json:"in_use"`            // its tunnel may connect
	Trouble   string `json:"trouble,omitempty"` // why it can't be used
}

var stateNames = map[State]string{Reserved: "reserved", Bound: "bound", Removing: "removing", Removed: "removed"}

// Stores lists every store, those that aren't removed first.
func (p *Pool) Stores() ([]Status, error) {
	var out []Status
	p.mu.Lock()
	for _, t := range p.members {
		if t.entry.State == 0 {
			continue
		}
		out = append(out, Status{Workspace: t.workspace, App: t.entry.App, Broker: t.entry.Broker, State: stateNames[t.entry.State],
			InUse: t.permit != nil, Trouble: t.note})
	}
	p.mu.Unlock()
	return withStrays(p.c.Dir, out)
}

// StoresOf is Stores for a pool that doesn't run.
func StoresOf(dir string, r *Register) ([]Status, error) {
	all, err := r.All()
	if err != nil {
		return nil, err
	}
	out := make([]Status, 0, len(all))
	for _, e := range all {
		out = append(out, Status{Workspace: e.Workspace, App: e.App, Broker: e.Broker, State: stateNames[e.State]})
	}
	return withStrays(dir, out)
}

func withStrays(dir string, out []Status) ([]Status, error) {
	known := map[string]bool{}
	for _, s := range out {
		known[s.Workspace] = true
	}
	dirs, err := os.ReadDir(filepath.Join(dir, storesDir))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	for _, d := range dirs {
		if !known[d.Name()] {
			out = append(out, Status{Workspace: d.Name(), State: "stray", Trouble: "a folder without an enrolment (pool store adopt)"})
		}
	}
	slices.SortFunc(out, func(a, b Status) int {
		if r := (a.State == "removed"); r != (b.State == "removed") {
			if r {
				return 1
			}
			return -1
		}
		return strings.Compare(a.Workspace, b.Workspace)
	})
	return out, nil
}

// Reconnect ends the pool's connection, and it connects again.
func (p *Pool) Reconnect() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.link != nil {
		p.link.end(errors.New("pool: the host asked for a new connection"))
	}
}

// wish is what the gateway asked for: a store of a workspace of app, "" for an ordinary one, after an earlier enrolment.
type wish struct{ app, after string }

// noteWish keeps a wish until it is known that the host's list doesn't refuse it. It is noted before the list is read, so that a
// permission given meanwhile finds it.
func (p *Pool) noteWish(l *link, workspace string, w wish) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.refusedWishes[workspace]; p.link != l {
		return
	} else if !ok && len(p.refusedWishes) >= MaxWaiting {
		p.refusedMore = true
		return
	}
	p.refusedWishes[workspace] = w
}

func (p *Pool) forgetWish(workspace string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	delete(p.refusedWishes, workspace)
}

// Allowed takes up the wishes for stores of app's workspaces, "" for ordinary ones, that were refused before the host allowed them: the
// gateway asks again only when the pool connects anew. It reports whether there were any.
func (p *Pool) Allowed(app string) bool {
	p.mu.Lock()
	if p.refusedMore { // not every wish was kept
		p.mu.Unlock()
		p.Reconnect()
		return true
	}
	defer p.mu.Unlock()
	l, any := p.link, false
	for workspace, w := range p.refusedWishes {
		if w.app != app {
			continue
		}
		any = true
		delete(p.refusedWishes, workspace)
		t := p.memberLocked(workspace)
		p.postLocked(t, job{link: l, do: func() { p.enrol(l, t, w.app, w.after) }})
	}
	return any
}

// Connected reports whether the pool's own connection is up.
func (p *Pool) Connected() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.link != nil
}

// inLane runs do in the store's lane and waits for it. Afterwards the store says again where it stands.
func (p *Pool) inLane(ctx context.Context, workspace string, do func(*member) error) error {
	done := make(chan error, 1)
	p.mu.Lock()
	t := p.members[workspace]
	if t == nil || t.entry.State == 0 {
		p.mu.Unlock()
		return ErrNotFound
	}
	ok := p.postLocked(t, job{do: func() {
		err := do(t)
		done <- err
		p.mu.Lock()
		l := p.link
		p.mu.Unlock()
		if err == nil && l != nil {
			p.present(l, t)
		}
	}})
	p.mu.Unlock()
	if !ok {
		return errors.New("pool: it is ending")
	}
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Accept is the host's decision to go on with a store whose file and keys come from different times (store.ErrKeyUnknown), without
// what the missing keys open. It counts once, for the next time the store catches up.
func (p *Pool) Accept(ctx context.Context, workspace string) error {
	return p.inLane(ctx, workspace, func(t *member) error {
		if e := p.read(t); e.State != Bound {
			return fmt.Errorf("%w: it isn't bound", ErrConflict)
		}
		p.set(t, func() { t.accept = true })
		return nil
	})
}

// RepinKeys is the host's decision that every store trusts the grant keys that the gateway has now, whoever signed them. The gateway
// proves its identity to the pool, and that is what a store's first keys came with too. A store takes them with its next binding, for
// which the pool connects again. It returns how many stores it asked.
func (p *Pool) RepinKeys() (n int) {
	p.mu.Lock()
	for _, t := range p.members {
		if t.entry.State == Bound {
			t.repin = true
			n++
		}
	}
	p.mu.Unlock()
	p.Reconnect()
	return n
}

// RemoveCredential removes a damaged credential that keeps a store from being used.
func (p *Pool) RemoveCredential(ctx context.Context, workspace, connection, slot string) error {
	return p.inLane(ctx, workspace, func(t *member) error {
		if e := p.read(t); e.State != Bound {
			return fmt.Errorf("%w: it isn't bound", ErrConflict)
		}
		if err := p.open(ctx, t, false); err != nil {
			return err
		}
		return t.st.RemoveDamaged(connection, slot)
	})
}

// Adopt takes a store's folder into the register when the register is from an older backup than the store: it doesn't know the
// folder, or from before the store was used, or it names an earlier enrolment.
func (p *Pool) Adopt(ctx context.Context, workspace string) error {
	return p.takeIn(ctx, workspace, func(have Entry) (Entry, bool, error) {
		e, err := p.noted(workspace)
		if err != nil {
			return Entry{}, false, err
		}
		switch err := p.unused(e); {
		case errors.Is(err, errUsed): // whether its files fit together shows when it is opened
			e.State = Bound
		case err != nil:
			return Entry{}, false, err
		case e.ID == have.ID:
			return Entry{}, false, fmt.Errorf("%w: the store was never used, and its enrolment goes on", ErrConflict)
		}
		return e, false, nil
	})
}

// Reset gives up what a lost store held. The same enrolment goes on with a new one, whose first key is the end of the old ones. It
// is refused for a store that can still be opened.
func (p *Pool) Reset(ctx context.Context, workspace string) error {
	return p.takeIn(ctx, workspace, func(have Entry) (Entry, bool, error) {
		e, err := p.noted(workspace)
		if errors.Is(err, fs.ErrNotExist) && have.State == Reserved {
			e, err = have, nil // from before the note was written
		}
		if err != nil {
			return Entry{}, false, err
		}
		if err := p.unused(e); err == nil {
			return Entry{}, false, fmt.Errorf("%w: the store was never used, so there is nothing to give up", ErrConflict)
		} else if !errors.Is(err, errLost) {
			return Entry{}, false, err
		}
		return e, true, p.removeStore(workspace)
	})
}

// takeIn lets the host decide about a store that the register doesn't have as bound. decide gets what the register has, and returns
// the enrolment to go on with and whether its store is to be made anew.
func (p *Pool) takeIn(ctx context.Context, workspace string, decide func(have Entry) (Entry, bool, error)) error {
	if !workspaceForm.MatchString(workspace) {
		return fmt.Errorf("%w: workspace", ErrInvalid)
	}
	err := p.inLane(ctx, workspace, func(t *member) error { // the lane may have the store open
		have := p.read(t)
		switch {
		case have.State >= Removing:
			return ErrRemoved
		case have.State != Reserved:
			return fmt.Errorf("%w: the register has the store already", ErrConflict)
		}
		p.halt(t)
		e, anew, err := decide(have)
		if err != nil {
			return err
		}
		if e.ID != have.ID || e.State != have.State {
			if err := p.c.Register.Adopt(e); err != nil {
				return err
			}
			p.set(t, func() { t.entry = e })
		}
		t.anew = anew
		p.set(t, func() { t.accept = anew }) // the new store lacks what the gateway knows of the old one
		p.trouble(t, nil)
		return nil
	})
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	e, anew, err := decide(Entry{})
	if err != nil {
		return err
	}
	if err := p.c.Register.Adopt(e); err != nil {
		return err
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	t := p.members[workspace]
	if t == nil {
		t = &member{workspace: workspace, ready: make(chan struct{})}
		p.members[workspace] = t
	}
	t.entry, t.accept = e, anew
	l := p.link
	p.postLocked(t, job{do: func() {
		t.anew = anew
		if l != nil {
			p.present(l, t)
		}
	}})
	return nil
}

// noted is the enrolment that a store's folder tells of, as one that isn't bound.
func (p *Pool) noted(workspace string) (Entry, error) {
	var n enrolmentNote
	if err := readJSON(filepath.Join(p.folder(workspace), enrolmentFile), &n); err != nil {
		return Entry{}, fmt.Errorf("%w: enrolment: %w", errFiles, err)
	}
	if n.V != 1 || n.Workspace != workspace || n.Pool != p.c.Identity.BrokerID() {
		return Entry{}, fmt.Errorf("%w: the folder is another workspace's or another pool's", errFiles)
	}
	e := n.entry()
	e.State = Reserved
	return e, nil
}
