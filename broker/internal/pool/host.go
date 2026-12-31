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
// folder, or from before the store was used.
func (p *Pool) Adopt(ctx context.Context, workspace string) error {
	if !workspaceForm.MatchString(workspace) {
		return fmt.Errorf("%w: workspace", ErrInvalid)
	}
	err := p.inLane(ctx, workspace, func(t *member) error { // the lane may have the store open
		switch e := p.read(t); {
		case e.State >= Removing:
			return ErrRemoved
		case e.State != Reserved:
			return fmt.Errorf("%w: the register has the store already", ErrConflict)
		}
		p.halt(t)
		e, err := p.enrolled(workspace)
		if err != nil {
			return err
		}
		if e.State != Bound {
			return fmt.Errorf("%w: the store was never used, and its enrolment goes on", ErrConflict)
		}
		if err := p.c.Register.Adopt(e); err != nil {
			return err
		}
		p.set(t, func() { t.entry = e })
		p.trouble(t, nil)
		return nil
	})
	if !errors.Is(err, ErrNotFound) {
		return err
	}
	e, err := p.enrolled(workspace)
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
	t.entry = e
	if l := p.link; l != nil {
		p.postLocked(t, job{link: l, do: func() { p.present(l, t) }})
	}
	return nil
}

// enrolled is the enrolment that a store's folder tells of: bound, unless the store was certainly never used. Whether the files fit
// together shows when it is opened.
func (p *Pool) enrolled(workspace string) (Entry, error) {
	var n enrolmentNote
	if err := readJSON(filepath.Join(p.folder(workspace), enrolmentFile), &n); err != nil {
		return Entry{}, fmt.Errorf("%w: enrolment: %w", errFiles, err)
	}
	if n.V != 1 || n.Workspace != workspace || n.Pool != p.c.Identity.BrokerID() {
		return Entry{}, fmt.Errorf("%w: the folder is another workspace's or another pool's", errFiles)
	}
	e := n.entry()
	e.State = Bound
	if p.unused(workspace, e.KeySpace) == nil {
		e.State = Reserved
	}
	return e, nil
}
