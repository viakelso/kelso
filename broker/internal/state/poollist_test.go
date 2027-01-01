package state_test

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// poolList is the list of a pool's host, with the changes the pool still has.
type poolList struct {
	list    brokerlocal.HostList
	changes []store.ListChange
	broken  error
}

func newPoolList() *poolList {
	return &poolList{list: brokerlocal.HostList{V: brokerlocal.Version, Hosted: true}}
}

func (p *poolList) in(c *state.Config) {
	c.HostList = func() (brokerlocal.HostList, error) { return p.list, p.broken }
	c.HostListChanges = func() ([]store.ListChange, error) { return p.changes, p.broken }
}

// set makes product the one of the managing app, none when it is empty.
func (p *poolList) set(t *testing.T, product string) {
	t.Helper()
	prev := p.digest(t)
	p.list.Products = nil
	if product != "" {
		p.list.Products = []brokerlocal.Product{{ID: product, ManagingApp: "app_manager"}}
	}
	n := uint64(1)
	if len(p.changes) > 0 {
		n = p.changes[len(p.changes)-1].Number + 1
	}
	p.changes = append(p.changes, store.ListChange{Number: n, Prev: prev, Next: p.digest(t)})
}

func (p *poolList) digest(t *testing.T) []byte {
	t.Helper()
	d, err := brokerlocal.HostListDigest(p.list)
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// A pool's store reads the pool's list whenever it needs it, and has none of its own that could stand against it.
func TestAPoolsStoreReadsThePoolsList(t *testing.T) {
	p := newPoolList()
	e, _ := newPoolEnv(t, "app_manager", p.in)
	is := func(want store.Consumer) {
		t.Helper()
		if got, err := e.st.SignInConsumer(state.SourceTunnel, ""); err != nil || got != want {
			t.Errorf("%+v, %v, want %+v", got, err, want)
		}
	}
	is(store.Consumer{})
	p.set(t, "planner")
	is(store.Consumer{Kind: store.ConsumerProduct, ID: "planner"})
	p.set(t, "")
	is(store.Consumer{})
	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "own", ManagingApp: "app_manager"}}}); !errors.Is(err, state.ErrPoolsList) {
		t.Errorf("the store took a list of its own: %v", err)
	}
	is(store.Consumer{})
	p.broken = errors.New("no register")
	if _, err := e.st.SignInConsumer(state.SourceTunnel, ""); state.Code(err) != grant.RefusalStoreUnavailable {
		t.Errorf("without the pool's list a sign-in goes on: %v", err)
	}
}

// Every change of the pool's list comes into the store's log once and in order, whenever the store gets to it. What the pool no
// longer has is named as missing.
func TestAPoolsStoreNotesEveryChangeOfTheList(t *testing.T) {
	type step struct {
		code string
		from []byte
	}
	p := newPoolList()
	none := p.digest(t)
	p.set(t, "older") // before the store came
	e, _ := newPoolEnv(t, "app_manager", p.in)
	noted := func(want ...step) {
		t.Helper()
		before, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		for range 2 { // the second time there is nothing left
			if err := e.st.NoteHostList(); err != nil {
				t.Fatal(err)
			}
		}
		log, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		if log = log[len(before):]; len(log) != len(want) {
			t.Fatalf("%d entries, want %d", len(log), len(want))
		}
		for i, l := range log {
			to := p.digest(t)
			if i+1 < len(want) {
				to = want[i+1].from
			}
			if l.Kind != brokerlocal.KindSettings || l.ID != brokerlocal.HostListID || l.Source != state.SourceLocal ||
				l.Code != want[i].code || !bytes.Equal(l.PrevDigest, want[i].from) || !bytes.Equal(l.NewDigest, to) {
				t.Errorf("entry %d is %+v, want %+v to %x", i, l, want[i], to)
			}
		}
	}
	noted(step{from: none}) // the list it begins with
	older := p.digest(t)
	p.set(t, "planner")
	planner := p.digest(t)
	p.set(t, "older")
	noted(step{from: older}, step{from: planner})

	p.broken = errors.New("no register")
	if err := e.st.NoteHostList(); err == nil {
		t.Error("changes that can't be read count as noted")
	}
	p.broken = nil
	p.set(t, "planner")
	noted(step{from: older})

	p.set(t, "gone")
	p.set(t, "kept")
	kept := p.digest(t)
	p.set(t, "last")
	p.changes = p.changes[len(p.changes)-1:]
	noted(step{code: brokerlocal.CodeChangesMissing, from: planner}, step{from: kept})
	last := p.digest(t)

	// The pool's register comes from an older backup. Its numbers begin again below this store's.
	*p = *newPoolList()
	p.set(t, "other")
	noted(step{code: brokerlocal.CodeChangesMissing, from: last})
	other := p.digest(t)
	p.set(t, "another")
	noted(step{from: other})
}

// A store that came before there was a list writes the first one down, also when it was away for several.
func TestAStoreFromBeforeTheListNotesItsFirstChange(t *testing.T) {
	p := newPoolList()
	e, _ := newPoolEnv(t, "app_manager", p.in)
	if err := e.st.NoteHostList(); err != nil {
		t.Fatal(err)
	}
	p.set(t, "planner")
	p.set(t, "")
	if err := e.st.NoteHostList(); err != nil {
		t.Fatal(err)
	}
	log, err := e.st.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	log = slices.DeleteFunc(log, func(l brokerlocal.ChangeLogEntry) bool { return l.ID != brokerlocal.HostListID })
	if len(log) != 2 || log[0].Code != "" || !bytes.Equal(log[0].NewDigest, log[1].PrevDigest) {
		t.Errorf("logged %+v, want both changes", log)
	}
}

// Without the number it begins with a store isn't used, or the changes until its next note would be lost. Later a note that fails
// stops nothing.
func TestAStoreBeginsWithANumberOfTheList(t *testing.T) {
	p := newPoolList()
	e, _ := newPoolEnv(t, "app_manager", p.in)
	p.broken = errors.New("no register")
	if err := e.st.BeginHostList(); err == nil {
		t.Error("a store without a number may be used")
	}
	p.broken = nil
	if err := e.st.BeginHostList(); err != nil {
		t.Fatal(err)
	}
	p.broken = errors.New("no register")
	if err := e.st.BeginHostList(); err != nil {
		t.Errorf("a store that has a number isn't used: %v", err)
	}
}
