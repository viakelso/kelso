package state_test

import (
	"bytes"
	"errors"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// A pool's store reads the pool's list whenever it needs it, and has none of its own that could stand against it.
func TestAPoolsStoreReadsThePoolsList(t *testing.T) {
	list, broken := brokerlocal.HostList{V: brokerlocal.Version, Hosted: true}, error(nil)
	e, _ := newPoolEnv(t, "app_manager", func(c *state.Config) {
		c.HostList = func() (brokerlocal.HostList, error) { return list, broken }
	})
	is := func(want store.Consumer) {
		t.Helper()
		if got, err := e.st.SignInConsumer(state.SourceTunnel, ""); err != nil || got != want {
			t.Errorf("%+v, %v, want %+v", got, err, want)
		}
	}
	noted := func(want bool) (last brokerlocal.ChangeLogEntry) {
		t.Helper()
		before, err := e.st.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		if err := e.st.NoteHostList(); err != nil {
			t.Fatal(err)
		}
		after, err := e.st.ChangeLog(0)
		if err != nil || len(after)-len(before) != map[bool]int{true: 1}[want] {
			t.Fatalf("%d entries after %d, %v, want a new one: %v", len(after), len(before), err, want)
		}
		return after[len(after)-1]
	}
	is(store.Consumer{})
	noted(false) // no product, nothing to write down

	list.Products = []brokerlocal.Product{{ID: "planner", ManagingApp: "app_manager"}}
	is(store.Consumer{Kind: store.ConsumerProduct, ID: "planner"})
	first := noted(true)
	if first.Kind != brokerlocal.KindSettings || first.ID != brokerlocal.HostListID || first.Source != state.SourceLocal {
		t.Errorf("logged %+v", first)
	}
	noted(false)
	list.Products = nil
	is(store.Consumer{})
	if second := noted(true); !bytes.Equal(second.PrevDigest, first.NewDigest) || !bytes.Equal(second.NewDigest, first.PrevDigest) {
		t.Errorf("the log doesn't lead from one list to the next: %+v, then %+v", first, second)
	}

	if _, err := e.st.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "own", ManagingApp: "app_manager"}}}); err == nil {
		t.Error("the store took a list of its own")
	}
	is(store.Consumer{})
	broken = errors.New("no register")
	if _, err := e.st.SignInConsumer(state.SourceTunnel, ""); state.Code(err) != grant.RefusalStoreUnavailable {
		t.Errorf("without the pool's list a sign-in goes on: %v", err)
	}
	if err := e.st.NoteHostList(); err == nil {
		t.Error("a list that can't be read was written down")
	}
}
