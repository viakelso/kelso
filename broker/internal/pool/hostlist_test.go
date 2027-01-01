package pool

import (
	"bytes"
	"errors"
	"fmt"
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// The list outlives the process, a refused one leaves the old one, and a damaged one is an error: taken for an empty one, it
// would make every product nobody's.
func TestTheRegisterKeepsTheHostsList(t *testing.T) {
	r, dir := newRegister(t)
	at := uint64(0)
	products := func(r *Register, want ...string) {
		t.Helper()
		l, err := r.HostList()
		if err != nil || !l.Hosted || len(l.Products) != len(want) {
			t.Fatalf("list %+v, %v, want %v", l, err, want)
		}
		for i, id := range want {
			if l.Products[i].ID != id {
				t.Errorf("product %d is %s, want %s", i, l.Products[i].ID, id)
			}
		}
	}
	products(r) // as in a register made before there was a list
	list := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", ManagingApp: app1}, {ID: "notes", ManagingApp: app2}}}
	if changed, err := r.SetHostList(list, at); err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	at = 1
	list.Products[0], list.Products[1] = list.Products[1], list.Products[0]
	if changed, err := r.SetHostList(list, at); err != nil || changed {
		t.Errorf("the same list in another order: changed %v, %v", changed, err)
	}
	if _, err := r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "a", ManagingApp: app1}, {ID: "b", ManagingApp: app1}}}, at); err == nil {
		t.Error("a list that gives one app to two products was taken")
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	products(r, "notes", "planner")
	if err := r.db.Update(func(tx *bolt.Tx) error { return tx.Bucket(bucketMeta).Put(keyHostList, []byte{0xa1, 0x61, 0x76, 0x02}) }); err != nil {
		t.Fatal(err)
	}
	if l, err := r.HostList(); err == nil {
		t.Errorf("a damaged list was read as %+v", l)
	}
	if _, err := r.SetHostList(list, at); err != nil {
		t.Errorf("a damaged list can't be replaced: %v", err)
	}
	products(r, "notes", "planner")
}

// Each change has the next number and leads from the list before to the one after, so that a store can write down later what it
// missed. A list goes only in place of the one it was meant to replace.
func TestChangesOfTheHostsListAreNumbered(t *testing.T) {
	r, dir := newRegister(t)
	list := func(i int) brokerlocal.HostList {
		return brokerlocal.HostList{Hosted: true, Products: []brokerlocal.Product{{ID: fmt.Sprintf("p%d", i%3), ManagingApp: app1}}}
	}
	for i := range keptLists + 5 {
		if _, err := r.SetHostList(list(i), uint64(i)); err != nil {
			t.Fatal(err)
		}
	}
	if changed, err := r.SetHostList(list(0), keptLists+4); changed || !errors.Is(err, ErrListChanged) {
		t.Errorf("a list in place of an older one: %v, %v", changed, err)
	}
	if err := r.Close(); err != nil {
		t.Fatal(err)
	}
	r, err := open(t, dir, false)
	if err != nil {
		t.Fatal(err)
	}
	changes, err := r.HostListChanges()
	if err != nil || len(changes) != keptLists || changes[0].Number != 6 {
		t.Fatalf("%d changes, %v, want the last %d", len(changes), err, keptLists)
	}
	for i, c := range changes {
		want, err := brokerlocal.HostListDigest(list(i + 5))
		if err != nil {
			t.Fatal(err)
		}
		if c.Number != uint64(i+6) || !bytes.Equal(c.Next, want) || i > 0 && !bytes.Equal(c.Prev, changes[i-1].Next) {
			t.Fatalf("change %d is %+v", i, c)
		}
	}
	if n, err := r.HostListNumber(); err != nil || n != keptLists+5 {
		t.Errorf("number %d, %v", n, err)
	}
}
