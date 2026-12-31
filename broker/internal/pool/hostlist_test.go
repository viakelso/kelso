package pool

import (
	"testing"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// The list outlives the process, a refused one leaves the old one, and a damaged one is an error: taken for an empty one, it
// would make every product nobody's.
func TestTheRegisterKeepsTheHostsList(t *testing.T) {
	r, dir := newRegister(t)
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
	if changed, err := r.SetHostList(list); err != nil || !changed {
		t.Fatalf("changed %v, %v", changed, err)
	}
	list.Products[0], list.Products[1] = list.Products[1], list.Products[0]
	if changed, err := r.SetHostList(list); err != nil || changed {
		t.Errorf("the same list in another order: changed %v, %v", changed, err)
	}
	if _, err := r.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "a", ManagingApp: app1}, {ID: "b", ManagingApp: app1}}}); err == nil {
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
	if _, err := r.SetHostList(list); err != nil {
		t.Errorf("a damaged list can't be replaced: %v", err)
	}
	products(r, "notes", "planner")
}
