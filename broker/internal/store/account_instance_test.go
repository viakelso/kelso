package store_test

import (
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// FenceInstance: the default slot's first host, with its port, lower case; another slot when there is no default;
// "" for an empty fence.
func TestFenceInstance(t *testing.T) {
	port := uint16(8443)
	fence := map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "git.example.org", PathPrefix: "/api/v4/"}}}
	if got := store.FenceInstance(fence); got != "git.example.org" {
		t.Errorf("self-managed: %q", got)
	}
	fence["default"][0].Port = &port
	if got := store.FenceInstance(fence); got != "git.example.org:8443" {
		t.Errorf("with a port: %q", got)
	}
	if got := store.FenceInstance(map[string][]brokerlocal.FenceEntry{"web": {{Scheme: "https", Host: "Web.Example.org"}}}); got != "web.example.org" {
		t.Errorf("no default slot: %q", got)
	}
	if got := store.FenceInstance(nil); got != "" {
		t.Errorf("empty fence: %q", got)
	}
}

// The index is keyed by (connector, instance, account): the same account id on two instances are two accounts, the
// config-less form is the plain (connector, account) key, and an instance can't forge another connector's key.
func TestAccountIndexPerInstance(t *testing.T) {
	s, _ := open(t)
	err := s.Update(func(tx *store.Tx) error {
		for _, k := range [][3]string{{"", "1", "con_a"}, {"a.example", "1", "con_b"}, {"b.example", "1", "con_c"}, {"a.example", "1", "con_d"}} {
			if err := tx.IndexAccountAt("gitlab", k[0], k[1], k[2]); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	_ = s.Update(func(tx *store.Tx) error {
		for _, tt := range []struct {
			instance string
			want     []string
		}{{"", []string{"con_a"}}, {"a.example", []string{"con_b", "con_d"}}, {"b.example", []string{"con_c"}}, {"c.example", nil}} {
			if got := tx.AccountHoldersAt("gitlab", tt.instance, "1"); len(got) != len(tt.want) || (len(got) > 0 && got[0] != tt.want[0]) {
				t.Errorf("%q: holders %v, want %v", tt.instance, got, tt.want)
			}
		}
		if got := tx.AccountHolders("gitlab", "1"); len(got) != 1 || got[0] != "con_a" {
			t.Errorf("the config-less form sees the config-less entry only: %v", got)
		}
		for _, bad := range [][2]string{{"x@y", "1"}, {"a\x00b", "1"}, {"a.example", ""}} {
			if tx.IndexAccountAt("gitlab", bad[0], bad[1], "con_e") == nil {
				t.Errorf("key %q accepted", bad)
			}
		}
		if err := tx.UnindexAccountAt("gitlab", "a.example", "1", "con_b"); err != nil {
			t.Fatal(err)
		}
		if got := tx.AccountHoldersAt("gitlab", "a.example", "1"); len(got) != 1 || got[0] != "con_d" {
			t.Errorf("after unindex: %v", got)
		}
		// UnindexConnection removes a connection's entries under every key, and no other connection's.
		if err := tx.IndexAccountAt("gitlab", "c.example", "7", "con_d"); err != nil {
			t.Fatal(err)
		}
		if err := tx.UnindexConnection("con_d"); err != nil {
			t.Fatal(err)
		}
		if a, c := tx.AccountHoldersAt("gitlab", "a.example", "1"), tx.AccountHoldersAt("gitlab", "c.example", "7"); len(a)+len(c) != 0 {
			t.Errorf("after UnindexConnection: %v %v", a, c)
		}
		if got := tx.AccountHoldersAt("gitlab", "b.example", "1"); len(got) != 1 || got[0] != "con_c" {
			t.Errorf("another connection's entry went: %v", got)
		}
		return nil
	})
}

// The broker knows an account's earlier ids while a connection is pinned to one of its ids, on that server only. When the
// last one is gone, no id stays behind.
func TestEarlierAccountIDsLastAsLongAsAPin(t *testing.T) {
	s, _ := open(t)
	update := func(fn func(tx *store.Tx) error) {
		t.Helper()
		if err := s.Update(fn); err != nil {
			t.Fatal(err)
		}
	}
	ids := func(instance, account string, want ...string) {
		t.Helper()
		if err := s.View(func(tx *store.Tx) error {
			if got := tx.AccountIDs("gitlab", instance, account); !slices.Equal(got, want) {
				t.Errorf("%s at %s is known as %q, want %q", account, instance, got, want)
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	update(func(tx *store.Tx) error {
		return errors.Join(tx.IndexAccountAt("gitlab", "a.example", "old", "con_a"), tx.IndexAccountAt("gitlab", "a.example", "new", "con_b"),
			tx.SetEarlierAccount("gitlab", "a.example", "old", "new"), tx.SetEarlierAccount("gitlab", "a.example", "older", "new"))
	})
	for _, id := range []string{"old", "older", "new"} {
		ids("a.example", id, "new", "old", "older")
	}
	ids("b.example", "old", "old")
	ids("", "old", "old")
	update(func(tx *store.Tx) error { return tx.UnindexConnection("con_b") })
	for _, id := range []string{"old", "older", "new"} { // con_a still has one of them
		ids("a.example", id, "new", "old", "older")
	}
	// The same ids of another instance are other accounts, so a pin there keeps nothing here.
	update(func(tx *store.Tx) error { return tx.IndexAccountAt("gitlab", "b.example", "new", "con_c") })
	update(func(tx *store.Tx) error { return tx.UnindexAccountAt("gitlab", "a.example", "old", "con_a") })
	for _, id := range []string{"old", "older", "new"} {
		ids("a.example", id, id)
	}
	// The same when the last connection is deleted.
	update(func(tx *store.Tx) error {
		return errors.Join(tx.IndexAccountAt("gitlab", "a.example", "new", "con_d"), tx.SetEarlierAccount("gitlab", "a.example", "old", "new"))
	})
	ids("a.example", "old", "new", "old")
	update(func(tx *store.Tx) error { return tx.UnindexConnection("con_d") })
	ids("a.example", "old", "old")
}
