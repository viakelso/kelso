package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	bolt "go.etcd.io/bbolt"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// The host sets one list for the pool. Every store goes by it at once and writes the change into its own log, one that wasn't
// in use too, and the host reads whose sign-ins a change locks out.
func TestPoolHostList(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	first, second := h.want(t, f), h.want(t, f)
	apps := map[string]string{}
	for _, s := range h.status().Stores {
		apps[s.Workspace] = s.App
	}
	apply := func(list string) string {
		t.Helper()
		file := filepath.Join(t.TempDir(), "list.json")
		if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		return h.ok("pool", "host-list", "apply", "--file", file)
	}
	is := func(workspace, product string) {
		t.Helper()
		var want store.Consumer
		if product != "" {
			want = store.Consumer{Kind: store.ConsumerProduct, ID: product}
		}
		if got, err := h.inUse(workspace).state.SignInConsumer(state.SourceTunnel, ""); err != nil || got != want {
			t.Errorf("a sign-in in %s is for %+v, %v, want %+v", workspace, got, err, want)
		}
	}
	noted := func(workspace string) (n int) {
		t.Helper()
		log, err := h.inUse(workspace).state.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range log {
			if e.ID == brokerlocal.HostListID {
				n++
			}
		}
		return n
	}
	is(first, "")
	planner := `{"products":[{"id":"planner","managing_app":"` + apps[first] + `"}]}`
	if out := apply(planner); !strings.Contains(out, "applied") || strings.Contains(out, "WARNING") {
		t.Errorf("applied: %s", out)
	}
	is(first, "planner")
	is(second, "")
	if a, b := noted(first), noted(second); a != 1 || b != 1 {
		t.Errorf("the change is %d and %d times in the stores' logs, want once in each", a, b)
	}
	if out := apply(planner); !strings.Contains(out, "unchanged") {
		t.Errorf("the same list again: %s", out)
	}

	h.connect(t, first, map[string][]string{"con_aaaaaaaaaaaaaaaaaaaaaaaaaa": {"default"}})
	st := h.inUse(first).st
	n, err := st.NewGeneration()
	if err != nil {
		t.Fatal(err)
	}
	app := store.App{Client: "client"}
	if _, err := st.CommitRotated(context.Background(), store.Credential{Connection: "con_aaaaaaaaaaaaaaaaaaaaaaaaaa", Slot: "default",
		Kind: store.KindOAuth2, Secret: store.NewSecret([]byte("x")), Generation: n, App: &app,
		Consents: []store.Consent{{Consumer: store.Consumer{Kind: store.ConsumerProduct, ID: "planner"}, App: app, Generation: n}}}, 0); err != nil {
		t.Fatal(err)
	}
	renamed := strings.Replace(planner, "planner", "planner-two", 1)
	if out := apply(renamed); !strings.Contains(out, "belonged to product planner, which 1 stored sign-in(s)") || !strings.Contains(out, first) ||
		strings.Contains(out, second) {
		t.Errorf("no word of the sign-in that this locks out, and where: %s", out)
	}

	// A store shows the pool's list and takes none of its own.
	own := *h
	own.dir = filepath.Join(h.dir, storesDir, first)
	shown := h.ok("pool", "host-list", "show")
	if out := own.ok("host-list", "show"); out != shown || !strings.Contains(out, "planner-two") {
		t.Errorf("the store shows %s, the pool %s", out, shown)
	}
	file := filepath.Join(t.TempDir(), "own.json")
	if err := os.WriteFile(file, []byte(`{"products":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := own.cmd("host-list", "apply", "--file", file); err == nil || !strings.Contains(err.Error(), "pool host-list apply") {
		t.Errorf("a store took a list of its own: %v", err)
	}
	is(first, "planner-two")

	h.stop(t)
	if out := h.ok("pool", "host-list", "show"); out != shown {
		t.Errorf("without the pool: %s, want %s", out, shown)
	}
	if out := apply(planner); !strings.Contains(out, "2 store(s)") {
		t.Errorf("the pool doesn't run, and nothing says that its stores couldn't be asked: %s", out)
	}
	h.start(t)
	for _, w := range []string{first, second} {
		h.tunnelOf(t, w)
		if got := noted(w); got != 3 {
			t.Errorf("%s has the change %d times in its log, want 3", w, got)
		}
	}
	is(first, "planner")
}

// A store that can't write holds up neither the command nor the others, however often the list changes meanwhile. Once it can, it
// writes down every change, though the last list is the first one again.
func TestAStoreThatHangsNotesEveryChangeLater(t *testing.T) {
	f, h := newPool(t)
	h.start(t)
	stuck, other := h.want(t, f), h.want(t, f)
	notes := func(workspace string) (n int) {
		t.Helper()
		log, err := h.inUse(workspace).state.ChangeLog(0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range log {
			if e.ID == brokerlocal.HostListID {
				n++
			}
		}
		return n
	}
	hangs, free := make(chan struct{}), make(chan struct{})
	ended := make(chan error, 1)
	go func() {
		ended <- h.inUse(stuck).st.Update(func(*store.Tx) error { close(hangs); <-free; return nil })
	}()
	<-hangs
	apps := h.status().Stores
	planner := brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", ManagingApp: apps[0].App}}}
	for i, l := range []brokerlocal.HostList{planner, {}, planner, {}} {
		began := time.Now()
		if out, err := applyPoolHostList(context.Background(), h.pool, l, 200*time.Millisecond); err != nil || !strings.Contains(out, "applied") {
			t.Fatalf("change %d: %s, %v", i, out, err)
		}
		if took := time.Since(began); took > 5*time.Second {
			t.Errorf("change %d took %v", i, took)
		}
	}
	eventually(t, "the other store has every change", func() bool { return notes(other) == 4 })
	if n := notes(stuck); n != 0 {
		t.Errorf("%d changes in the log of the store that can't write", n)
	}
	close(free)
	if err := <-ended; err != nil {
		t.Fatal(err)
	}
	eventually(t, "the store that hung has every change", func() bool { return notes(stuck) == 4 })
}

// A store that can't write down with which list it begins isn't used. Otherwise it would take the changes until its next note for
// older than itself.
func TestAStoreThatCantNoteItsFirstListStaysClosed(t *testing.T) {
	f, h := newPool(t)
	damage := func(key, value []byte) (was []byte) {
		t.Helper()
		db, err := bolt.Open(filepath.Join(h.dir, registerFile), 0o600, &bolt.Options{Timeout: time.Second})
		if err != nil {
			t.Fatal(err)
		}
		if err := errors.Join(db.Update(func(tx *bolt.Tx) error {
			b := tx.Bucket([]byte("host_lists"))
			was = bytes.Clone(b.Get(key))
			return b.Put(key, value)
		}), db.Close()); err != nil {
			t.Fatal(err)
		}
		return was
	}
	workspace, managing := f.Want(t, true)
	h.ok("pool", "managing-app", "allow", managing)
	apply := func(list string) {
		t.Helper()
		file := filepath.Join(t.TempDir(), "list.json")
		if err := os.WriteFile(file, []byte(list), 0o600); err != nil {
			t.Fatal(err)
		}
		h.ok("pool", "host-list", "apply", "--file", file)
	}
	planner := `{"products":[{"id":"planner","managing_app":"` + managing + `"}]}`
	apply(planner)
	first := binary.BigEndian.AppendUint64(nil, 1)
	good := damage(first, []byte{0xff})
	h.start(t)
	eventually(t, "the store says why it isn't used", func() bool {
		return slices.ContainsFunc(h.status().Stores, func(s pool.Status) bool {
			return s.Workspace == workspace && strings.Contains(s.Trouble, "host's list")
		})
	})
	if h.inUse(workspace) != nil {
		t.Error("the store is in use")
	}
	h.stop(t)
	damage(first, good)
	h.start(t)
	h.tunnelOf(t, workspace)
	apply(`{"products":[]}`)
	apply(planner)
	log, err := h.inUse(workspace).state.ChangeLog(0)
	if err != nil {
		t.Fatal(err)
	}
	log = slices.DeleteFunc(log, func(e brokerlocal.ChangeLogEntry) bool { return e.ID != brokerlocal.HostListID })
	if len(log) != 3 {
		t.Errorf("%d entries, want the list it began with and both changes", len(log))
	}
}

// What the command says is about the list that it replaced. One that came in between is looked at too, and when there is always
// another one nothing changes.
func TestAHostListThatChangesMeanwhile(t *testing.T) {
	_, h := newPool(t)
	h.start(t)
	reg := h.pool.reg
	app := "app_" + strings.Repeat("a", 26)
	named := func(id string) brokerlocal.HostList {
		return brokerlocal.HostList{Products: []brokerlocal.Product{{ID: id, ManagingApp: app}}}
	}
	present := func() string {
		t.Helper()
		l, err := reg.HostList()
		if err != nil {
			t.Fatal(err)
		}
		if len(l.Products) == 0 {
			return ""
		}
		return l.Products[0].ID
	}
	somebody := func(id string) {
		t.Helper()
		n, err := reg.HostListNumber()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := reg.SetHostList(named(id), n); err != nil {
			t.Fatal(err)
		}
	}
	asked := 0
	found, changed, err := replaceHostList(reg, named("mine"), func() string {
		saw := present()
		if asked++; asked == 1 {
			somebody("theirs")
		}
		return saw
	})
	if err != nil || !changed || found != "theirs" || present() != "mine" {
		t.Errorf("replaced %q, %v, %v, and now it is %q", found, changed, err, present())
	}
	asked = 0
	if _, changed, err := replaceHostList(reg, named("again"), func() string {
		asked++
		somebody([]string{"one", "two", "three"}[asked-1])
		return ""
	}); !errors.Is(err, pool.ErrListChanged) || changed || present() != "two" {
		t.Errorf("changed %v, %v, and now it is %q", changed, err, present())
	}
}

// A store whose disk hangs holds up neither the host's command nor the other stores, and isn't asked again while it hangs.
func TestAskingTheStoresWaitsForNoneForever(t *testing.T) {
	h := &poolHost{apps: map[string]*app{"wsp_a": {dir: "a"}, "wsp_b": {dir: "b"}, "wsp_c": {dir: "c"}}}
	hang := make(chan struct{})
	defer close(hang)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	got := askStores(ctx, h, func(a *app) string {
		if a.dir == "b" {
			<-hang
		}
		return a.dir
	})
	if len(got) != 2 || got["wsp_a"] != "a" || got["wsp_c"] != "c" {
		t.Errorf("answers %v", got)
	}
	busy := &app{}
	busy.hostList.scans = true
	if l := h.scanHostList(context.Background(), busy, brokerlocal.HostList{}); !errors.Is(l.err, errStillAsked) {
		t.Errorf("a store that hasn't answered yet was asked again: %v", l.err)
	}
}

// A group of pool's commands says what is in it. The check of the operations guide asks it, too.
func TestHelpOfThePoolsCommands(t *testing.T) {
	h := &testPool{t: t, dir: t.TempDir()}
	for _, args := range [][]string{{"pool", "--help"}, {"pool", "host-list", "--help"}} {
		if out, err := h.cmd(args...); err != nil || !strings.Contains(out, "host-list show | apply") {
			t.Errorf("%v: %v\n%s", args, err, out)
		}
	}
}
