package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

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

// A store whose disk hangs holds up neither the host's command nor the other stores.
func TestAskingTheStoresWaitsForNoneForever(t *testing.T) {
	h := &poolHost{apps: map[string]*app{"wsp_a": {dir: "a"}, "wsp_b": {dir: "b"}, "wsp_c": {dir: "c"}}}
	hang := make(chan struct{})
	defer close(hang)
	got := askStores(h, 100*time.Millisecond, func(a *app) string {
		if a.dir == "b" {
			<-hang
		}
		return a.dir
	})
	if len(got) != 2 || got["wsp_a"] != "a" || got["wsp_c"] != "c" {
		t.Errorf("answers %v", got)
	}
}
