package ceiling_test

import (
	"fmt"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/pkg/manifest"
)

func TestPoolQuietStoreGetsNextRefill(t *testing.T) {
	for _, class := range []string{"call", "poll", "background"} {
		t.Run(class, func(t *testing.T) {
			root := ceiling.NewPoolGroups()
			noisy, quiet := root.ForStore("noisy"), root.ForStore("quiet")
			m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 10}}}
			for _, g := range []*ceiling.Groups{noisy, quiet} {
				g.SharedApp("same_connection", true)
				g.Share("same_connection", "service\x00app\x00team")
			}
			at := t0
			take := func(g *ceiling.Groups) bool {
				switch class {
				case "call":
					return g.Call("same_connection", m, "core", at) == nil
				case "background":
					return g.Background("same_connection", m, "core", 1, at) == nil
				default:
					ok, _ := g.Poll("same_connection", m, "core", 1, true, at)
					return ok
				}
			}
			for range 200 {
				take(noisy)
			}
			if take(quiet) {
				t.Fatal("independent burst in quiet store")
			}
			served := false
			for range 40 { // 2 seconds at 10 requests/second, despite 100 noisy retries per tick.
				at = at.Add(50 * time.Millisecond)
				for range 100 {
					take(noisy)
				}
				if take(quiet) {
					served = true
					break
				}
			}
			if !served {
				t.Fatal("quiet store waited more than two seconds")
			}
		})
	}
}

func TestPoolCooldownAndNamespace(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("a"), root.ForStore("b")
	m := groupManifest()
	for _, g := range []*ceiling.Groups{a, b} {
		g.SharedApp("con", true)
		g.Share("con", "service\x00app\x00team")
	}
	a.Cooldown("con", "core", t0.Add(time.Minute))
	if w := ceiling.RetryAfter(b.Call("con", m, "core", t0)); w != time.Minute {
		t.Fatalf("wait %v", w)
	}
	b.Share("con", "service\x00app\x00another_team")
	if err := b.Call("con", m, "core", t0); err != nil {
		t.Fatal(err)
	}
	other := ceiling.NewPoolGroups().ForStore("a")
	other.SharedApp("con", true)
	other.Share("con", "service\x00app\x00team")
	if err := other.Call("con", m, "core", t0); err != nil {
		t.Fatal(err)
	}
}

// A store with many connections gets one waiting turn, not one ahead of the quiet store for each connection.
func TestPoolManyConnectionsCannotMultiplyStoreTurns(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("noisy"), root.ForStore("quiet")
	m := groupManifest()
	bind := func(g *ceiling.Groups, con string) { g.SharedApp(con, true); g.Share(con, "service\x00app\x00team") }
	bind(a, "first")
	bind(b, "quiet")
	for range 10 {
		if err := a.Call("first", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	_ = a.Call("first", m, "core", t0)
	_ = b.Call("quiet", m, "core", t0)
	for i := range 100 {
		con := fmt.Sprint(i)
		bind(a, con)
		if err := a.Call(con, m, "core", t0); err == nil {
			t.Fatal("new connection bypassed shared budget")
		}
	}
	for second := 1; second <= 2; second++ {
		at := t0.Add(time.Duration(second) * time.Second)
		for i := range 100 {
			_ = a.Call(fmt.Sprint(i), m, "core", at)
		}
		if err := b.Call("quiet", m, "core", at); err == nil {
			return
		}
	}
	t.Fatal("quiet store still waits after two refill turns")
}

// Connection ceilings remain local; neither a smaller ceiling nor a closing store resets the provider's bucket.
func TestPoolKeepsProviderRateAcrossStoreCeilingsAndClose(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("a"), root.ForStore("b")
	published := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 2}}}
	narrow := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 0.01, Burst: 1}}}
	for _, g := range []*ceiling.Groups{a, b} {
		g.SharedApp("con", true)
		g.Share("con", "service\x00app\x00team")
		g.Provider("con", published)
	}
	if err := a.Call("con", narrow, "core", t0); err != nil {
		t.Fatal(err)
	}
	if err := b.Call("con", published, "core", t0); err != nil {
		t.Fatal("a's narrower ceiling applied to b")
	}
	if err := b.Call("con", published, "core", t0); err == nil {
		t.Fatal("provider burst exceeded")
	}
	a.Cooldown("con", "core", t0.Add(time.Minute))
	a.ForgetStore()
	a.SharedApp("con", true)
	a.Share("con", "service\x00app\x00team")
	a.Provider("con", published)
	if wait := ceiling.RetryAfter(a.Call("con", published, "core", t0)); wait != time.Minute {
		t.Fatalf("reopened store lost shared wait: %v", wait)
	}
}

// Account-based quotas in ordinary brokers and in different pool stores keep their original independence.
func TestPoolDoesNotCombineAccountBudgets(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("a"), root.ForStore("b")
	m := groupManifest()
	for _, g := range []*ceiling.Groups{a, b} {
		g.Share("con", "service\x00account")
	}
	for range 10 {
		if err := a.Call("con", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := b.Call("con", m, "core", t0); err != nil {
		t.Fatal("other store's account budget combined")
	}
}

// Reopening a store keeps provider debt, without carrying its already counted calls into that debt a second time.
func TestPoolReopenDoesNotChargeSharedBucketTwice(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a := root.ForStore("a")
	m := groupManifest()
	bind := func() { a.SharedApp("con", true); a.Share("con", "service\x00app\x00team") }
	bind()
	for range 10 {
		if err := a.Call("con", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	a.ForgetStore()
	bind()
	if err := a.Call("con", m, "core", t0); err == nil {
		t.Fatal("reopening started a new provider burst")
	}
	if err := a.Call("con", m, "core", t0.Add(time.Second)); err != nil {
		t.Fatal("earlier calls charged twice on reopen:", err)
	}
}

// A store at its own ceiling cannot keep a refill turn while another store is ready.
func TestPoolUnreadyStoreYieldsItsTurn(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("a"), root.ForStore("b")
	m := groupManifest()
	narrow := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 0.01, Burst: 1}}}
	for _, g := range []*ceiling.Groups{a, b} {
		g.SharedApp("con", true)
		g.Share("con", "service\x00app\x00team")
		g.Provider("con", m)
	}
	if err := a.Call("con", narrow, "core", t0); err != nil {
		t.Fatal(err)
	}
	for range 9 {
		if err := b.Call("con", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	for range 100 {
		_ = a.Call("con", narrow, "core", t0)
	}
	_ = b.Call("con", m, "core", t0)
	for range 100 {
		_ = a.Call("con", narrow, "core", t0.Add(time.Second))
	}
	if err := b.Call("con", m, "core", t0.Add(time.Second)); err != nil {
		t.Fatal("ready store blocked by another store's own ceiling:", err)
	}
}

// Active stores retain their place over a round longer than the abandoned-turn grace.
func TestPoolQuietStoreWaitsAtMostOneRound(t *testing.T) {
	root := ceiling.NewPoolGroups()
	m := groupManifest()
	var noisy []*ceiling.Groups
	for i := range 9 {
		g := root.ForStore(fmt.Sprint(i))
		g.SharedApp("con", true)
		g.Share("con", "service\x00app\x00team")
		noisy = append(noisy, g)
	}
	quiet := root.ForStore("quiet")
	quiet.SharedApp("con", true)
	quiet.Share("con", "service\x00app\x00team")
	for range 10 {
		_ = noisy[0].Call("con", m, "core", t0)
	}
	for _, g := range noisy {
		_ = g.Call("con", m, "core", t0)
	}
	_ = quiet.Call("con", m, "core", t0)
	for second := 1; second <= 10; second++ {
		at := t0.Add(time.Duration(second) * time.Second)
		for _, g := range noisy {
			for range 100 {
				_ = g.Call("con", m, "core", at)
			}
		}
		if err := quiet.Call("con", m, "core", at); err == nil {
			return
		}
	}
	t.Fatal("quiet store waited more than ten seconds behind nine busy stores at one request/second")
}

// Other stores' connection churn must not start a partly spent provider budget full again.
func TestPoolEvictionKeepsSpentProviderAllowance(t *testing.T) {
	root := ceiling.NewPoolGroups()
	quiet, noisy := root.ForStore("quiet"), root.ForStore("noisy")
	m := groupManifest()
	quiet.SharedApp("con", true)
	quiet.Share("con", "service\x00quiet-app\x00team")
	if err := quiet.Call("con", m, "core", t0); err != nil {
		t.Fatal(err)
	}
	for i := range 5001 {
		con := fmt.Sprint(i)
		noisy.SharedApp(con, true)
		noisy.Share(con, "service\x00app-"+con+"\x00team")
		if _, err := noisy.CallWithin(con, m, "core", 9, "", t0, 0); err != nil {
			t.Fatal(err)
		}
	}
	for range 9 {
		if err := quiet.Call("con", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	if err := quiet.Call("con", m, "core", t0); err == nil {
		t.Fatal("connection churn reset the provider's spent allowance")
	}
}

// With a one-request provider burst, a background read still leaves a refill to an ordinary call already waiting.
func TestPoolSmallBurstLeavesWaitingCall(t *testing.T) {
	root := ceiling.NewPoolGroups()
	a, b, background := root.ForStore("a"), root.ForStore("b"), root.ForStore("background")
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1, Burst: 1}}}
	for _, g := range []*ceiling.Groups{a, b, background} {
		g.SharedApp("con", true)
		g.Share("con", "service\x00app\x00team")
	}
	if err := a.Call("con", m, "core", t0); err != nil {
		t.Fatal(err)
	}
	if err := b.Call("con", m, "core", t0); err == nil {
		t.Fatal("call got an independent burst")
	}
	if err := background.Background("con", m, "core", 1, t0.Add(time.Second)); err == nil {
		t.Fatal("background read took the refill of a waiting ordinary call")
	}
	if err := b.Call("con", m, "core", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}
