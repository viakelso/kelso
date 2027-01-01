package events

import (
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// device is a program of the workspace's owner, signed in by itself; stated: its person said that no AI agent is behind it.
func (w *world) device(stated bool) core.Principal {
	p := w.user(w.owner, "")
	p.WithoutAgent = stated
	w.family(&p, p.Scopes...)
	return p
}

// state makes or takes back the statement for a device, as its person does on Devices, and lets the watches hear of it.
func (w *world) state(p core.Principal, on bool) {
	p.WithoutAgent = on
	w.holders[p.Family] = p
	w.round()
}

// told is what the broker heard last of each source, and the order of all it heard after the first from proposals.
func (w *world) told(from int) (last map[core.SourceID]brokerlocal.SourceRecord, order []core.SourceID) {
	w.t.Helper()
	last = map[core.SourceID]brokerlocal.SourceRecord{}
	for _, c := range w.tunnel.proposals()[from:] {
		rec, err := brokerlocal.DecodeSource(c.GetObject())
		if err != nil {
			w.t.Fatal(err)
		}
		last[core.SourceID(rec.ID)] = rec
		order = append(order, core.SourceID(rec.ID))
	}
	return last, order
}

// ruled gives the service a rule that keeps agents off its API in so long from now.
func (w *world) ruled(in time.Duration) {
	w.t.Helper()
	k, err := w.kinds.Kind("gitlab", 1, testKind)
	if err != nil {
		w.t.Fatal(err)
	}
	k.Manifest.ProviderRules = []manifest.ProviderRule{{Use: grant.UseAgent, Way: manifest.WayTool, Provider: "Demo",
		From: w.clock.Now().Add(in).Format(time.RFC3339), URL: "https://demo.example/terms"}}
}

func (w *world) got(p core.Principal, id core.WatchID) core.Watch {
	w.t.Helper()
	wt, err := w.watches.Get(w.ctx, p, id)
	if err != nil {
		w.t.Fatal(err)
	}
	return wt
}

// Where the service has a rule about agents, a watch reads for the use of the device that has it, and the broker is told. When the statement is taken back or made, the
// source goes on where it is, for the other use: a new one would lose what happens in between.
func TestAWatchReadsForTheUseOfItsOwner(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	p := w.device(true)
	wt := w.mustCreate(p, w.subscription(p, "full"), project42, "issue.updated")
	for i, without := range []bool{true, false, true} {
		want := core.UseAgent
		if without {
			want = core.UseWithoutAgent
		}
		if i > 0 {
			w.state(p, without)
		}
		w.sync()
		last, _ := w.told(0)
		if rec := last[wt.Source]; rec.WithoutAgent != without {
			t.Errorf("step %d: the broker reads for %s, want %s", i, rec.Use(), want)
		}
		if got := w.got(p, wt.ID); got.Source != wt.Source || got.Use != want || got.Status != core.WatchActive {
			t.Errorf("step %d: %+v, want %s on %s", i, got, want, wt.Source)
		}
	}
	w.round()
	if n := len(w.audited(EventWatchUpdated)); n != 2 {
		t.Errorf("%d entries for two changes", n)
	}
	if e := w.audited(core.EventWatchCreated); len(e) != 1 || e[0].Fields["use"] != "without_agent" {
		t.Errorf("the entry of the new watch: %+v", e)
	}
}

// Two devices of one person that watch the same share a source only while they have the same use, so that a rule about agents
// ends nobody else's watch.
func TestDevicesShareASourceOnlyForOneUse(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	a, b := w.device(false), w.device(false)
	sub := func(p core.Principal) core.SubscriptionID { return w.subscription(p, "full") }
	wa, wb := w.mustCreate(a, sub(a), project42, "issue.updated"), w.mustCreate(b, sub(b), project42, "issue.updated")
	if wa.Source != wb.Source {
		t.Fatal("two sources for one use")
	}
	w.state(b, true)
	w.sync()
	sa, sb := w.got(a, wa.ID).Source, w.got(b, wb.ID).Source
	last, _ := w.told(0)
	if sa != wa.Source || sb == sa || last[sa].WithoutAgent || !last[sb].WithoutAgent {
		t.Fatalf("after the statement for one: %s for %s, %s for %s", sa, last[sa].Use(), sb, last[sb].Use())
	}
	w.state(a, true)
	w.sync()
	last, _ = w.told(0)
	if got := w.got(a, wa.ID).Source; got != sb || w.liveSources() != 1 || !last[sa].Removal() {
		t.Errorf("after the statement for both: %s, want %s; %d sources", got, sb, w.liveSources())
	}
}

// Without a rule of the service about agents the use makes no difference to the sources: two watches of different uses take one place
// of the connection, nothing new is told to the broker, one from before the use will do, and a changed statement pauses nobody. Once the
// manifest has a rule, also with a later date, the next round gives each its own.
func TestUsesShareASourceWithoutARule(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	w.sources.cfg.PerConnection = 1
	w.tunnel.NoUse = true
	a, b := w.device(false), w.device(true)
	wb := w.mustCreate(b, w.subscription(b, "full"), project42, "issue.updated")
	wa := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	w.sync()
	from := len(w.tunnel.proposals())
	check := func(when string, p core.Principal, id core.WatchID, use core.Use) {
		t.Helper()
		got := w.got(p, id)
		if got.Status != core.WatchActive || got.Source != wb.Source || got.Use != use || got.SourceStatus != core.SourceActive || got.SourceReason != "" {
			t.Errorf("%s: %+v, want %s on %s", when, got, use, wb.Source)
		}
	}
	check("new", a, wa.ID, core.UseAgent)
	check("new", b, wb.ID, core.UseWithoutAgent)
	w.state(a, true)
	w.state(b, false)
	w.activate(2)
	w.round()
	w.sync()
	check("after the statements", a, wa.ID, core.UseWithoutAgent)
	check("after the statements", b, wb.ID, core.UseAgent)
	if n := len(w.tunnel.proposals()); n != from || w.source(wb.Source).WithoutAgent {
		t.Errorf("%d proposals for a use that changes nothing", n-from)
	}

	w.sources.cfg.PerConnection, w.tunnel.NoUse = 2, false
	w.ruled(30 * 24 * time.Hour)
	w.round()
	w.sync()
	sa, sb := w.got(a, wa.ID).Source, w.got(b, wb.ID).Source
	if last, _ := w.told(0); sb != wb.Source || sa == sb || last[sb].WithoutAgent || !last[sa].WithoutAgent {
		t.Errorf("once there is a rule: %s for %s, %s for %s", sa, last[sa].Use(), sb, last[sb].Use())
	}
}

// A broker from before the use can't be told of it. Until its update a watch without an agent reads as an agent's, and says why it has no
// source of its own. One with a source that the broker knows goes on, and is renewed.
func TestAWatchsUseWaitsForTheBroker(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	a, b, c, d := w.device(false), w.device(true), w.device(false), w.device(true)
	first := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	known := w.mustCreate(d, w.subscription(d, "full"), map[string]any{"project": 44}, "issue.updated")
	w.sync()
	w.tunnel.NoUse = true
	from := len(w.tunnel.proposals())
	fresh := w.mustCreate(b, w.subscription(b, "full"), map[string]any{"project": 43}, "issue.updated")
	twin := w.mustCreate(c, w.subscription(c, "full"), project42, "issue.updated")
	w.state(a, true)
	w.sync()
	if last, _ := w.told(from); len(last) != 1 || last[fresh.Source].WithoutAgent {
		t.Fatalf("the older broker was told %+v", last)
	}
	for _, x := range []core.Watch{w.got(b, fresh.ID), w.got(a, first.ID)} {
		if x.Status != core.WatchActive || x.SourceStatus != core.SourceActive || x.SourceReason != "broker_outdated" {
			t.Errorf("a watch without an agent: %s, %s %s", x.Status, x.SourceStatus, x.SourceReason)
		}
	}
	for _, x := range []core.Watch{w.got(c, twin.ID), w.got(d, known.ID)} {
		if x.SourceStatus != core.SourceActive || x.SourceReason != "" {
			t.Errorf("a watch that lacks nothing: %s %s", x.SourceStatus, x.SourceReason)
		}
	}
	w.clock.Advance(RenewEvery + time.Minute)
	if err := w.sources.Renew(w.ctx, w.wsp); err != nil {
		t.Fatal(err)
	}
	if !slices.ContainsFunc(w.tunnel.Renewals, func(r *brokerv1.SourceRenew) bool { return r.GetSourceId() == string(known.Source) }) {
		t.Error("the source it has isn't renewed")
	}

	w.tunnel.NoUse = false
	w.round()
	w.sync()
	last, _ := w.told(from)
	own := w.got(a, first.ID)
	if own.Source == first.Source || !last[own.Source].WithoutAgent || !last[fresh.Source].WithoutAgent || w.source(first.Source).WithoutAgent {
		t.Errorf("the updated broker got %+v", last)
	}
	for _, x := range []core.Watch{own, w.got(b, fresh.ID)} {
		if x.SourceReason != "" {
			t.Errorf("after the update: %s", x.SourceReason)
		}
	}
}

// A source that gets the other use makes room under its key for a new one. The broker is told of them in this order, or it would take the
// new one for the other and refuse it.
func TestTheBrokerHearsOfAChangedUseFirst(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	a, c := w.device(false), w.device(false)
	old := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	w.sync()
	from := len(w.tunnel.proposals())
	w.tunnel.Mute = true // it hears of both only later
	w.state(a, true)
	w.clock.Advance(time.Second)
	twin := w.mustCreate(c, w.subscription(c, "full"), project42, "issue.updated")
	w.clock.Advance(time.Second)
	w.mustCreate(a, w.subscription(a, "full"), project42, "issue.commented") // changes the old one last
	w.sources.Wait()
	w.tunnel.Mute = false
	w.sync()
	w.sync()
	last, order := w.told(from)
	if twin.Source == old.Source || !last[old.Source].WithoutAgent || last[twin.Source].WithoutAgent ||
		slices.Index(order, old.Source) > slices.Index(order, twin.Source) {
		t.Errorf("the broker heard %v: %+v", order, last)
	}
}

// Where the service has a rule about agents but the connection no room for one more source, watches of both uses go on sharing one and say
// why, until the rule's date. The source counts as an agent's meanwhile. From the date on the agents' are paused with the rule as their
// reason, so that the others go on.
func TestAUseWithoutRoomForASource(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	w.sources.cfg.PerConnection = 2
	p43 := map[string]any{"project": 43}
	a, b := w.device(false), w.device(false)
	wa, wb := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated"), w.mustCreate(b, w.subscription(b, "full"), project42, "issue.updated")
	other := w.mustCreate(a, w.subscription(a, "full"), p43, "issue.updated")
	w.sync()
	waits := func(when string, p core.Principal, id core.WatchID, on core.SourceID) {
		t.Helper()
		if got := w.got(p, id); got.Status != core.WatchActive || got.Source != on || got.SourceReason != "no_own_source" {
			t.Errorf("%s: %s %s on %s, reason %q", when, got.Status, got.PausedReason, got.Source, got.SourceReason)
		}
	}
	w.state(b, true)
	w.round()
	waits("without room", b, wb.ID, wa.Source)
	if n := len(w.audited(EventWatchUpdated)); n != 0 {
		t.Errorf("%d entries for a watch that stays where it is", n)
	}
	if w.source(wa.Source).WithoutAgent {
		t.Error("an agent's source reads for another use")
	}
	c := w.device(true)
	wc := w.mustCreate(c, w.subscription(c, "full"), project42, "issue.updated")
	waits("a new one", c, wc.ID, wa.Source)
	if err := w.watches.Delete(w.ctx, a, other.ID); err != nil {
		t.Fatal(err)
	}
	w.round()
	own := w.got(b, wb.ID)
	if own.Status != core.WatchActive || own.Source == wa.Source || !w.source(own.Source).WithoutAgent || own.SourceReason == "no_own_source" {
		t.Fatalf("with room again: %+v", own)
	}

	w.state(a, true) // all on one source again, without an agent
	w.mustCreate(a, w.subscription(a, "full"), p43, "issue.updated")
	w.sync()
	since := func() (at time.Time) {
		w.q(func(q *store.Queries) error {
			rows, err := q.WatchGet(w.ctx, string(w.wsp), string(wb.ID))
			if err == nil && len(rows) == 1 && rows[0].ActiveSince != nil {
				at = *rows[0].ActiveSince
			}
			return err
		})
		return at
	}
	from := since()
	w.clock.Advance(time.Minute)
	w.state(b, false)
	w.sync()
	if at := since(); from.IsZero() || !at.Equal(from) {
		t.Errorf("a watch that stays on its source reads by it since %s, want %s", at, from)
	}
	// The source counts as an agent's from now on, at the broker too: if the gateway is down on the day, the broker ends its polls.
	if last, _ := w.told(0); w.source(own.Source).WithoutAgent || last[own.Source].WithoutAgent {
		t.Error("a source that an agent's watch reads by says that no agent is behind it")
	}
	if got := w.got(b, wb.ID); got.Source != own.Source || got.Use != core.UseAgent || got.SourceReason != "" {
		t.Errorf("an agent's before the date: %+v", got)
	}
	waits("the other before the date", a, wa.ID, own.Source)
	if got := w.got(a, wa.ID); got.Use != core.UseWithoutAgent {
		t.Errorf("its use: %s", got.Use)
	}
	w.clock.Advance(24 * time.Hour)
	w.round()
	w.sync()
	if st, r := w.status(b, wb.ID); st != core.WatchPaused || r != core.PauseProviderRule {
		t.Errorf("an agent's watch on a source for others: %s %s", st, r)
	}
	last, _ := w.told(0)
	if got := w.got(a, wa.ID); got.Status != core.WatchActive || got.Source != own.Source || got.SourceReason != "" || !last[own.Source].WithoutAgent {
		t.Errorf("the other watch goes on where it was: %+v", got)
	}

	// The reason for the pause is gone once its person states that no agent is behind it. A pause of a person's own stays.
	w.round()
	if st, r := w.status(b, wb.ID); st != core.WatchPaused || r != core.PauseProviderRule {
		t.Errorf("without a statement: %s %s", st, r)
	}
	if _, err := w.watches.Pause(w.ctx, c, wc.ID); err != nil {
		t.Fatal(err)
	}
	w.state(c, false)
	w.state(c, true)
	if st, r := w.status(c, wc.ID); st != core.WatchPaused || r != core.PauseUser {
		t.Errorf("one that its owner paused: %s %s", st, r)
	}
	w.state(b, true)
	if got := w.got(b, wb.ID); got.Status != core.WatchActive || got.Use != core.UseWithoutAgent || got.Source != own.Source {
		t.Errorf("after the statement: %+v", got)
	}
}

// A watch whose reason for the pause is gone, but that finds no room, is tried again every round.
func TestAStatementWaitsForRoom(t *testing.T) {
	w := newWorld(t)
	w.ruled(time.Hour)
	w.activate(1)
	w.sources.cfg.PerConnection = 1
	a := w.device(false)
	wa := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	w.sync()
	w.clock.Advance(time.Hour)
	w.q(func(q *store.Queries) error {
		return q.SourceSetState(w.ctx, store.SourceSetStateParams{Status: string(core.SourceFailing), Reason: string(grant.RefusalProviderRule),
			Now: w.clock.Now(), WorkspaceID: string(w.wsp), ID: string(wa.Source)})
	})
	w.clock.Advance(SourceFailingGrace + time.Minute)
	w.round()
	b := w.device(true)
	other := w.mustCreate(b, w.subscription(b, "full"), map[string]any{"project": 43}, "issue.updated") // takes the only place
	w.state(a, true)
	if got := w.got(a, wa.ID); got.Status != core.WatchPaused || got.PausedReason != core.PauseNoRoom || got.Use != core.UseWithoutAgent {
		t.Errorf("without room: %+v", got)
	}
	if err := w.watches.Delete(w.ctx, b, other.ID); err != nil {
		t.Fatal(err)
	}
	w.round()
	if st, r := w.status(a, wa.ID); st != core.WatchActive {
		t.Errorf("with room: %s %s", st, r)
	}
}

// tight is a connection whose poll budget has no room for a third fast source: an agent's slow watch and a fast one without an agent
// on the same issues, and a fast and a slow one on others.
func (w *world) tight() (a, b core.Principal, wa, wb, slow core.Watch) {
	w.t.Helper()
	a, b = w.device(false), w.device(true)
	sub := w.subscription(a, "full")
	wa = w.mustCreate(a, sub, project42, "issue.updated")
	wb = w.mustCreate(b, w.subscription(b, "full"), project42, "issue.commented")
	w.mustCreate(a, sub, map[string]any{"project": 43}, "issue.commented")
	slow = w.mustCreate(a, sub, map[string]any{"project": 44}, "issue.updated")
	w.sync()
	if wa.Source == wb.Source || wa.CapS <= wb.CapS {
		w.t.Fatalf("%s at %d s and %s at %d s", wa.Source, wa.CapS, wb.Source, wb.CapS)
	}
	return a, b, wa, wb, slow
}

// The last watch on a source that joins another one, which has to poll faster for it, needs no room for both: its old source goes.
func TestTheLastWatchOfASourceLeavesItsRoom(t *testing.T) {
	w := newWorld(t)
	w.ruled(30 * 24 * time.Hour)
	w.activate(1)
	_, b, wa, wb, _ := w.tight()
	w.state(b, false)
	if got := w.got(b, wb.ID); got.Status != core.WatchActive || got.Source != wa.Source || got.Use != core.UseAgent {
		t.Errorf("after the statement was taken back: %+v", got)
	}
	if capS := w.source(wa.Source).CapS; int(capS) != wb.CapS {
		t.Errorf("the source of both polls within %d s, want %d", capS, wb.CapS)
	}
}

// Without room for the move, an agent's watch waits for room and says so, and goes on once there is some. The service's rule is the
// reason only from its date on.
func TestAnAgentWaitsForRoom(t *testing.T) {
	for _, room := range []bool{true, false} {
		w := newWorld(t)
		w.ruled(24 * time.Hour)
		w.activate(1)
		a, b, wa, wb, slow := w.tight()
		c := w.device(true)
		wc := w.mustCreate(c, w.subscription(c, "full"), project42, "issue.commented") // so b's old source stays
		w.sync()
		w.state(b, false)
		w.round()
		if st, r := w.status(b, wb.ID); st != core.WatchPaused || r != core.PauseNoRoom {
			t.Fatalf("without room: %s %s", st, r)
		}
		if n := len(w.audited(core.EventWatchPaused)); n != 1 {
			t.Errorf("%d entries for one pause", n)
		}
		if got := w.got(c, wc.ID); got.Status != core.WatchActive || got.Source != wb.Source || got.SourceReason == "no_own_source" {
			t.Errorf("the one that stayed: %+v", got)
		}
		if room {
			if err := w.watches.Delete(w.ctx, a, slow.ID); err != nil {
				t.Fatal(err)
			}
			// It is tried every round, also when nothing but the room has changed since it was last decided.
			now, err := w.watches.present(w.ctx, w.wsp)
			if err != nil {
				t.Fatal(err)
			}
			w.q(func(q *store.Queries) error {
				return q.WatchSetEvaluated(w.ctx, store.WatchSetEvaluatedParams{PolicyDecision: []byte(`{}`), PolicyVersion: now.under,
					Now: w.clock.Now(), WorkspaceID: string(w.wsp), ID: string(wb.ID)})
			})
			w.round()
			if got := w.got(b, wb.ID); got.Status != core.WatchActive || got.Source != wa.Source {
				t.Errorf("with room: %+v", got)
			}
			continue
		}
		w.clock.Advance(24 * time.Hour)
		w.round()
		if st, r := w.status(b, wb.ID); st != core.WatchPaused || r != core.PauseProviderRule {
			t.Errorf("from the date on: %s %s", st, r)
		}
		w.state(b, true)
		if got := w.got(b, wb.ID); got.Status != core.WatchActive || got.Source != wc.Source {
			t.Errorf("after the statement: %+v", got)
		}
	}
}

// One that waits for room and that the policy refuses meanwhile says that, and the next policy that allows it takes it up again.
func TestThePolicyRefusesAWatchThatWaitsForRoom(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	a, b, _, wb, slow := w.tight()
	c := w.device(true)
	w.mustCreate(c, w.subscription(c, "full"), project42, "issue.commented")
	w.state(b, false)
	w.denyUnder(w.activate(2))
	w.round()
	if st, r := w.status(b, wb.ID); st != core.WatchPaused || r != core.PausePolicy {
		t.Errorf("refused: %s %s", st, r)
	}
	if err := w.watches.Delete(w.ctx, a, slow.ID); err != nil {
		t.Fatal(err)
	}
	w.activate(3)
	w.round()
	if st, r := w.status(b, wb.ID); st != core.WatchActive { // the policy had refused the others too, so the sources are new
		t.Errorf("allowed again: %s %s", st, r)
	}
}

// A new watch of an agent that finds no room for its own source joins one without an agent, which counts as an agent's as long as it does.
func TestAnAgentJoinsASourceWithoutRoom(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	w.sources.cfg.PerConnection = 1
	a, b := w.device(false), w.device(true)
	wb := w.mustCreate(b, w.subscription(b, "full"), project42, "issue.updated")
	w.sync()
	check := func(when string, without bool, reason string) {
		t.Helper()
		w.sync()
		last, _ := w.told(0)
		got := w.got(b, wb.ID)
		if last[wb.Source].WithoutAgent != without || w.source(wb.Source).WithoutAgent != without || got.Source != wb.Source ||
			got.Use != core.UseWithoutAgent || got.SourceReason != reason {
			t.Errorf("%s: the broker reads for %s; %+v", when, last[wb.Source].Use(), got)
		}
	}
	check("alone", true, "")
	wa := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	if wa.Source != wb.Source {
		t.Fatalf("it reads from %s", wa.Source)
	}
	check("joined", false, "no_own_source")
	w.round()
	check("after a round", false, "no_own_source")
	if err := w.watches.Delete(w.ctx, a, wa.ID); err != nil {
		t.Fatal(err)
	}
	w.round()
	check("alone again", true, "")
}

// What a rule ends says so once its source has failed for the grace period, and a watch without an agent that is only waiting for a source of
// its own isn't paused for it.
func TestPausedByARule(t *testing.T) {
	w := newWorld(t)
	w.ruled(time.Hour)
	w.activate(1)
	w.tunnel.NoUse = true // the broker can't read for both
	a, b := w.device(false), w.device(true)
	wa := w.mustCreate(a, w.subscription(a, "full"), project42, "issue.updated")
	wb := w.mustCreate(b, w.subscription(b, "full"), project42, "issue.updated")
	w.sync()
	w.clock.Advance(time.Hour)
	w.q(func(q *store.Queries) error {
		return q.SourceSetState(w.ctx, store.SourceSetStateParams{Status: string(core.SourceFailing), Reason: string(grant.RefusalProviderRule),
			Now: w.clock.Now(), WorkspaceID: string(w.wsp), ID: string(wa.Source)})
	})
	w.clock.Advance(SourceFailingGrace + time.Minute)
	w.round()
	if st, r := w.status(a, wa.ID); st != core.WatchPaused || r != core.PauseProviderRule {
		t.Errorf("the agent's: %s %s", st, r)
	}
	if st, r := w.status(b, wb.ID); st != core.WatchActive {
		t.Errorf("the other: %s %s", st, r)
	}
	w.tunnel.NoUse = false
	w.round() // alone on the source now, it takes it over
	if got := w.got(b, wb.ID); got.Source != wa.Source || !w.source(wa.Source).WithoutAgent {
		t.Errorf("alone on it: %+v", got)
	}
}

// Once a rule of the service holds, an agent's watch isn't created, and the refusal says whose rule it is and what the person can do.
// One from before stays, and its source says why nothing comes; what it read before waits, and a watch without an agent isn't touched.
func TestAWatchUnderAProvidersRule(t *testing.T) {
	w := newWorld(t)
	w.activate(1)
	w.ruled(time.Hour)
	p, stated := w.device(false), w.device(true)
	sub := w.subscription(p, "full")
	before := w.mustCreate(p, sub, project42, "issue.updated")
	may := func(r core.Principal) (Verdict, error) { return w.watches.Deliverable(w.ctx, r, sub, before.Source) }
	if v, err := may(p); v != Allow || err != nil {
		t.Fatalf("before the rule: %v %v", v, err)
	}
	w.clock.Advance(time.Hour)
	if v, err := may(p); v != Hold || codeOf(err) != problem.ProviderRule || !strings.Contains(detailOf(err), "https://demo.example/terms") {
		t.Errorf("what was read before, for an agent: %v %v", v, err)
	}
	storetest.SetConsents(t, w.db, string(w.wsp), string(w.con), "default", storetest.Consents(true, "app_planner"))
	if v, err := may(p); v != Withhold || codeOf(err) != problem.UseNotPermitted {
		t.Errorf("withdrawn under the rule: %v %v", v, err)
	}
	storetest.DropConsents(t, w.db, string(w.con))
	asStated := p
	asStated.WithoutAgent = true
	if v, err := may(asStated); v != Allow || err != nil {
		t.Errorf("without an agent: %v %v", v, err)
	}
	_, err := w.create(p, sub, map[string]any{"project": 43}, "issue.updated")
	if codeOf(err) != problem.ProviderRule {
		t.Fatalf("an agent's watch: %v", err)
	}
	for _, s := range []string{"Demo", "https://demo.example/terms", "can state that in kelso"} {
		if !strings.Contains(detailOf(err), s) {
			t.Errorf("the refusal %q doesn't say %q", detailOf(err), s)
		}
	}
	if n := w.liveSources(); n != 1 {
		t.Errorf("%d sources after the refusal", n)
	}
	w.mustCreate(stated, w.subscription(stated, "full"), map[string]any{"project": 43}, "issue.updated")
	w.activate(2)
	w.round()
	if st, r := w.status(p, before.ID); st != core.WatchActive {
		t.Errorf("the watch from before: %s %s", st, r)
	}
}

// A source that goes on for the other use keeps the time since when it covers. A watch that gets another source covers from then
// on, even if that one covered before: what it found earlier didn't go to this watch.
func TestCoveringWhenTheUseChanges(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	a, b, c := w.device(false), w.device(false), w.device(true)
	watch := func(p core.Principal) fed {
		sub := w.subscription(p, "full")
		return fed{world: w, p: p, sub: sub, wt: w.mustCreate(p, sub, project42, "issue.updated")}
	}
	fa, fb, fc := watch(a), watch(b), watch(c)
	w.sync()
	first := fa.later()
	fa.reports(StateOK, new(true))
	fc.reports(StateOK, new(true))
	fb.wants("before the change", fb.wt.ID, first)

	moved := fb.later()
	w.state(b, true)
	w.sync()
	if got := w.got(b, fb.wt.ID).Source; got != fc.wt.Source {
		t.Fatalf("it reads from %s, want %s", got, fc.wt.Source)
	}
	fb.wants("moved", fb.wt.ID, moved)
	fa.wants("the one that stays", fa.wt.ID, first)
	fc.wants("the one it joins", fc.wt.ID, first)

	fb.later()
	w.state(b, false)
	w.state(c, false)
	w.sync()
	w.state(a, true)
	w.sync()
	if got := w.got(a, fa.wt.ID).Source; got == fa.wt.Source {
		t.Fatal("the last one has no source of its own")
	}
	fa.wants("a source of its own, before its first report", fa.wt.ID, time.Time{})
}

func TestCoveringOfASourceThatChangesItsUse(t *testing.T) {
	w := newWorld(t)
	w.ruled(24 * time.Hour)
	w.activate(1)
	p := w.device(false)
	sub := w.subscription(p, "full")
	f := fed{world: w, p: p, sub: sub, wt: w.mustCreate(p, sub, project42, "issue.updated")}
	w.sync()
	since := f.later()
	f.reports(StateOK, new(true))
	f.later()
	w.state(p, true)
	w.sync()
	if got := w.got(p, f.wt.ID); got.Source != f.wt.Source || got.Use != core.UseWithoutAgent {
		t.Fatalf("%+v", got)
	}
	f.wants("for the other use", f.wt.ID, since)
}
