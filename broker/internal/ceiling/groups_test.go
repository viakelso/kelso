package ceiling_test

import (
	"bytes"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// groupManifest has one rate group of 1 request a second (burst 10) with the default poll share (reserve 5).
func groupManifest() *manifest.Manifest {
	return &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"core": {RPS: 1}}}
}

var t0 = time.Unix(1_800_000_000, 0)

func TestGroupsCallChargesItsGroup(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest()
	for i := range 10 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	err := g.Call("con_a", m, "core", t0)
	if grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("over the burst: %v", err)
	}
	// The refusal carries the wait until the call fits.
	if w := ceiling.RetryAfter(err); w != time.Second {
		t.Fatalf("wait %v, want 1s", w)
	}
	// Another connection has its own budget; a group the manifest doesn't declare charges nothing.
	if err := g.Call("con_b", m, "core", t0); err != nil {
		t.Fatal(err)
	}
	if err := g.Call("con_a", m, "", t0); err != nil {
		t.Fatal(err)
	}
	if err := g.Call("con_a", m, "search", t0); err != nil {
		t.Fatal(err)
	}
	// Refilled at the group's rate.
	if err := g.Call("con_a", m, "core", t0.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
}

// A group's declared burst sizes its bucket, not ten seconds of its rate.
func TestGroupsDeclaredBurst(t *testing.T) {
	g := ceiling.NewGroups()
	m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"api": {RPS: 0.33, Burst: 100}}}
	for i := range 100 {
		if err := g.Call("con_a", m, "api", t0); err != nil {
			t.Fatalf("call %d of a burst of 100: %v", i, err)
		}
	}
	if err := g.Call("con_a", m, "api", t0); err == nil {
		t.Fatal("past the burst")
	}
}

func TestGroupsPollKeepsTheCallsReserve(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest()
	// Polls take at most down to the reserve (half the burst): calls then still have it.
	taken := 0
	for {
		ok, _ := g.Poll("con_a", m, "core", 1, false, t0)
		if !ok {
			break
		}
		taken++
	}
	if taken != 5 {
		t.Fatalf("polls took %d of a burst of 10", taken)
	}
	ok, wait := g.Poll("con_a", m, "core", 1, false, t0)
	if ok || wait != time.Second {
		t.Fatalf("poll past the reserve: %v %v", ok, wait)
	}
	for i := range 5 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d into the reserve: %v", i, err)
		}
	}
	// Calls drained the bucket: polls wait for the reserve and their own requests.
	if ok, wait := g.Poll("con_a", m, "core", 2, false, t0); ok || wait != 7*time.Second {
		t.Fatalf("poll after calls: %v %v", ok, wait)
	}
}

// A poll bigger than the poll share of the burst, and requests debited after a poll, never take the calls'
// reserve: a call never waits behind a poll.
func TestGroupsBigPollAndDebitKeepTheReserve(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest()
	if ok, _ := g.Poll("con_a", m, "core", 12, false, t0); !ok {
		t.Fatal("a full bucket refused a big poll")
	}
	g.Debit("con_a", m, "core", 7, t0)
	for i := range 5 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d after a big poll and its debit: %v", i, err)
		}
	}
	if err := g.Call("con_a", m, "core", t0); err == nil {
		t.Fatal("a call past the burst")
	}
	// A debit within the poll share is charged.
	g2 := ceiling.NewGroups()
	g2.Debit("con_a", m, "core", 3, t0)
	for i := range 7 {
		if err := g2.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d: %v", i, err)
		}
	}
	if err := g2.Call("con_a", m, "core", t0); err == nil {
		t.Fatal("the debit was not charged")
	}
}

// An urgent poll (its source would miss its cap) claims its requests: calls are refused below the claim, with
// the wait, until the poll runs; then calls have the bucket again.
func TestGroupsUrgentPollKeepsAFloor(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest()
	for range 10 {
		_ = g.Call("con_a", m, "core", t0)
	}
	if ok, _ := g.Poll("con_a", m, "core", 3, false, t0); ok {
		t.Fatal("an ordinary poll took the calls' reserve")
	}
	ok, wait := g.Poll("con_a", m, "core", 3, true, t0)
	if ok || wait != 3*time.Second {
		t.Fatalf("urgent poll on an empty bucket: %v %v", ok, wait)
	}
	// Calls leave the claim: 2 s refilled 2 requests, all claimed.
	now := t0.Add(2 * time.Second)
	err := g.Call("con_a", m, "core", now)
	if grant.RefusalCode(err) != grant.RefusalRateLimited || ceiling.RetryAfter(err) != 2*time.Second {
		t.Fatalf("a call took an urgent poll's claim: %v (wait %v)", err, ceiling.RetryAfter(err))
	}
	now = t0.Add(3 * time.Second)
	if ok, _ := g.Poll("con_a", m, "core", 3, true, now); !ok {
		t.Fatal("the urgent poll didn't get its claim")
	}
	now = now.Add(time.Second)
	if err := g.Call("con_a", m, "core", now); err != nil {
		t.Fatalf("a call after the claim was served: %v", err)
	}
	// An unserved claim lapses: a source gone doesn't hold calls off.
	_, _ = g.Poll("con_a", m, "core", 5, true, now) // claims 5
	now = now.Add(time.Minute)
	for range 10 {
		if err := g.Call("con_a", m, "core", now); err != nil {
			t.Fatalf("a lapsed claim still held: %v", err)
		}
	}
}

// Connections that share a limit share it for polls, which count everybody's calls. Each one's calls have a budget of
// their own.
func TestGroupsShare(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest() // burst 10, 5 of them kept for calls
	g.Share("con_a", "app")
	g.Share("con_b", "app")
	for i := range 10 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatalf("call %d of con_a: %v", i, err)
		}
	}
	if ok, wait := g.Poll("con_b", m, "core", 1, false, t0); ok || wait != 6*time.Second {
		t.Fatalf("a poll of con_b beside con_a's calls: %v %v", ok, wait)
	}
	for i := range 10 {
		if err := g.Call("con_b", m, "core", t0); err != nil {
			t.Fatalf("call %d of con_b was refused for con_a's: %v", i, err)
		}
	}
	if err := g.Call("con_b", m, "core", t0); err == nil {
		t.Fatal("con_b's own budget didn't end")
	}
	// Alone again, a poll has only its own connection's budget to go by.
	now := t0.Add(6 * time.Second)
	if ok, _ := g.Poll("con_a", m, "core", 1, false, now); !ok {
		t.Fatal("a poll of con_a found no room 6 s later")
	}
	if ok, _ := g.Poll("con_b", m, "core", 1, false, now); ok {
		t.Fatal("con_a's poll didn't count for con_b")
	}
	g.Share("con_b", "")
	if ok, _ := g.Poll("con_b", m, "core", 1, false, now); !ok {
		t.Fatal("con_b still waits for con_a after it left")
	}
}

// What a connection took before it started sharing counts against the shared budget, whether that one is new or already in
// use: joining never hands out a fresh burst.
func TestGroupsShareCarriesTheConnectionsBudget(t *testing.T) {
	g := ceiling.NewGroups()
	m := groupManifest()
	calls := func(con string, n int) {
		t.Helper()
		for range n {
			if err := g.Call(con, m, "core", t0); err != nil {
				t.Fatal(err)
			}
		}
	}
	calls("con_a", 3)
	g.Share("con_a", "app") // new: 7 left, 2 of them for polls
	g.Share("con_c", "app")
	if ok, wait := g.Poll("con_c", m, "core", 3, false, t0); ok || wait != time.Second {
		t.Fatalf("a poll of 3 with 2 left: %v %v", ok, wait)
	}
	calls("con_b", 4)
	g.Share("con_b", "app") // in use: 3 left
	g.Share("con_b", "app") // changes nothing
	if ok, wait := g.Poll("con_c", m, "core", 1, false, t0); ok || wait != 3*time.Second {
		t.Fatalf("a poll of 1 with 3 left: %v %v", ok, wait)
	}
}

// Two connections of one GitHub user for an hour: an agent on one makes two calls a second and its watches ask for more
// than there is, a person on the other makes a call every 30 seconds. None of the person's calls is refused.
func TestABusyConnectionDoesNotRefuseAnothersCalls(t *testing.T) {
	var m manifest.Manifest
	mf, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mf.JSON, &m); err != nil {
		t.Fatal(err)
	}
	const group = "core"
	if _, ok := m.RateGroups[group]; !ok {
		t.Fatalf("no group %q", group)
	}
	g := ceiling.NewGroups()
	g.Share("agent", "user")
	g.Share("person", "user")
	agent, polls := 0, 0
	for s := range 3600 {
		now := t0.Add(time.Duration(s) * time.Second)
		for range 2 {
			if g.Call("agent", &m, group, now) != nil {
				agent++
			}
		}
		if ok, _ := g.Poll("agent", &m, group, 3, true, now); ok {
			polls++
		}
		if s%30 == 0 {
			if err := g.Call("person", &m, group, now); err != nil {
				t.Fatalf("the person's call after %d s: %v", s, err)
			}
		}
	}
	if agent == 0 || polls == 0 {
		t.Fatalf("%d of the agent's calls refused, %d polls: the limit was never reached", agent, polls)
	}
}

// A call is refused exactly when it would be with no other connection beside it, whatever those do.
func TestGroupsPropertyCallsDependOnTheirConnectionAlone(t *testing.T) {
	for seed := range uint64(200) {
		r := &splitmix{seed}
		rg := manifest.RateGroup{RPS: 0.2 + r.Float64()*5, Burst: 1 + r.Float64()*30, PollShare: 0.1 + r.Float64()*0.9}
		m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"g": rg}}
		g, alone := ceiling.NewGroups(), ceiling.NewGroups()
		g.Share("a", "app")
		g.Share("b", "app")
		now := t0
		for range 400 {
			now = now.Add(time.Duration(r.IntN(1500)) * time.Millisecond)
			switch k := r.IntN(10); {
			case k < 4:
				hold := time.Duration(r.IntN(3)) * time.Second
				got, err := g.CallWithin("a", m, "g", 1, "call", now, hold)
				want, wantErr := alone.CallWithin("a", m, "g", 1, "call", now, hold)
				if (err == nil) != (wantErr == nil) || got.Wait != want.Wait || ceiling.RetryAfter(err) != ceiling.RetryAfter(wantErr) {
					t.Fatalf("seed %d: %v %v beside b, %v %v alone", seed, got.Wait, err, want.Wait, wantErr)
				}
				if got.Held() && r.IntN(2) == 0 {
					got.Cancel()
					want.Cancel()
				}
			case k < 7:
				_ = g.Call("b", m, "g", now)
			case k < 9:
				_, _ = g.Poll("b", m, "g", float64(1+r.IntN(8)), k == 7, now)
			default:
				_ = g.Background("b", m, "g", 1, now)
			}
		}
	}
}

// Calls of other connections make a poll late, but not for good: at its cap, it gets what it waits for at the service's
// rate. While it waits for others, it doesn't hold up the calls of its own connection.
func TestGroupsSharedUrgentPollGetsItsTurn(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest() // one a second, burst 10
	for _, con := range []string{"con_a", "con_b", "con_c"} {
		g.Share(con, "app")
	}
	for range 10 {
		_ = g.Call("con_b", m, "core", t0)
	}
	served := -1
	for s := 0; s < 10 && served < 0; s++ {
		now := t0.Add(time.Duration(s) * time.Second)
		if ok, _ := g.Poll("con_a", m, "core", 3, true, now); ok {
			served = s
			break
		}
		for _, con := range []string{"con_b", "con_c"} {
			_ = g.Call(con, m, "core", now)
		}
		if s < 2 {
			for i := range 4 {
				if err := g.Call("con_a", m, "core", now); err != nil {
					t.Fatalf("second %d, call %d of con_a was refused for a poll that waits for others: %v", s, i, err)
				}
			}
		}
	}
	if served != 3 {
		t.Fatalf("an urgent poll of 3 was served after %d s, want 3", served)
	}
}

// Under random interleavings of calls, ordinary and urgent polls and debits: everything charged stays within
// rate × time + burst, ordinary polls and debits never leave less than the calls' reserve, a call is refused only
// below one request above a live claim, and an urgent poll's claim is served within requests ÷ rate of its first
// refusal while it keeps asking.
func TestGroupsPropertyCallsAndPollsStayWithinTheRate(t *testing.T) {
	for seed := range uint64(200) {
		r := &splitmix{seed}
		rps := 0.2 + r.Float64()*5
		burst := 0.0
		if r.IntN(2) == 0 {
			burst = 1 + r.Float64()*60
		}
		rg := manifest.RateGroup{RPS: rps, Burst: burst, PollShare: 0.1 + r.Float64()*0.9}
		m := &manifest.Manifest{RateGroups: map[string]manifest.RateGroup{"g": rg}}
		B, share := rg.BurstOf(), rg.ShareOf()
		g := ceiling.NewGroups()
		now := t0
		charged := 0.0
		urgentSince, urgentLast := time.Time{}, time.Time{}
		urgentN := 0.0
		for range 400 {
			now = now.Add(time.Duration(r.IntN(2000)) * time.Millisecond)
			switch k := r.IntN(10); {
			case k < 5:
				if err := g.Call("c", m, "g", now); err == nil {
					charged++
				} else if ceiling.RetryAfter(err) <= 0 {
					t.Fatalf("seed %d: a refusal without a wait", seed)
				}
			case k < 7:
				n := float64(1 + r.IntN(int(B)+3))
				if ok, _ := g.Poll("c", m, "g", n, false, now); ok {
					charged += min(n, share*B)
				}
			case k < 9:
				if !urgentLast.IsZero() && now.Sub(urgentLast) > 5*time.Second {
					urgentSince = time.Time{} // asked too seldom: its claim may have lapsed
				}
				urgentLast = now
				if urgentSince.IsZero() {
					urgentN = float64(1 + r.IntN(max(int(share*B), 1)))
				}
				ok, _ := g.Poll("c", m, "g", urgentN, true, now)
				switch {
				case ok:
					charged += min(urgentN, share*B)
					urgentSince = time.Time{}
				case urgentSince.IsZero():
					urgentSince = now
				case now.Sub(urgentSince).Seconds() > min(urgentN, share*B)/rps+5.001:
					t.Fatalf("seed %d: an urgent poll of %g waited %v at %g rps", seed, urgentN, now.Sub(urgentSince), rps)
				}
			default:
				g.Debit("c", m, "g", float64(r.IntN(5)), now) // charged only down to the reserve: not counted
			}
			if limit := now.Sub(t0).Seconds()*rps + B; charged > limit+1e-6 {
				t.Fatalf("seed %d: charged %g > rate × time + burst %g", seed, charged, limit)
			}
		}
	}
}

// The real manifests' groups let the ops that send several requests a call run on an idle connection:
// slack.dm.message.list (the list, then up to 32 history reads) and linear writes (a resolve read and the
// mutation, several in a row), and a burst of GitHub reads.
func TestGroupsRealManifestsServeMultiRequestOps(t *testing.T) {
	load := func(id string) *manifest.Manifest {
		t.Helper()
		mf, err := manifests.Get(id, 1)
		if err != nil {
			t.Fatal(err)
		}
		dec := json.NewDecoder(bytes.NewReader(mf.JSON))
		dec.DisallowUnknownFields()
		var m manifest.Manifest
		if err := dec.Decode(&m); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	op := func(m *manifest.Manifest, id string) manifest.Op {
		for _, o := range m.Ops {
			if o.ID == id {
				return o
			}
		}
		t.Fatalf("no op %s", id)
		return manifest.Op{}
	}
	calls := func(g *ceiling.Groups, m *manifest.Manifest, group string, n int) {
		t.Helper()
		for i := range n {
			if err := g.Call("con", m, group, t0); err != nil {
				t.Fatalf("%s request %d of %d on an idle connection: %v", group, i+1, n, err)
			}
		}
	}

	slack := load("slack")
	dm := op(slack, "slack.dm.message.list")
	g := ceiling.NewGroups()
	// One list request, then the maximum of 32 history reads.
	if err := g.Call("con", slack, slack.CallRateGroup(dm, dm.Routes[0]), t0); err != nil {
		t.Fatal(err)
	}
	calls(g, slack, slack.CallRateGroup(dm, dm.Routes[1]), 32)

	linear := load("linear")
	g = ceiling.NewGroups()
	calls(g, linear, linear.CallRateGroup(op(linear, linear.Ops[0].ID), manifest.Route{}), 2*20) // 20 writes

	github := load("github")
	g = ceiling.NewGroups()
	calls(g, github, "core", 200)

	// Every watch kind's poll fits the poll share of its group's burst (lint rate_group_burst_poll), so a poll
	// never needs the calls' reserve.
	for _, m := range []*manifest.Manifest{slack, linear, github, load("google"), load("gitlab"), load("atlassian"),
		load("mattermost"), load("notion"), load("telegram")} {
		for kind, w := range m.Watches {
			rg, ok := m.RateGroups[w.RateGroup]
			if !ok {
				continue
			}
			if rpp := float64(max(w.RequestsPerPoll, 1)); rpp > rg.ShareOf()*rg.BurstOf() {
				t.Errorf("%s: requests_per_poll %g > poll share of the burst %g", kind, rpp, rg.ShareOf()*rg.BurstOf())
			}
		}
	}
}

// splitmix is a deterministic generator for the property test (splitmix64): reproducible from the seed, with no
// randomness source involved.
type splitmix struct{ x uint64 }

func (s *splitmix) next() uint64 {
	s.x += 0x9e3779b97f4a7c15
	z := s.x
	z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
	z = (z ^ (z >> 27)) * 0x94d049bb133111eb
	return z ^ (z >> 31)
}

// IntN returns a number in [0, n).
func (s *splitmix) IntN(n int) int { return int(s.next() % uint64(n)) }

// Float64 returns a number in [0, 1).
func (s *splitmix) Float64() float64 { return float64(s.next()>>11) / (1 << 53) }

// A small urgent poll that is served leaves the claim of a larger one: calls don't take what the larger one waits for.
func TestSmallUrgentPollLeavesTheLargerClaim(t *testing.T) {
	g, m := ceiling.NewGroups(), groupManifest() // one a second, a burst of 10
	for range 10 {
		if err := g.Call("con_a", m, "core", t0); err != nil {
			t.Fatal(err)
		}
	}
	if ok, wait := g.Poll("con_a", m, "core", 4, true, t0); ok || wait != 4*time.Second {
		t.Fatalf("the large poll: %v %v", ok, wait)
	}
	if ok, _ := g.Poll("con_a", m, "core", 1, true, t0.Add(time.Second)); !ok {
		t.Fatal("the small poll found no room")
	}
	for s := 2; s < 5; s++ {
		if err := g.Call("con_a", m, "core", t0.Add(time.Duration(s)*time.Second)); err == nil {
			t.Errorf("second %d: a call took what the large poll waits for", s)
		}
	}
	now := t0.Add(5 * time.Second) // the small poll's request later than it was told
	if ok, wait := g.Poll("con_a", m, "core", 4, true, now); !ok {
		t.Fatalf("the large poll has to wait %v more", wait)
	}
	if err := g.Call("con_a", m, "core", now.Add(time.Second)); err != nil {
		t.Fatalf("a call once the large poll was served: %v", err)
	}
}
