package events

import (
	"strconv"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// fanKind is testWatchKind under another name: a fan-out kind beside the test kind.
type fanKind struct{ testWatchKind }

const fanKindName = "gitlab.issue.opened"

func (fanKind) Spec() kit.WatchSpec {
	s := testWatchKind{}.Spec()
	s.Kind = fanKindName
	return s
}

// searchGroupSources returns Sources over the test manifest with a search group (0.1 rps, 0.05 a second for polls),
// the test kind drawing on it with one request a poll (as Slack's mention kind does), and fanKindName, a fan-out of
// 3 requests a poll on rest whose recency request is charged to search (as Slack's DM kind's search.messages).
func searchGroupSources(w *world) *Sources {
	w.t.Helper()
	m := testManifest()
	m.RateGroups["search"] = manifest.RateGroup{RPS: 0.1, Assumption: "test search tier", PollShare: 0.5, SourcesAtCap: 2}
	mention := m.Watches[testKind]
	mention.RateGroup = "search"
	m.Watches[testKind] = mention
	fan := m.Watches[testKind]
	fan.RateGroup, fan.RequestsPerPoll = "rest", 3
	fan.Each = &manifest.PollEach{Max: 1, First: &manifest.PollEachFirst{Op: testOp + "@1", RateGroup: "search"}}
	m.Watches[fanKindName] = fan
	kinds, err := NewWatchKinds(catalog.Source{Connector: kit.Connector{ID: "gitlab", Major: 1,
		Watches: []kit.WatchKind{testWatchKind{}, fanKind{}}}, Manifest: m})
	if err != nil {
		w.t.Fatal(err)
	}
	s, err := NewSources(SourceConfig{Tx: w.st.WithWorkspace, Kinds: kinds, Tunnel: w.tunnel, Audit: w.audit, Clock: w.clock, InUse: core.AlwaysInUse})
	if err != nil {
		w.t.Fatal(err)
	}
	w.t.Cleanup(s.Wait)
	return s
}

// Admission weighs a fan-out's recency request in the group it is charged to (manifest.FirstRateGroup): the search
// group counts the fan-out source's one request a poll beside the sources that poll it alone, so the two kinds
// together stay within its poll share, and a fan-out source is refused when the search group is full although its
// own group has room.
func TestAdmissionCountsTheRecencyGroup(t *testing.T) {
	w := newWorld(t)
	s := searchGroupSources(w)
	ensure := func(kind string, project int) error {
		return w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			_, err := s.Ensure(w.ctx, q, w.wsp, core.SourceRequest{Connection: w.con, Kind: kind,
				Args: []byte("project " + strconv.Itoa(project)), Root: core.PrincipalID(w.owner), CapS: 60})
			return err
		})
	}
	// At the 60 s cap a mention source needs 1/54.5 of search's 0.05 a second and a fan-out source 1/53.5 (its 3
	// requests every 53.5 s, one of them search's): two of either fit, a third doesn't.
	if err := ensure(testKind, 1); err != nil {
		t.Fatal(err)
	}
	if err := ensure(fanKindName, 2); err != nil {
		t.Fatalf("a fan-out source beside one mention source: %v", err)
	}
	if err := ensure(testKind, 3); detailOf(err) != problem.LimitPollBudget {
		t.Fatalf("a third search user: %v, want poll_budget (the fan-out's searches count)", err)
	}
	if err := ensure(fanKindName, 4); detailOf(err) != problem.LimitPollBudget {
		t.Fatalf("a second fan-out source with search full: %v, want poll_budget (rest has room)", err)
	}
	// rest alone holds the fan-out sources' other requests: 2/53.5 each of its 0.056.
	k, err := s.cfg.Kinds.Kind("gitlab", 1, fanKindName)
	if err != nil {
		t.Fatal(err)
	}
	if gs := k.RateGroups(); len(gs) != 2 || gs[0].Name != "rest" || gs[1].Name != "search" {
		t.Fatalf("the fan-out kind's groups %+v", gs)
	}
}
