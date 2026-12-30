package events

import (
	"encoding/json"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
)

// A rate group without a published rate (ceiling_rate: the mail connector's) is admitted at the connection's
// ceiling rate, as its broker runs it: a connection whose broker reported a ceiling of 1 request a second takes far
// more sources than the manifest's assumption (3 at the cap), and one without a reported ceiling is admitted at the
// assumption.
func TestAdmissionAtTheCeilingRate(t *testing.T) {
	w := newWorld(t)
	m := testManifest()
	g := m.RateGroups["rest"]
	g.CeilingRate = true
	m.RateGroups["rest"] = g
	kinds, err := NewWatchKinds(catalog.Source{Connector: kit.Connector{ID: "gitlab", Major: 1,
		Watches: []kit.WatchKind{testWatchKind{}}}, Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	w.sources, err = NewSources(SourceConfig{Tx: w.st.WithWorkspace, Kinds: kinds, Tunnel: w.tunnel, Audit: w.audit, Clock: w.clock, MayUse: core.AlwaysUsable})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(w.sources.Wait)
	cons := w.heldConnections(2)
	fast, plain := cons[0], cons[1]
	w.q(func(q *store.Queries) error {
		return q.ConnectionReported(w.ctx, store.ConnectionReportedParams{BrokerID: string(w.tunnel.Broker), Record: []byte{1},
			RecordDigest: []byte{2}, StoredCeiling: json.RawMessage(`{"access":"read","ops":["*"],"raw":"deny","mcp":"deny","rate":{"rps":1,"burst":20,"concurrency":4}}`),
			Now: w.clock.Now(), WorkspaceID: string(w.wsp), ID: string(fast)})
	})
	for i := range 12 {
		if err := w.ensure(fast, i, 60); err != nil {
			t.Fatalf("source %d at a ceiling of 1 a second: %v", i+1, err)
		}
	}
	for i := range 3 {
		if err := w.ensure(plain, i, 60); err != nil {
			t.Fatal(err)
		}
	}
	if err := w.ensure(plain, 3, 60); detailOf(err) != problem.LimitPollBudget {
		t.Fatalf("no reported ceiling: %v", err)
	}
}
