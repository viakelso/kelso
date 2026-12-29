package state_test

import (
	"context"

	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/watch/watchfake"
	"viakelso.com/kelso/pkg/brokerlocal"
)

func sourceRecord(t testing.TB, exp uint64) brokerlocal.SourceRecord {
	t.Helper()
	args, err := brokerlocal.Marshal(map[string]any{"repo": "o/r"})
	if err != nil {
		t.Fatal(err)
	}
	return brokerlocal.SourceRecord{V: 1, ID: "src_aaaaaaaaaaaaaaaaaaaaaaaaaa", Con: conA,
		Kind: "github.issue.changed", Args: args, Cadence: brokerlocal.Cadence{MinS: 30, MaxS: 60}, CapS: 60,
		Root: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", Exp: exp}
}

func (e *env) source(rec brokerlocal.SourceRecord) *brokerv1.ChangeOutcome {
	e.t.Helper()
	return e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSource,
		ConnectionId: rec.Con, Object: marshal(e.t, rec)})
}

// Without a SourceStore (a broker that doesn't watch) a SOURCE proposal is refused unsupported,
// is logged, and leaves the object digests alone.
func TestSourceUnsupportedByDefault(t *testing.T) {
	e := newEnv(t)
	_, before, _ := e.st.Digest()
	expectOutcome(t, e.source(sourceRecord(t, uint64(e.clock.Now().Unix())+3600)), brokerlocal.OutcomeRefused,
		brokerlocal.CodeUnsupported)
	_, after, _ := e.st.Digest()
	if len(after) != len(before) {
		t.Fatalf("objects %d → %d", len(before), len(after))
	}
	log, _ := e.st.ChangeLog(0)
	if last := log[len(log)-1]; last.Code != brokerlocal.CodeUnsupported {
		t.Fatalf("log %+v", last)
	}
}

func TestSourceThroughStore(t *testing.T) {
	src := watchfake.NewSources()
	e := newEnv(t, func(c *state.Config) { c.Sources = src })
	d0, objs0, _ := e.st.Digest()
	now := uint64(e.clock.Now().Unix())
	rec := sourceRecord(t, now+3600)
	expectOutcome(t, e.source(rec), brokerlocal.OutcomeApplied, "")
	d1, objs1, _ := e.st.Digest()
	if d1 == d0 || len(objs1) != len(objs0)+1 || objs1[len(objs1)-1].Kind != brokerlocal.KindSource {
		t.Fatalf("source not in the digest: %d → %d", len(objs0), len(objs1))
	}
	// An exp beyond 24 hours is clipped.
	rec.Exp = now + 10*brokerlocal.MaxSourceLifetime
	expectOutcome(t, e.source(rec), brokerlocal.OutcomeClipped, "")
	if got, _ := src.Get(rec.ID); got.Exp != now+brokerlocal.MaxSourceLifetime {
		t.Fatalf("exp %d", got.Exp)
	}
	// A renewal is persisted, clamped, and moves no digest and logs nothing; an unknown source isn't renewed.
	d2, _, _ := e.st.Digest()
	logBefore, _ := e.st.ChangeLog(0)
	if ok, err := e.st.RenewSource(rec.ID, now+7200); !ok || err != nil {
		t.Fatalf("renew: %v %v", ok, err)
	}
	if got, _ := src.Get(rec.ID); got.Exp != now+7200 {
		t.Fatalf("renewed exp %d", got.Exp)
	}
	logAfter, _ := e.st.ChangeLog(0)
	if d, _, _ := e.st.Digest(); d != d2 || len(logAfter) != len(logBefore) {
		t.Fatal("a renewal changed the digest or the change log")
	}
	if ok, _ := e.st.RenewSource("src_unknown", now+60); ok {
		t.Fatal("an unknown source was renewed")
	}
	// Removal.
	expectOutcome(t, e.source(brokerlocal.SourceRecord{V: 1, ID: rec.ID, Con: conA}), brokerlocal.OutcomeApplied, "")
	if d, _, _ := e.st.Digest(); d != d0 {
		t.Fatal("digest after removal differs from the start")
	}
	// Shape refusals happen before the store.
	bad := sourceRecord(t, now+60)
	bad.Con = conB
	o := e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSource, ConnectionId: conA,
		Object: marshal(t, bad)})
	expectOutcome(t, o, brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	o = e.st.Apply(context.Background(), &brokerv1.ChangeProposal{ChangeId: changeID(), Kind: state.KindSource, ConnectionId: conA,
		Object: []byte{0xff}})
	expectOutcome(t, o, brokerlocal.OutcomeRefused, brokerlocal.CodeInvalidObject)
	// The store's refusals come through.
	src.Refuse = &state.ChangeError{Code: brokerlocal.CodeManifestUnknown, Reason: "kind not in the manifest"}
	expectOutcome(t, e.source(sourceRecord(t, now+60)), brokerlocal.OutcomeRefused, brokerlocal.CodeManifestUnknown)
}
