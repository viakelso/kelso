package routing_test

import (
	"crypto/sha256"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// A ceiling the broker host's operator changes (kelso-broker ceiling apply) reaches the gateway in a state report; the
// gateway audits the change with the ceiling before and after. A report that changes nothing, or a connection's first
// record, leaves no entry.
func TestBrokerCeilingChangeIsAudited(t *testing.T) {
	w := newWorld(t)
	brk := w.broker()
	con := ids.New(ids.PrefixConnection)
	alog := &fakes.AuditLog{}
	st := routing.NewState(w.st.WithWorkspace, nil).WithAudit(alog)
	report := func(obj []byte) {
		t.Helper()
		if _, err := st.BrokerState(w.ctx, w.wsp, brk, &brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{
			Status: "applied_locally", Id: con, Object: obj, Label: "work-github"}}}); err != nil {
			t.Fatal(err)
		}
	}
	report(record(t, con))
	report(record(t, con))
	if n := len(alog.Entries()); n != 0 {
		t.Fatalf("%d entries before any change: %+v", n, alog.Entries())
	}
	b, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1,
		Config: map[string]string{}, Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}}, Slots: []string{"default"},
		Scope: "shared", Account: "1234", Ceiling: brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: brokerlocal.TierDeny,
			MCP: brokerlocal.TierDeny, Files: brokerlocal.TierAllow},
		Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	report(b)
	es := alog.Entries()
	if len(es) != 1 || es[0].Kind != core.AuditAdmin || es[0].Event != "connection.ceiling_changed" ||
		es[0].Fields["connection"] != con || es[0].Fields["broker"] != string(brk) || es[0].Fields["from"] == nil ||
		es[0].Fields["to"] == nil {
		t.Fatalf("entries %+v", es)
	}
	// The entry names the connection by its label, as the other connection entries do.
	if es[0].Fields["label"] != "work-github" {
		t.Fatalf("label %v", es[0].Fields["label"])
	}
}

// The outcome of a narrowing was lost: the record the gateway asked for changes the ceiling it shows, which is audited. The
// gateway has the record then, and asks for none of a connection it has removed.
func TestAnAnsweredRecordIsAudited(t *testing.T) {
	w := newWorld(t)
	brk, con := w.broker(), ids.New(ids.PrefixConnection)
	alog := &fakes.AuditLog{}
	st := routing.NewState(w.st.WithWorkspace, nil).WithAudit(alog)
	report := func(r *brokerv1.StateReport) int {
		t.Helper()
		unknown, err := st.BrokerState(w.ctx, w.wsp, brk, r)
		if err != nil {
			t.Fatal(err)
		}
		return len(unknown)
	}
	old := record(t, con)
	report(&brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Id: con, Object: old, Label: "gh"}}})
	rec, err := brokerlocal.DecodeRecord(old)
	if err != nil {
		t.Fatal(err)
	}
	rec.Ceiling.Ops = []string{"github.issue.get"}
	narrowed, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	holds := func(obj []byte) *brokerv1.StateReport {
		d := sha256.Sum256(obj)
		return &brokerv1.StateReport{Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: con, Sha256: d[:]}}}
	}
	if n := report(holds(old)); n != 0 {
		t.Errorf("%d unknown records for the one the gateway has", n)
	}
	if n := report(holds(narrowed)); n != 1 {
		t.Fatalf("%d unknown records", n)
	}
	if err := st.BrokerRecord(w.ctx, w.wsp, brk, narrowed); err != nil {
		t.Fatal(err)
	}
	if es := alog.Entries(); len(es) != 1 || es[0].Event != routing.EventCeilingChanged || es[0].Fields["status"] != "answered" {
		t.Errorf("entries %+v", es)
	}
	if n := report(holds(narrowed)); n != 0 {
		t.Errorf("%d unknown records after the answer", n)
	}
	w.q(func(q *store.Queries) error { return q.ConnectionRemove(w.ctx, time.Now(), string(w.wsp), con) })
	if n := report(holds(old)); n != 0 {
		t.Error("the record of a removed connection is asked for")
	}
	// Another broker can't answer for it.
	if err := st.BrokerRecord(w.ctx, w.wsp, w.broker(), old); err == nil {
		t.Error("another broker's record was stored")
	}
}
