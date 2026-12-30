package routing_test

import (
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/routing"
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
		if _, err := st.BrokerState(w.ctx, w.wsp, brk, 1, &brokerv1.StateReport{Changes: []*brokerv1.ChangeOutcome{{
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
