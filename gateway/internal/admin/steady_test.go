package admin_test

import (
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/pkg/brokerlocal"
)

func steadyWord(b *bool) string {
	switch {
	case b == nil:
		return "absent"
	case *b:
		return "true"
	}
	return "false"
}

// steadyRecord is a record of a connector, for a report.
func steadyRecord(t *testing.T, id, connector, account string) []byte {
	t.Helper()
	b, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: id, Connector: connector, Major: 1, Config: map[string]string{},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.example.org", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Account: account, Status: "active",
		Ceiling: brokerlocal.Ceiling{Access: "read", Ops: []string{"*"}, Raw: brokerlocal.TierDeny, MCP: brokerlocal.TierDeny}})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// An app that keeps data under an account id has to know whether the id is the account's own. The manifest's rule decides
// with what the broker says; where neither can tell, the field is left out, also with a broker from before it.
func TestConnectionsSayWhetherTheirAccountIDIsSteady(t *testing.T) {
	yes, no := true, false
	w := newWorld(t)
	want, report := map[string]string{}, &brokerv1.StateReport{}
	add := func(label, connector, account, kind string, says *bool, steady string) {
		con := ids.New(ids.PrefixConnection)
		want[label] = steady
		report.Changes = append(report.Changes, &brokerv1.ChangeOutcome{Status: "applied_locally", Id: con, Label: label,
			Object: steadyRecord(t, con, connector, account), AccountKind: kind})
		slot := &brokerv1.CredentialSlotState{ConnectionId: con, Slot: "default", Kind: "oauth2", Revision: 1, AccountIdSteady: says}
		if says != nil {
			slot.AccountId = account
		}
		report.Credentials = append(report.Credentials, slot)
	}
	add("github", "github", "7", "", nil, "true")
	add("github-new", "github", "", "", nil, "absent") // no account yet
	add("jira", "atlassian", "https://a.example.org/user/7", "", nil, "false")
	add("slack-person", "slack", "T1:U1", "person", nil, "true")
	add("slack-bot", "slack", "T1:U2", "bot", nil, "false")
	add("slack-unknown", "slack", "T1:U3", "", nil, "absent")
	add("notion-moved", "notion", "space:person", "", &yes, "true")
	add("notion-earlier", "notion", "bot", "", &no, "false")
	add("notion-old-broker", "notion", "bot2", "", nil, "absent")
	add("gitlab-sign-in", "gitlab", "7", "", &yes, "true")
	add("gitlab-token", "gitlab", "8", "", nil, "absent")
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, w.clock), w.ctx, w.wsp, w.broker.brk, 1, report); err != nil {
		t.Fatal(err)
	}
	list, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	items := gen.ConnectionPage(list.(gen.ListConnections200JSONResponse)).Items
	if len(items) != len(want) {
		t.Fatalf("%d connections, want %d", len(items), len(want))
	}
	for _, listed := range items {
		for from, c := range map[string]gen.Connection{"list": listed, "get": w.get(listed.Id)} {
			if got := steadyWord(c.AccountIdSteady); got != want[c.Label] {
				t.Errorf("%s of %s: %s, want %s", from, c.Label, got, want[c.Label])
			}
		}
	}
}

// The word belongs to one account and one credential. One that comes late, or speaks of another account, must not call the
// present id steady.
func TestTheSteadyWordFollowsTheAccount(t *testing.T) {
	yes, no := true, false
	w := newConfirmWorld(t)
	con, err := w.createJira(&gen.ConnectionCreate{BrokerGroup: "default", Connector: "gitlab", Label: "gitlab",
		Config: &map[string]string{"host": "gitlab.com"}})
	if err != nil {
		t.Fatal(err)
	}
	w.holds(con.Id)
	expect := func(step, account, want string) {
		t.Helper()
		if c := w.get(con.Id); str(c.AccountId) != account || steadyWord(c.AccountIdSteady) != want {
			t.Errorf("%s: %s of %q, want %s of %q", step, steadyWord(c.AccountIdSteady), str(c.AccountId), want, account)
		}
	}
	state, before := routing.NewState(w.st.WithWorkspace, w.clock), places.Add(100)
	// report is a report as of that write of the records, with the word of the credential with that revision. account is the
	// one it speaks of, and moved says that it brings the record too.
	report := func(write, revision int64, account string, says *bool, moved bool) {
		t.Helper()
		write += before
		r := &brokerv1.StateReport{RecordRevision: write, Credentials: []*brokerv1.CredentialSlotState{{ConnectionId: con.Id, Slot: "default",
			Kind: "oauth2", Revision: revision, AccountId: account, AccountIdSteady: says}}}
		if moved {
			rec := w.broker.records[con.Id]
			rec.Account = account
			obj, err := brokerlocal.Marshal(rec)
			if err != nil {
				t.Fatal(err)
			}
			d, err := brokerlocal.RecordDigest(rec)
			if err != nil {
				t.Fatal(err)
			}
			r.Objects = []*brokerv1.ObjectDigest{{Kind: "connection", Id: con.Id, Sha256: d.SHA256[:]}}
			r.Changes = []*brokerv1.ChangeOutcome{{Status: "applied", Id: con.Id, Object: obj, RecordRevision: write}}
		}
		if _, err := state.BrokerState(w.ctx, w.wsp, w.broker.brk, 1, r); err != nil {
			t.Fatal(err)
		}
	}

	w.clock.Advance(admin.CheckInterval)
	w.broker.mu.Lock()
	w.broker.run, w.broker.revision, w.broker.steady = 1, 5, &yes
	w.broker.mu.Unlock()
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: con.Id}); err != nil {
		t.Fatal(err)
	}
	expect("a check's answer", "1234", "true")
	report(1, 4, "1234", &no, false)
	expect("a report about an older credential", "1234", "true")
	report(1, 6, "", nil, false)
	expect("a pasted token took its place", "1234", "absent")

	report(1, 7, "99", &yes, false)
	expect("a word about an account whose record isn't here yet", "1234", "absent")
	report(20, 7, "99", &yes, true)
	expect("with its record", "99", "true")
	report(10, 7, "1234", &no, false)
	expect("a report from before the pin moved", "99", "true")
	report(21, 7, "100", nil, true)
	expect("another account without a word", "100", "absent")
}
