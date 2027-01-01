package policyreplay_test

import (
	"context"
	"encoding/json"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/policyreplay"
)

const (
	wsp = core.WorkspaceID("wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa")
	con = "con_aaaaaaaaaaaaaaaaaaaaaaaaaa"
)

type reader struct {
	core.AuditReader
	recs []core.AuditRecord
}

func (r reader) List(_ context.Context, _ core.WorkspaceID, q core.AuditQuery) (core.AuditPage, error) {
	page := core.AuditPage{Items: []core.AuditRecord{}, Complete: true}
	for _, rec := range r.recs {
		if rec.Seq > q.SinceSeq {
			if len(page.Items) == q.Limit {
				page.Complete = false
				break
			}
			page.Items = append(page.Items, rec)
		}
	}
	return page, nil
}

type conns map[string]core.ConnectionRef

func (c conns) Connection(_ context.Context, _ core.Principal, id string) (core.ConnectionRef, error) {
	if r, ok := c[id]; ok {
		return r, nil
	}
	return core.ConnectionRef{}, kelso.New(problem.NotFound, "connection")
}

func record(seq uint64, kind core.AuditKind, fields map[string]any) core.AuditRecord {
	b, _ := json.Marshal(fields)
	return core.AuditRecord{Seq: seq, Kind: kind, Entry: b}
}

func compile(t *testing.T, src string) *policy.Policy {
	t.Helper()
	doc, err := policy.ParseDocument([]byte(src))
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Compile(doc)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// TestRawDecisionsReplay: a raw GET nothing classified, refused by permissions.unknown, is replayed, and a draft that
// sets unknown: reads changes it; a typed op call's entry (no targets in the log) and an entry without a decision are
// not replayed; a call counts once.
func TestRawDecisionsReplay(t *testing.T) {
	chain := map[string]any{"ids": []string{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa", "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	raw := func(call string) map[string]any {
		return map[string]any{"call": call, "connection": con, "connector": "github", "tier": "http", "chain": chain,
			"op": "http.raw", "decision": map[string]any{"outcome": "deny", "rules": []string{"permissions.unknown"}, "taint": "none"},
			"class": map[string]any{"by": "default", "kind": "read", "risk": 1, "effects": []string{},
				"flow": []string{"private_data", "untrusted_content"}},
			"http": map[string]any{"method": "GET", "path": "/user/emails"}}
	}
	typed := map[string]any{"call": "cal_t", "connection": con, "tier": "op", "op": "github.issue.get@1", "chain": chain,
		"decision": map[string]any{"outcome": "allow"}}
	undecided := raw("cal_u")
	delete(undecided, "decision")
	src := policyreplay.Source{
		Audit: reader{recs: []core.AuditRecord{
			record(1, core.AuditRefusal, raw("cal_r")), record(2, core.AuditCall, typed), record(3, core.AuditRefusal, undecided),
			record(4, core.AuditCall, raw("cal_r")),
		}},
		Connections: conns{con: {ID: con, Label: "github", Connector: "github", Scope: "shared", Access: "read_write"}},
	}
	items, err := src.Recent(context.Background(), wsp, time.Time{}, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Seq != 4 || items[0].Outcome != "" {
		t.Fatalf("items %+v", items)
	}
	d := items[0].Descriptor
	if d.Tier != core.TierHTTP || d.Op == nil || d.Op.ClassifiedBy != "default" || d.HTTP.Path != "/user/emails" ||
		d.Connection.Label != "github" || d.Principal.ID != "dev_aaaaaaaaaaaaaaaaaaaaaaaaaa" {
		t.Fatalf("descriptor %+v %+v", d, d.Op)
	}
	active := compile(t, "version: 1\nconnections: { "+con+": {} }\npermissions: { shortcut: full-access, unknown: deny }\n")
	draft := compile(t, "version: 1\nconnections: { "+con+": {} }\npermissions: { shortcut: full-access, unknown: deny, services: { "+con+": { unknown: reads } } }\n")
	before := policy.Evaluate(active, d, core.DecisionContext{}).Decision
	after := policy.Evaluate(draft, d, core.DecisionContext{}).Decision
	if before.Outcome != core.OutcomeDeny || after.Outcome != core.OutcomeAllow {
		t.Fatalf("before %+v after %+v", before, after)
	}
	// A limit bounds the calls, not the entries read.
	if items, _ := src.Recent(context.Background(), wsp, time.Time{}, 0); len(items) != 0 {
		t.Fatalf("limit 0: %+v", items)
	}
}

// A replay decides a path with a "/" too many as its operation too, as the call was.
func TestReplayOfAPathNearAnOperation(t *testing.T) {
	read := func(by, id string) map[string]any {
		return map[string]any{"by": by, "id": id, "kind": "read", "risk": 1, "effects": []string{}, "flow": []string{}}
	}
	cls := read("default", "")
	cls["near"] = read("op", "github.repo.get@1")
	src := policyreplay.Source{
		Audit: reader{recs: []core.AuditRecord{record(1, core.AuditCall, map[string]any{"call": "cal_n", "connection": con, "connector": "github",
			"tier": "http", "chain": map[string]any{"ids": []string{"usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}, "op": "http.raw",
			"decision": map[string]any{"outcome": "allow", "taint": "none"}, "class": cls,
			"http": map[string]any{"method": "GET", "path": "/repos/acme/api/"}})}},
		Connections: conns{con: {ID: con, Label: "github", Connector: "github", Scope: "shared", Access: "read_write"}},
	}
	items, err := src.Recent(context.Background(), wsp, time.Time{}, 100)
	if err != nil || len(items) != 1 {
		t.Fatalf("%+v %v", items, err)
	}
	draft := compile(t, "version: 1\nconnections: { "+con+": {} }\npermissions: { shortcut: full-access, unknown: reads }\n"+
		"rules: [ { id: r, match: { op: { id: [github.repo.get] } }, outcome: deny } ]\n")
	if got := policy.Evaluate(draft, items[0].Descriptor, core.DecisionContext{}).Decision; got.Outcome != core.OutcomeDeny {
		t.Errorf("%+v", got)
	}
}
