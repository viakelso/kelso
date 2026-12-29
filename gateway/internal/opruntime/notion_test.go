package opruntime_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/gateway/internal/approvals"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// TestNotionWritesHold: the gateway renders a held write's preview before the policy decision. Every Notion write's
// preview renders from its input alone (no lookup, nothing reaches a broker). Plan sends the write's page checks as
// declared reads of the read ops whose routes they are (as the write's own requests they would use the approval's one
// grant) and records the write alone; the statement binds the page where the write's request carries it (the status
// update's PATCH /pages/{page}), and the comment and the append, whose requests don't carry it, list it as absent (a
// risk note) and are bound by the held input.
func TestNotionWritesHold(t *testing.T) {
	mf, err := manifests.Get("notion", 1)
	if err != nil {
		t.Fatal(err)
	}
	m, err := manifest.Decode(mf.JSON)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := catalog.NewRegistry(catalog.Source{Connector: notion.Connector(), Manifest: m})
	if err != nil {
		t.Fatal(err)
	}
	cs := conns{{Ref: core.ConnectionRef{ID: "con_nt", Label: "nt", Connector: "notion", Scope: "shared"}, Major: 1,
		Status: catalog.StatusActive}}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	bpub, bpriv, _ := ed25519.GenerateKey(rand.Reader)
	brk := core.BrokerID(grant.BrokerID(bpub))
	const (
		page = "7a5c0000-0000-4000-8000-000000000001"
		db   = "d8000000-0000-4000-8000-000000000001"
		disc = "d15c0000-0000-4000-8000-000000000001"
	)
	// The broker answers the declared reads like Notion; a write or a non-read grant is a test failure.
	router := &fakes.BrokerRouter{Broker: brk, Func: func(req core.ExecRequest) (core.ExecResult, error) {
		g, err := grant.Verify(req.Exec.GetGrant(), grant.Keyset{V: 1, Wsp: "wsp_t",
			Keys: []grant.KeysetKey{{Kid: "key_g", Alg: grant.AlgEd25519, Pub: gpub}}})
		if err != nil {
			return core.ExecResult{}, err
		}
		h := req.Exec.GetHttp()
		u, _ := url.Parse(h.GetUrl())
		body := `{}`
		switch {
		case h.GetMethod() != "GET" || g.Cls.Kind != manifest.KindRead:
			t.Errorf("plan sent %s %s as %s", h.GetMethod(), u.Path, g.Cls.Kind)
		case strings.HasSuffix(u.Path, "/pages/"+page):
			body = `{"object":"page","id":"` + page + `","parent":{"type":"database_id","database_id":"` + db + `"},` +
				`"properties":{"Status":{"id":"st","type":"status","status":{"id":"o1","name":"In progress"}}}}`
		case strings.HasSuffix(u.Path, "/databases/"+db):
			body = `{"object":"database","id":"` + db + `","properties":{"Status":{"id":"st","name":"Status","type":"status",` +
				`"status":{"options":[{"id":"o1","name":"In progress"},{"id":"o2","name":"Done"}]}}}}`
		case strings.HasSuffix(u.Path, "/comments"):
			body = `{"object":"list","has_more":false,"results":[{"object":"comment","id":"c0000000-0000-4000-8000-000000000001",` +
				`"discussion_id":"` + disc + `","parent":{"type":"page_id","page_id":"` + page + `"},"rich_text":[]}]}`
		}
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
			Http:    &brokerv1.HttpResponse{Status: 200, BodySize: uint64(len(body))},
			Receipt: receipt(t, bpriv, g, "ok", "")}, Body: []byte(body)}, nil
	}}
	audit := &auditSink{}
	rt, err := opruntime.New(opruntime.Config{Registry: reg, Connections: cs, Router: router,
		Signer: signer{"key_g", gpriv}, Issuer: "https://gw.test", Brokers: brokerKeys{brk: bpub},
		Cursors: keyOf(make([]byte, 32)), Audit: audit.append,
		Authorize: opruntime.ReadAuthorizerFunc(func(context.Context, core.Principal, core.ConnectionID, string, int, json.RawMessage) error {
			return nil
		})})
	if err != nil {
		t.Fatal(err)
	}
	cat := catalog.New(reg, cs, nil)
	for _, c := range []struct {
		op, in string
		want   []string // in the preview's text or after
		reads  int      // declared reads the plan sends
		bound  bool     // the write's request carries the page
	}{
		{"notion.comment.create", `{"page":"` + page + `","database":"` + db + `","body":"Looks good"}`, []string{page, db, "Looks good"}, 1, false},
		{"notion.comment.create", `{"page":"` + page + `","discussion":"` + disc + `","body":"Agreed"}`, []string{page, disc, "any parent"}, 2, false},
		{"notion.page.status.update", `{"page":"` + page + `","database":"` + db + `","property":"Status","status":"Done"}`, []string{page, db, `"Status"`, "Done"}, 2, true},
		{"notion.block.append", `{"page":"` + page + `","type":"to_do","blocks":["a\nb","c"]}`, []string{page, "2 to_do", `1. "a\nb"`, `2. "c"`}, 1, false},
	} {
		t.Run(c.op, func(t *testing.T) {
			router.Requests = nil
			def, op, err := cat.Resolve(context.Background(), principal, "nt", c.op, 0)
			if err != nil {
				t.Fatal(err)
			}
			pv, err := rt.Preview(context.Background(), principal, def, op, json.RawMessage(c.in))
			if err != nil {
				t.Fatalf("preview: %v", err)
			}
			all := pv.Text + "\n" + pv.After
			for _, w := range c.want {
				if !strings.Contains(all, w) {
					t.Errorf("preview lacks %q:\n%s", w, all)
				}
			}
			if len(router.Requests) != 0 {
				t.Fatal("the preview reached the broker")
			}
			plan, err := rt.Plan(context.Background(), principal, def, op, json.RawMessage(c.in))
			if err != nil || len(plan.Requests) != 1 || plan.Requests[0].Method == "GET" {
				t.Fatalf("plan %+v %v; audit %+v", plan, err, audit.entries)
			}
			if len(router.Requests) != c.reads {
				t.Errorf("plan sent %d declared read(s), want %d", len(router.Requests), c.reads)
			}
			var bind []string
			for _, mo := range m.Ops {
				if mo.ID == c.op {
					bind = mo.Bind
				}
			}
			b, err := approvals.BuildBinding(bind, plan.Requests)
			switch {
			case err != nil:
				t.Fatalf("binding: %v", err)
			case c.bound && (b.Bind["page"] != page || len(b.Absent) != 0):
				t.Fatalf("binding %+v, want the page bound", b)
			case !c.bound && !slices.Equal(b.Absent, []string{"page"}):
				t.Fatalf("binding %+v, want the page absent", b)
			}
		})
	}
}
