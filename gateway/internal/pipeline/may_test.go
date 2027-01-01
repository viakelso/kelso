package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/reach"
	"viakelso.com/kelso/pkg/manifest"
)

// secondConnection adds a connection of the same service beside the world's first.
func (w *world) secondConnection(label string) core.ConnectionID {
	c := w.conn
	c.Ref.ID, c.Ref.Label = core.ConnectionID(ids.New(ids.PrefixConnection)), label
	*w.conns.more = append(*w.conns.more, c)
	return c.Ref.ID
}

// One login reads on one account and does everything on another of the same service. Whatever way it takes, a change on the
// first is refused before the service hears of it, also where the policy allows everything, and nobody is asked. The answer
// says that the login is the limit.
func TestALoginReadsOnOneAccountAndWritesOnAnother(t *testing.T) {
	issue := `{"owner":"acme","name":"api","number":3}`
	http := func(method, path, body string) func(*world, core.Principal, string) (pipeline.CallResponse, error) {
		return func(w *world, p core.Principal, con string) (pipeline.CallResponse, error) {
			in := reach.Input{Method: method, Path: path}
			if body != "" {
				in.Body, in.ContentType = []byte(body), "application/json"
			}
			return w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: p, Connection: con, Tier: core.TierHTTP, Input: in})
		}
	}
	graphql := func(query string) func(*world, core.Principal, string) (pipeline.CallResponse, error) {
		return func(w *world, p core.Principal, con string) (pipeline.CallResponse, error) {
			return w.p.CallRaw(context.Background(), pipeline.RawCallRequest{Principal: p, Connection: con, Tier: core.TierGraphQL,
				Input: reach.Input{GraphQL: query}})
		}
	}
	op := func(name, input string) func(*world, core.Principal, string) (pipeline.CallResponse, error) {
		return func(w *world, p core.Principal, con string) (pipeline.CallResponse, error) {
			return w.p.Call(context.Background(), pipeline.CallRequest{Principal: p, Connection: con, Op: name, Input: []byte(input)})
		}
	}
	tool := func(name string) func(*world, core.Principal, string) (pipeline.CallResponse, error) {
		return func(w *world, p core.Principal, con string) (pipeline.CallResponse, error) {
			return w.p.CallMCP(context.Background(), pipeline.MCPCallRequest{Principal: p, Connection: con, Tool: name, Arguments: json.RawMessage(`{}`)})
		}
	}
	for _, shortcut := range []string{"full-access", "approve-writes"} {
		w := newWorld(t)
		both := []core.ConnectionID{w.conn.Ref.ID, w.secondConnection("other-github")}
		reads, writes := both[0], both[1]
		doc, err := policy.ParseDocument([]byte("version: 1\nconnections: { " + string(reads) + ": {}, " + string(writes) +
			": {} }\npermissions: { shortcut: " + shortcut + " }\n"))
		if err != nil {
			t.Fatal(err)
		}
		pol, err := policy.Compile(doc)
		if err != nil {
			t.Fatal(err)
		}
		src := policy.NewStaticSource()
		src.Set(w.wsp, pol)
		eng := policy.NewEngine(src)
		w.policy.Func = func(d core.Descriptor, dc core.DecisionContext) core.Decision {
			return eng.Decide(context.Background(), d, dc)
		}
		w.mcpServer(`{"result":{"content":[]}}`)
		mcp := w.router.Func
		w.router.Func = func(req core.ExecRequest) (core.ExecResult, error) {
			if req.Exec.GetMcp() != nil {
				return mcp(req)
			}
			return okJSON(closedIssue)(req)
		}
		for i, name := range []string{"get_me", "create_issue"} {
			w.pins.pin(name, toolHash(t, vendorTools[i]))
		}
		// The listing that a tool call makes for itself is a read.
		sent := func() (n int) {
			for _, r := range w.router.Requests {
				if m := r.Exec.GetMcp(); m == nil || m.GetTool() != manifest.ToolsList {
					n++
				}
			}
			return n
		}
		p := w.principal(core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw)
		p.Constraints = core.Constraints{Connections: []string{string(reads), string(writes)}, May: map[string][]string{string(reads): {manifest.CategoryRead}}}

		for name, c := range map[string]struct {
			call    func(*world, core.Principal, string) (pipeline.CallResponse, error)
			changes bool
		}{
			"an operation that reads":    {op("github.issue.get", issue), false},
			"an operation that writes":   {op("github.issue.close", `{"owner":"acme","name":"api","number":3,"reason":"completed"}`), true},
			"a raw read":                 {http("GET", "/repos/acme/api/issues/3", ""), false},
			"a raw write on a route":     {http("PATCH", "/repos/acme/api/issues/3", `{"state":"closed"}`), true},
			"a raw request nobody knows": {http("DELETE", "/repos/acme/api/something/3", ""), true},
			"a query":                    {graphql(`query { viewer { login } }`), false},
			"a mutation":                 {graphql(`mutation { addStar(input: {starrableId: "x"}) { clientMutationId } }`), true},
			"a tool that reads":          {tool("get_me"), false},
			"a tool that writes":         {tool("create_issue"), true},
			"a tool that nobody pinned":  {tool("frobnicate"), true},
		} {
			for _, con := range both {
				before := sent()
				_, err := c.call(w, p, string(con))
				var ke *kelso.Error
				limited := errors.As(err, &ke) && ke.Rule == core.RuleMay
				if want := c.changes && con == reads; limited != want {
					t.Errorf("%s, %s, on the one that is read only: %v: refused by the login's limit %v, want %v (%v)", shortcut, name, con == reads, limited, want, err)
				}
				if !limited {
					continue
				}
				if n := sent() - before; n != 0 {
					t.Errorf("%s, %s: %d requests reached the service", shortcut, name, n)
				}
				if by := ke.DecidedBy(); ke.Code != problem.PolicyDenied || by == nil || by.Layer != kelso.LayerAuthorization || by.ChangedBy != "grantor" ||
					ke.Detail != core.RuleMay+": this login may only read on this connection" {
					t.Errorf("%s, %s: %v, decided by %+v", shortcut, name, ke, by)
				}
			}
		}

		// Its lists offer no more than that.
		defs, err := w.cat.Ops(context.Background(), p)
		if err != nil {
			t.Fatal(err)
		}
		offered := map[core.ConnectionID]map[string]bool{reads: {}, writes: {}}
		for _, d := range defs {
			offered[d.Connection.ID][d.Op.Kind] = true
		}
		if offered[reads][manifest.KindWrite] || !offered[reads][manifest.KindRead] || !offered[writes][manifest.KindWrite] {
			t.Errorf("operations offered: %v", offered)
		}
		for con, want := range map[core.ConnectionID][]string{reads: {"get_me"}, writes: {"get_me", "create_issue", "frobnicate"}} {
			list, err := w.p.ListMCPTools(context.Background(), pipeline.MCPListRequest{Principal: p, Connection: string(con)})
			if err != nil {
				t.Fatal(err)
			}
			var names []string
			for _, tl := range list.Tools {
				names = append(names, tl.Name)
				if len(tl.Definition) == 0 {
					t.Errorf("%s has no definition", tl.Name)
				}
			}
			if !slices.Equal(names, want) {
				t.Errorf("tools offered: %v, want %v", names, want)
			}
		}
	}
}
