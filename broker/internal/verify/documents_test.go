package verify_test

import (
	"encoding/json"
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// linearRO adds a read-only Linear connection (ops linear.*, access read, no raw tier) with an API key.
func (h *harness) linearRO(t *testing.T) string {
	t.Helper()
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: []string{"linear.*"}, Raw: brokerlocal.TierDeny,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "linear", Major: 1, Ceiling: &c})
	if err != nil {
		t.Fatal(err)
	}
	key := "lin_api_" + canary.New("verify-linear")
	h.prober.m[key] = "org:user"
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(key)}); err != nil {
		t.Fatal(err)
	}
	return rec.ID
}

// linearQuery is the document linear.team.list sends (connectors/linear), pinned on its read_post route.
func linearQuery(t *testing.T) string {
	t.Helper()
	m, err := fakes.Manifest(fakes.ServiceLinear)
	if err != nil {
		t.Fatal(err)
	}
	const q = "query Teams($first: Int!, $after: String) {\nteams(first: $first, after: $after) { nodes { id key name description } pageInfo { hasNextPage endCursor } } }"
	for _, o := range m.Ops {
		if o.ID == "linear.team.list" && len(o.Routes) == 1 && o.Routes[0].ReadPost && len(o.Routes[0].Documents) == 1 &&
			o.Routes[0].Documents[0] == manifest.DocumentHash(q) {
			return q
		}
	}
	t.Fatal("linear.team.list does not pin its one document on a read_post route")
	return ""
}

func linearReq(t *testing.T, query, op, rawQuery string) httpReq {
	t.Helper()
	b, err := json.Marshal(map[string]any{"query": query, "operationName": op, "variables": map[string]any{"first": 50}})
	if err != nil {
		t.Fatal(err)
	}
	u := "https://api.linear.app/graphql"
	if rawQuery != "" {
		u += "?" + rawQuery
	}
	return httpReq{method: http.MethodPost, url: u, body: b,
		header: http.Header{"Accept": {"application/json"}, "Content-Type": {"application/json"}}}
}

// TestGraphQLDocumentPin: on Linear, whose reads are read_post routes of the one GraphQL URL, a read grant within a
// read-only ceiling runs its op's pinned document, and the same grant carrying any other document (a mutation, as
// a compromised gateway would sign it) is refused at step 8 before any request is sent (09 Tier 3, 04).
func TestGraphQLDocumentPin(t *testing.T) {
	h := newHarness(t)
	con := h.linearRO(t)
	q := linearQuery(t)
	read := func(r httpReq) verify.Result {
		g := h.baseGrant(con, "linear.team.list@1", r)
		g.Cls.Kind = manifest.KindRead // a read_post POST is a read
		return h.execHTTP(h.sign(h.gk, g), r)
	}
	ok := read(linearReq(t, q, "Teams", ""))
	expectStatus(t, ok, brokerv1.ExecResult_OK, "")
	if h.out.count() != 1 {
		t.Fatalf("the pinned query: %d requests sent", h.out.count())
	}
	for name, r := range map[string]httpReq{
		"mutation":       linearReq(t, "mutation IssueDelete($id: String!) { issueDelete(id: $id) { success } }", "IssueDelete", ""),
		"other_query":    linearReq(t, "query Teams { teams { nodes { id key name description members { nodes { email } } } } }", "Teams", ""),
		"url_query":      linearReq(t, q, "Teams", "query=mutation%7BissueDelete(id%3A%22x%22)%7Bsuccess%7D%7D"),
		"batch":          {method: http.MethodPost, url: "https://api.linear.app/graphql", header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`[{"query":"mutation { issueDelete(id: \"x\") { success } }"}]`)},
		"graphql_type":   {method: http.MethodPost, url: "https://api.linear.app/graphql", header: http.Header{"Content-Type": {"application/graphql"}}, body: linearReq(t, q, "Teams", "").body},
		"duplicate_keys": {method: http.MethodPost, url: "https://api.linear.app/graphql", header: http.Header{"Content-Type": {"application/json"}}, body: []byte(`{"query":"mutation { issueDelete(id: \"x\") { success } }","query":` + jsonQuote(q) + `}`)},
	} {
		expectStatus(t, read(r), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
		if h.out.count() != 1 {
			t.Fatalf("%s: a request was sent", name)
		}
	}
}

func jsonQuote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestGraphQLDocumentPinRaw: with a raw tier on a manifest whose GraphQL route pins documents, a raw
// request that matches the pinned route is refused at step 8 before anything is sent, whatever it carries and in
// any letter case of the path: the raw tier is no way around the pin.
func TestGraphQLDocumentPinRaw(t *testing.T) {
	editManifest = func(id string, m *manifest.Manifest) {
		if id == fakes.ServiceLinear {
			m.Raw = &manifest.Raw{Base: "https://api.linear.app", Prefixes: []string{"/graphql"}}
		}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"linear.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "linear", Major: 1, Ceiling: &c})
	if err != nil {
		t.Fatal(err)
	}
	key := "lin_api_" + canary.New("verify-linear-raw")
	h.prober.m[key] = "org:user"
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(key)}); err != nil {
		t.Fatal(err)
	}
	// The typed op still runs on this connection.
	typed := linearReq(t, linearQuery(t), "Teams", "")
	g := h.baseGrant(rec.ID, "linear.team.list@1", typed)
	g.Cls.Kind = manifest.KindRead
	expectStatus(t, h.execHTTP(h.sign(h.gk, g), typed), brokerv1.ExecResult_OK, "")
	mutation := linearReq(t, "mutation IssueDelete($id: String!) { issueDelete(id: $id) { success } }", "IssueDelete", "")
	upper := mutation
	upper.url = "https://api.linear.app/GRAPHQL"
	for name, r := range map[string]httpReq{"pinned_query": typed, "mutation": mutation, "upper_case": upper} {
		for _, kind := range []string{manifest.KindRead, manifest.KindWrite} {
			g := h.baseGrant(rec.ID, ceiling.OpRawHTTP, r)
			g.Cls.Kind = kind
			if kind == manifest.KindWrite {
				g.Cls.Eff = []grant.Effect{grant.EffectOutward} // the union of the matched ops' effects
			}
			expectStatus(t, h.execHTTP(h.sign(h.gk, g), r), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
			if h.out.count() != 1 {
				t.Fatalf("%s as %s: a request was sent", name, kind)
			}
		}
	}
}
