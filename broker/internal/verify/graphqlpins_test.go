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
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const viewerQuery = "query Viewer { viewer { login } }"

func gqlReq(t *testing.T, query string) httpReq {
	t.Helper()
	b, err := json.Marshal(map[string]any{"query": query, "variables": map[string]any{}})
	if err != nil {
		t.Fatal(err)
	}
	return httpReq{method: http.MethodPost, url: "https://api.github.com/graphql", body: b,
		header: http.Header{"Content-Type": {"application/json"}}}
}

// TestRawGraphQLPinnedQueries (31 The broker classifies too): a raw GraphQL request is a read when its
// body is a query the manifest pins, or a document of queries and fragments only that names no sensitive root
// (manifest.QueryOnly); anything else is a write. Under a ceiling that allows raw reads only, those reads run and
// nothing else does; a read grant carrying a mutation, a subscription or a sensitive name is refused at step 8
// whatever the ceiling, before anything is sent.
func TestRawGraphQLPinnedQueries(t *testing.T) {
	editManifest = func(id string, m *manifest.Manifest) {
		if id == fakes.ServiceGitHub {
			m.GraphQL = &manifest.GraphQL{Path: "/graphql", SensitiveRoots: []string{"secrets"},
				Queries: []manifest.PinnedQuery{{ID: "github.graphql.viewer", Document: manifest.DocumentHash(viewerQuery)}}}
		}
	}
	defer func() { editManifest = nil }()
	h := newHarness(t)
	add := func(access, raw string) string {
		c := brokerlocal.Ceiling{Access: access, Ops: []string{"github.*"}, Raw: raw, MCP: brokerlocal.TierDeny,
			Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
		rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c,
			AllowSharedAccount: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default",
			Kind: store.KindToken, Secret: []byte(h.secret)}); err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	readOnly := add(brokerlocal.AccessRead, brokerlocal.TierRead)
	rawRead := add(brokerlocal.AccessReadWrite, brokerlocal.TierRead)
	wide := h.con // read_write, raw allow
	exec := func(con, kind string, r httpReq) verify.Result {
		g := h.baseGrant(con, ceiling.OpRawGraphQL, r)
		g.Cls.Kind = kind
		return h.execHTTP(h.sign(h.gk, g), r)
	}
	pinned := gqlReq(t, "query Viewer {\n  viewer { login }\n}")
	other := gqlReq(t, "query { viewer { email } }")
	mutation := gqlReq(t, "mutation { deleteRepository(input: {id: \"x\"}) { clientMutationId } }")
	mixed := gqlReq(t, "query A { viewer { login } } mutation B { deleteRepository(input: {}) { clientMutationId } }")
	subscription := gqlReq(t, "subscription { issues { id } }")
	sensitive := gqlReq(t, "query { repository(owner: \"o\", name: \"r\") { s: secrets { name } } }")
	extensions, err := json.Marshal(map[string]any{"query": "query { viewer { login } }",
		"extensions": map[string]any{"persistedQuery": map[string]any{"sha256Hash": "x"}}})
	if err != nil {
		t.Fatal(err)
	}
	persisted := httpReq{method: http.MethodPost, url: "https://api.github.com/graphql", body: extensions,
		header: http.Header{"Content-Type": {"application/json"}}}
	sent := 0
	ok := func(name string, res verify.Result) {
		t.Helper()
		expectStatus(t, res, brokerv1.ExecResult_OK, "")
		if sent++; h.out.count() != sent {
			t.Fatalf("%s: %d requests sent, want %d", name, h.out.count(), sent)
		}
	}
	refused := func(name, code string, res verify.Result) {
		t.Helper()
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, code)
		if h.out.count() != sent {
			t.Fatalf("%s: a refused request was sent", name)
		}
	}
	ok("pinned on a read-only connection", exec(readOnly, manifest.KindRead, pinned))
	ok("pinned on raw: read", exec(rawRead, manifest.KindRead, pinned))
	ok("pinned on the wide connection", exec(wide, manifest.KindRead, pinned))
	ok("unpinned write on the wide connection", exec(wide, manifest.KindWrite, other))
	ok("unpinned query as a read, wide", exec(wide, manifest.KindRead, other))
	ok("unpinned query on raw: read", exec(rawRead, manifest.KindRead, other))
	ok("unpinned query on a read-only connection", exec(readOnly, manifest.KindRead, other))
	refused("mutation as a read, wide", grant.RefusalRouteMismatch, exec(wide, manifest.KindRead, mutation))
	refused("mutation as a read, raw: read", grant.RefusalRouteMismatch, exec(rawRead, manifest.KindRead, mutation))
	refused("query beside a mutation as a read", grant.RefusalRouteMismatch, exec(rawRead, manifest.KindRead, mixed))
	refused("subscription as a read", grant.RefusalRouteMismatch, exec(rawRead, manifest.KindRead, subscription))
	refused("sensitive field as a read", grant.RefusalRouteMismatch, exec(rawRead, manifest.KindRead, sensitive))
	refused("persisted query as a read", grant.RefusalRouteMismatch, exec(rawRead, manifest.KindRead, persisted))
	refused("query as a write, raw: read", grant.RefusalCeilingDenied, exec(rawRead, manifest.KindWrite, other))
	refused("write on a read-only connection", grant.RefusalCeilingDenied, exec(readOnly, manifest.KindWrite, pinned))
}
