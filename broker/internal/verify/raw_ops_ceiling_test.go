package verify_test

import (
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestRawRequestOnAnOpRouteNeedsTheOp: a raw request the manifest classifies by an op's route runs only when the
// ceiling's ops cover that op (or another op of the same route), as the typed op would; a raw request that matches
// no op route is the raw tier's alone. So a ceiling of ops ["atlassian.jira.*"] keeps Confluence's op routes closed
// on the raw tier too (the interim step before a ceiling surfaces field).
func TestRawRequestOnAnOpRouteNeedsTheOp(t *testing.T) {
	h := newHarness(t)
	c := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"github.repo.*"}, Raw: brokerlocal.TierAllow,
		MCP: brokerlocal.TierDeny, Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
	rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &c, AllowSharedAccount: true})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
		Secret: []byte(h.secret)}); err != nil {
		t.Fatal(err)
	}
	raw := func(r httpReq) verify.Result {
		return h.execHTTP(h.sign(h.gk, h.baseGrant(rec.ID, ceiling.OpRawHTTP, r)), r)
	}
	// github.issue.get's route: the ceiling has no github.issue.* op.
	expectStatus(t, raw(issueGet()), brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	expectStatus(t, raw(commentCreate()), brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	// A path no op declares stays open under the raw tier.
	commits := httpReq{method: http.MethodGet, url: "https://api.github.com/repos/acme/app/commits",
		header: http.Header{"Accept": {"application/json"}}}
	expectStatus(t, raw(commits), brokerv1.ExecResult_OK, "")
	// The wide connection (ops github.*) still runs the raw request on the op's route.
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
}
