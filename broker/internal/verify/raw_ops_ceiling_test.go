package verify_test

import (
	"net/http"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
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
	// With a "/" at its end an op's path is no op's, and the op has to be in the ceiling all the same.
	slash := func(r httpReq) httpReq { r.url += "/"; return r }
	before := h.out.count()
	expectStatus(t, raw(slash(issueGet())), brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
	if h.out.count() != before {
		t.Error("a refused request was sent")
	}
	expectStatus(t, raw(slash(commits)), brokerv1.ExecResult_OK, "")
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, slash(issueGet()))), slash(issueGet())), brokerv1.ExecResult_OK, "")
	// The wide connection (ops github.*) still runs the raw request on the op's route.
	expectStatus(t, h.execHTTP(h.sign(h.gk, h.baseGrant(h.con, ceiling.OpRawHTTP, issueGet())), issueGet()), brokerv1.ExecResult_OK, "")
}

// A raw request on a long read's route needs the reads that the route returns in the ceiling's ops, all of them, and not the
// long read: a repository's comments are also those on pull requests. The op of a single issue or pull request, whose route
// fits the path too, isn't enough.
func TestRawRequestOnALongReadsRouteNeedsWhatItReturns(t *testing.T) {
	shipped, err := manifests.Get("github", 1)
	if err != nil {
		t.Fatal(err)
	}
	editManifest = func(id string, m *manifest.Manifest) {
		if id != "github" {
			return
		}
		if *m, err = manifest.Decode(shipped.JSON); err != nil {
			t.Fatal(err)
		}
	}
	h := newHarness(t)
	editManifest = nil
	for _, c := range []struct {
		ops  []string
		path string
		runs bool
	}{
		{[]string{"github.issue.list"}, "/issues", true},
		{[]string{"github.repo.activity.list"}, "/issues", false},
		{[]string{"github.issue.comment.list", "github.pull.list"}, "/issues/comments", true},
		{[]string{"github.pull.list"}, "/issues/comments", false},
		{[]string{"github.repo.activity.list"}, "/issues/comments", false},
		{[]string{"github.issue.get"}, "/issues/comments", false},
		{[]string{"github.issue.get", "github.issue.comment.list"}, "/issues/comments", false},
		{[]string{"github.pull.review.list"}, "/pulls/comments", true},
		{[]string{"github.pull.get"}, "/pulls/comments", false},
		{[]string{"github.pull.get", "github.pull.checks.get"}, "/pulls/comments", false},
		{[]string{"github.pull.list"}, "/pulls/comments", false},
	} {
		ceil := brokerlocal.Ceiling{Access: brokerlocal.AccessRead, Ops: c.ops, Raw: brokerlocal.TierAllow, MCP: brokerlocal.TierDeny,
			Rate: brokerlocal.Rate{RPS: 1000, Burst: 1000, Concurrency: 100}}
		rec, err := h.state.LocalAddConnection(h.ctx, state.LocalConnection{Connector: "github", Major: 1, Ceiling: &ceil, AllowSharedAccount: true})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := h.state.LocalSetCredential(h.ctx, state.Commit{Connection: rec.ID, Slot: "default", Kind: store.KindToken,
			Secret: []byte(h.secret)}); err != nil {
			t.Fatal(err)
		}
		r := issueGet()
		r.url = "https://api.github.com/repos/acme/app" + c.path
		before := h.out.count()
		res := h.execHTTP(h.sign(h.gk, h.baseGrant(rec.ID, ceiling.OpRawHTTP, r)), r)
		if c.runs {
			expectStatus(t, res, brokerv1.ExecResult_OK, "")
			continue
		}
		expectStatus(t, res, brokerv1.ExecResult_REFUSED, grant.RefusalCeilingDenied)
		if h.out.count() != before {
			t.Errorf("%v, %s: a refused request was sent", c.ops, c.path)
		}
	}
}
