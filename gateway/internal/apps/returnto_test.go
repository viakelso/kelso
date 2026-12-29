package apps_test

import (
	"encoding/json"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// approval stores a pending approval requested by p.
func (e *env) approval(p core.Principal) core.ApprovalID {
	e.t.Helper()
	id := ids.New(ids.PrefixApproval)
	chain := make([]string, len(p.Chain.IDs))
	for i, c := range p.Chain.IDs {
		chain[i] = string(c)
	}
	e.q(func(q *store.Queries) error {
		_, err := q.ApprovalInsert(e.ctx, store.ApprovalInsertParams{WorkspaceID: string(e.wsp), ID: id, CallID: "call_1",
			RequesterLeaf: string(p.ID), RequesterRoot: string(p.Root()), Chain: chain, ChainHash: []byte{1},
			FamilyID: string(p.Family), ConnectionID: string(e.conA), Op: "github.issue.close@1", Tier: "op", Action: "call",
			Dh: []byte{1}, Bind: json.RawMessage(`{}`), Bh: json.RawMessage(`{}`), N: 1, Effects: []string{}, Rules: []string{}, Summary: "close",
			Preview: json.RawMessage(`{}`), Context: json.RawMessage(`{}`), PolicyVersion: []byte{1},
			Approvers: json.RawMessage(`{}`), Quorum: 1, Now: e.clock.Now(), ExpiresAt: e.clock.Now().Add(3600e9)})
		return err
	})
	return core.ApprovalID(id)
}

// TestReturnTo: the approval page's return_to is accepted only on the origin of a redirect URI registered for the
// active app the requester acts with, the app's own token or an agent it minted; any path on that origin is fine;
// another origin, scheme, port, userinfo or a fragment is not, nor an approval whose requester has no app, nor one
// whose app is disabled.
func TestReturnTo(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint) // redirect https://board.test/cb
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	ap := e.mustVerify(tok.AccessToken)
	agent, _, err := c.mintAgent(ap, tok.AccessToken, "", "")
	if err != nil {
		t.Fatal(err)
	}
	byApp, byAgent := e.approval(ap), e.approval(e.mustVerify(agent.AccessToken))
	own := e.web(e.owner)
	own.Family = "fam_none"
	byUser := e.approval(own)

	for _, apr := range []core.ApprovalID{byApp, byAgent} {
		r, err := e.reg.ReturnTo(e.ctx, e.wsp, apr, "https://Board.test:443/items/7?tab=1")
		if err != nil {
			t.Fatalf("%s: %v", apr, err)
		}
		if r.Origin != "https://board.test" || r.App != c.app.App || r.AppName != "Board" ||
			r.URL != "https://board.test/items/7?tab=1" {
			t.Fatalf("return = %+v", r)
		}
	}
	for _, to := range []string{"", "https://evil.test/cb", "http://board.test/cb", "https://board.test:8443/cb",
		"https://user@board.test/cb", "https://board.test/cb#x", "//board.test/cb", "/cb", "javascript:alert(1)",
		"https://board.test.evil.test/", "https://board.test\\@evil.test/", "https://board.test/\ncb",
		"data:text/html,x", "https:board.test/cb"} {
		if _, err := e.reg.ReturnTo(e.ctx, e.wsp, byApp, to); code(err) != problem.InvalidInput {
			t.Fatalf("%q: %v", to, err)
		}
	}
	if _, err := e.reg.ReturnTo(e.ctx, e.wsp, byUser, "https://board.test/cb"); code(err) != problem.InvalidInput {
		t.Fatalf("no app: %v", err)
	}
	if err := e.reg.Disable(e.ctx, e.web(e.owner), c.app.App); err != nil {
		t.Fatal(err)
	}
	if _, err := e.reg.ReturnTo(e.ctx, e.wsp, byApp, "https://board.test/cb"); code(err) != problem.InvalidInput {
		t.Fatalf("a disabled app: %v", err)
	}
}

// FuzzReturnTo: the check never panics and accepts only https URLs on the registered origin.
func FuzzReturnTo(f *testing.F) {
	for _, s := range []string{"https://board.test/cb", "https://board.test:443/x", "https://[::1]/", "https://a@b/",
		"https://board.test%2f@evil/", "https://board.test/%0a", "https://Þ/", "https://board.test/ä", "https://%80/", "https://bo%61rd.test/cb"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		u, origin, ok := apps.ReturnOriginForTest(s)
		if ok && (u.Scheme != "https" || u.User != nil || u.Fragment != "" || origin == "" ||
			!strings.HasPrefix(u.String(), origin+"/") && u.String() != origin && !strings.HasPrefix(u.String(), origin+"?")) {
			t.Fatalf("%q accepted as %v (%s)", s, u, origin)
		}
	})
}
