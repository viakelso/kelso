package admin_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/tlog"
)

// The grants of a sign-in and of a check name who asks, by the session or token alone. A broker that would refuse a grant for
// the field gets none, and both work.
func TestSignInNamesItsConsumer(t *testing.T) {
	w := newWorld(t)
	con := w.create("work", gen.ShortcutReadOnly, nil)
	app := ids.New(ids.PrefixApp)
	w.q(func(q *store.Queries) error {
		if err := q.AppInsert(w.ctx, store.AppInsertParams{WorkspaceID: string(w.wsp), ID: app, Name: "Board", ClientID: app,
			RedirectUris: []string{"https://board.test/cb"}, CreatedAt: time.Now()}); err != nil {
			return err
		}
		return q.AppUpsertConsent(w.ctx, store.AppUpsertConsentParams{WorkspaceID: string(w.wsp), UserID: string(w.owner),
			AppID: app, Scopes: []string{core.ScopeOpsRead}, Connections: []string{con.Id}, ConsentedAt: time.Now()})
	})
	owner, ok := core.PrincipalFrom(w.as())
	if !ok {
		t.Fatal("no principal")
	}
	for _, tc := range []struct {
		name     string
		protocol uint32
		as       func(*core.Principal)
		want     string
	}{
		{"kelso's own page", grant.ConsumerProtocol, func(p *core.Principal) { p.WebSession = "ses" }, grant.ConsumerKelso},
		{"a token", grant.ConsumerProtocol, func(p *core.Principal) { p.Family = "fam" }, grant.ConsumerPrograms},
		{"a token under another's client id", grant.ConsumerProtocol, func(p *core.Principal) { p.Family, p.ClientID = "fam", app }, grant.ConsumerPrograms},
		{"an app's token", grant.ConsumerProtocol, func(p *core.Principal) { p.Family, p.App = "fam", app }, app},
		{"in somebody's name", grant.ConsumerProtocol, func(*core.Principal) {}, ""},
		{"an older broker", grant.ConsumerProtocol - 1, func(p *core.Principal) { p.WebSession = "ses" }, ""},
	} {
		p := owner
		tc.as(&p)
		w.broker.consumers = tc.protocol
		ctx, before := core.WithPrincipal(w.ctx, p), len(w.audit.Entries())
		w.clock.Advance(admin.CheckInterval) // a check right after another asks nobody
		if _, err := w.admin.BeginConnectionOAuth(ctx, gen.BeginConnectionOAuthRequestObject{Connection: "work"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if _, err := w.admin.CheckConnection(ctx, gen.CheckConnectionRequestObject{Connection: "work"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		for i, op := range []string{"oauth.begin", "check"} {
			if got := w.broker.grants[len(w.broker.grants)-2+i].Act; got.Op != op || got.Consumer != tc.want {
				t.Errorf("%s: %s signed for %q, want %s for %q", tc.name, got.Op, got.Consumer, op, tc.want)
			}
		}
		// The entries say the same, and keep the opening of the receipt.
		ran := 0
		for _, e := range w.audit.Entries()[before:] {
			if e.Fields["grant"] == nil {
				continue
			}
			ran++
			c, _ := e.Fields["consumer"].(string)
			if o, _ := e.Fields[tlog.MemberOpenings].([]tlog.Opening); c != tc.want || len(o) != 1 || o[0].Receipt != e.Fields["receipt"] {
				t.Errorf("%s: %s is for %q with %d openings, want %q", tc.name, e.Event, c, len(o), tc.want)
			}
		}
		if ran == 0 {
			t.Errorf("%s: no entry with a grant", tc.name)
		}
	}
}
