package admin_test

import (
	"testing"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/grant"
)

// The grant of a sign-in names who begins it, by the session or token alone. A broker that doesn't announce the field gets
// none, because it would refuse the grant, and the sign-in works.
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
		{"kelso's own page", 1, func(p *core.Principal) { p.WebSession = "ses" }, grant.ConsumerKelso},
		{"a token", 1, func(p *core.Principal) { p.Family = "fam" }, grant.ConsumerPrograms},
		{"a token under another's client id", 1, func(p *core.Principal) { p.Family, p.ClientID = "fam", app }, grant.ConsumerPrograms},
		{"an app's token", 1, func(p *core.Principal) { p.Family, p.App = "fam", app }, app},
		{"in somebody's name", 1, func(*core.Principal) {}, ""},
		{"an older broker", 0, func(p *core.Principal) { p.WebSession = "ses" }, ""},
	} {
		p := owner
		tc.as(&p)
		w.broker.consumers = tc.protocol
		if _, err := w.admin.BeginConnectionOAuth(core.WithPrincipal(w.ctx, p), gen.BeginConnectionOAuthRequestObject{Connection: "work"}); err != nil {
			t.Fatalf("%s: %v", tc.name, err)
		}
		if got := w.broker.grants[len(w.broker.grants)-1].Act; got.Op != "oauth.begin" || got.Consumer != tc.want {
			t.Errorf("%s: %s signed for %q, want %q", tc.name, got.Op, got.Consumer, tc.want)
		}
	}
}
