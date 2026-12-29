package events

import (
	"encoding/json"
	"maps"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/apps"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// An app creates a watch on a connection its user left ticked and is refused on an unticked one, with the real
// registry: the consent is read for (root user, app), not through the user-only Consents.
func TestWatchAppConsentRegistry(t *testing.T) {
	w := newWorld(t)
	reg, err := apps.New(apps.Config{Tx: w.st.WithWorkspace, Clock: w.clock, Issuer: "https://gw.test"})
	if err != nil {
		t.Fatal(err)
	}
	w.watches.cfg.Apps = reg
	jwk := maps.Clone(tokenstest.NewES256().JWK())
	jwk["kid"] = "k1"
	set, _ := json.Marshal(map[string]any{"keys": []any{jwk}})
	admin := w.user(w.owner, "")
	app, err := reg.Register(apps.WithHost(w.ctx), admin, core.AppRegistration{Name: "Board",
		RedirectURIs: []string{"https://board.test/cb"}, JWKS: set,
		Grants: []string{tokens.GrantAuthorizationCode, tokens.GrantRefreshToken},
		Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead}, Automation: core.AutomationInteractive}, nil)
	if err != nil {
		t.Fatal(err)
	}
	consent := func(cons ...core.ConnectionID) {
		t.Helper()
		if cons == nil {
			cons = []core.ConnectionID{}
		}
		w.q(func(q *store.Queries) error {
			return reg.Consent(w.ctx, q, w.wsp, w.owner, app.App, core.ConsentChoice{
				Scopes: []string{core.ScopeEventsWatch, core.ScopeEventsRead}, Connections: cons})
		})
	}
	p := w.user(w.owner, string(app.App))
	sub := w.subscription(p, "full")
	if _, err := w.create(p, sub, project42, "issue.updated"); codeOf(err) != problem.ConsentRequired {
		t.Fatalf("no consent: %v", err)
	}
	consent() // the connection unticked
	if _, err := w.create(p, sub, project42, "issue.updated"); codeOf(err) != problem.ConsentRequired {
		t.Fatalf("unticked connection: %v", err)
	}
	consent(w.con)
	w.mustCreate(p, sub, project42, "issue.updated")
}
