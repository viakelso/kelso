package apps_test

import (
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

// exchangeOwn exchanges the app's token for one of its own for /mcp, with the given kelso_session.
func (c *client) exchangeOwn(at, session string) (core.TokenResult, error) {
	r := c.tokenReq(core.TokenRequest{GrantType: tokens.GrantTokenExchange, SubjectToken: at,
		SubjectTokenType: tokens.TokenTypeAccess, Resource: issuer + "/mcp", KelsoSession: session}, false)
	r.DPoP = c.dpop.Proof(r.Method, r.URL, tokenstest.ProofOpts{AccessToken: at, IAT: c.e.clock.Now()})
	return c.e.svc.Token(c.e.ctx, c.e.wsp, r)
}

// An app starts no session, for itself or for an agent, while no policy rule can grant it that (05 Work sessions), and
// its own tokens stay in its own session. An agent it starts takes the state of that session along.
func TestAppStartsNoSession(t *testing.T) {
	for _, automation := range []core.AppAutomation{core.AutomationInteractive, core.AutomationAutomated} {
		t.Run(string(automation), func(t *testing.T) {
			e := setup(t)
			reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
			reg.Automation, reg.MintTaintFloor = automation, core.TaintNone
			c := e.register(&reg)
			tok := c.connect(e.owner, "ops:read agents:mint", nil)
			p := e.mustVerify(tok.AccessToken)
			before, _, err := c.mintAgent(p, tok.AccessToken, "child", "")
			if err != nil {
				t.Fatal(err)
			}
			persons, err := e.svc.CreateSession(e.ctx, e.web(e.owner), core.SessionRequest{})
			if err != nil {
				t.Fatal(err)
			}
			e.q(func(q *store.Queries) error {
				_, err := q.RaiseWorkSessionTaint(e.ctx, string(core.TaintHigh), string(e.wsp), string(p.Session))
				return err
			})
			if _, err := e.svc.CreateSession(e.ctx, p, core.SessionRequest{}); code(err) != problem.InsufficientScope {
				t.Errorf("POST /v1/sessions: %v", err)
			}
			for name, session := range map[string]string{"new": "new", "an agent's": string(before.Session), "a person's": string(persons.ID)} {
				if r, err := c.exchangeOwn(tok.AccessToken, session); oauthCode(err) != "invalid_scope" {
					t.Errorf("the app's own token, session %s: %v %v", name, r.Session, err)
				}
			}
			if r, _, err := c.mintAgent(p, tok.AccessToken, "new", ""); oauthCode(err) != "invalid_scope" {
				t.Errorf("an agent, session new: %v %v", r.Session, err)
			}

			for _, session := range []string{"", string(p.Session)} {
				if r, err := c.exchangeOwn(tok.AccessToken, session); err != nil || r.Session != p.Session {
					t.Errorf("the app's own token, session %q: in %s, not in its own: %v", session, r.Session, err)
				}
			}
			for _, session := range []string{"", "child"} {
				r, _, err := c.mintAgent(p, tok.AccessToken, session, "")
				if err != nil {
					t.Fatalf("an agent, session %q: %v", session, err)
				}
				ap := e.mustVerify(r.AccessToken)
				if ws, err := e.svc.GetSession(e.ctx, ap, ap.Session); err != nil || ws.ID == p.Session || ws.Taint != core.TaintHigh {
					t.Errorf("an agent, session %q: starts at %s in %s: %v", session, ws.Taint, ws.ID, err)
				}
			}
		})
	}
}

// An app whose family has no work session has none to start an agent from, and gets no new one for it either.
func TestAppWithoutSessionMintsNoAgent(t *testing.T) {
	e := setup(t)
	reg := registration(tokenstest.NewES256(), core.ScopeOpsRead, core.ScopeAgentsMint)
	c := e.register(&reg)
	tok := c.connect(e.owner, "ops:read agents:mint", nil)
	p := e.mustVerify(tok.AccessToken)
	if _, err := e.db.Admin.Exec(e.ctx, `UPDATE token_families SET wsid = NULL WHERE id = $1`, string(p.Family)); err != nil {
		t.Fatal(err)
	}
	tok, err := c.refresh(tok.RefreshToken)
	if err != nil || tok.Session != "" {
		t.Fatalf("renewed into session %q: %v", tok.Session, err)
	}
	for session, want := range map[string]string{"": "invalid_scope", "new": "invalid_scope", "child": "invalid_request"} {
		if r, _, err := c.mintAgent(p, tok.AccessToken, session, ""); oauthCode(err) != want {
			t.Errorf("kelso_session %q: in %q, %v, want %s", session, r.Session, err, want)
		}
	}
}
