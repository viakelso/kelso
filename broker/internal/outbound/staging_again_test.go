package outbound_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// againWorld is a managed workspace of a service whose host and connections allow everything.
func againWorld(t *testing.T, service managedOAuthService) *hostWorld {
	t.Helper()
	w, _ := managedServiceWorld(t, service)
	w.state.SetGatewayFileProtocol(grant.FileProtocol)
	_, err := w.state.LocalEditSettings(w.ctx, func(s *brokerlocal.BrokerSettings) bool { s.CreationCap = allowsAll(); return true })
	must(t, err)
	return w
}

func allowsAll() brokerlocal.Ceiling {
	c := wide
	c.MCP, c.Files = brokerlocal.TierAllow, brokerlocal.TierAllow
	return c
}

// customerSignsIn goes through a staged sign-in in the way variant, again to the connection again unless that is empty, and returns the
// connection and the scope that the service was asked for.
func (w *hostWorld) customerSignsIn(t *testing.T, service managedOAuthService, session, variant, again string) (con, scope string) {
	t.Helper()
	c := allowsAll()
	add := state.LocalConnection{Connector: service.name, Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Ceiling: &c}
	if service.name == "gitlab" {
		add.Config = map[string]string{"host": fakes.HostGitLab}
	}
	rec, err := w.state.LocalAddConnection(w.ctx, add)
	must(t, err)
	a := stageAction(rec.ID, session)
	a.StagingBegin.Authorization, a.StagingBegin.Reconnect = variant, again
	begun := stagedResult(t, w.stagingCall(a), "begun")
	u, err := url.Parse(begun.Oauth.AuthorizeUrl)
	must(t, err)
	code, st := w.consent(begun.Oauth.AuthorizeUrl)
	a.Op, a.Staging.Generation, a.OauthState, a.OauthCode = grant.OpStagingStage, begun.Generation, st, code
	stagedResult(t, w.stagingCall(a), "staged")
	out := stagedResult(t, w.stagingCall(nextStageAction(a, grant.OpStagingActivate)), "activated")
	if again != "" && (out.Connection != again || !out.Reconnected || out.Limited) {
		t.Fatalf("signing in again: %s", out)
	}
	return out.Connection, u.Query().Get("scope")
}

// writes are requests that change something at a service, one for each way to it. The first is one the service carries out.
func (w *world) writes(t *testing.T, service, con string) map[string]func() verify.Result {
	t.Helper()
	header := http.Header{"Accept": {"application/json"}, "Content-Type": {"application/json"}}
	if service == "gitlab" {
		issues := httpReq{method: http.MethodPost, url: fmt.Sprintf("https://%s/api/v4/projects/%d/issues", fakes.HostGitLab, fakes.GitLabProject), header: header, body: []byte(`{"title":"again"}`)}
		mutation := httpReq{method: http.MethodPost, url: "https://" + fakes.HostGitLab + "/api/graphql", header: header, body: []byte(`{"query":"mutation { a { b } }"}`)}
		return map[string]func() verify.Result{
			"op": func() verify.Result {
				return w.call(con, "gitlab.issue.create@1", issues, "write", grant.EffectOutward)
			},
			"raw":     func() verify.Result { return w.call(con, ceiling.OpRawHTTP, issues, "write", grant.EffectOutward) },
			"graphql": func() verify.Result { return w.call(con, ceiling.OpRawGraphQL, mutation, "write", grant.EffectOutward) },
			"file":    func() verify.Result { return w.call(con, "gitlab.file.put@1", issues, "write", grant.EffectOutward) },
		}
	}
	body, err := json.Marshal(map[string]any{"operationName": "CommentCreate", "variables": map[string]any{"issue": "ENG-1", "body": "again"}, "query": `mutation CommentCreate($issue: String!, $body: String!) {
commentCreate(input: {issueId: $issue, body: $body}) { success } }`})
	must(t, err)
	comment := httpReq{method: http.MethodPost, url: "https://" + fakes.HostLinear + "/graphql", header: header, body: body}
	return map[string]func() verify.Result{
		"op": func() verify.Result {
			return w.call(con, "linear.comment.create@1", comment, "write", grant.EffectOutward)
		},
		"graphql": func() verify.Result { return w.call(con, ceiling.OpRawGraphQL, comment, "write", grant.EffectOutward) },
		"file": func() verify.Result {
			return w.call(con, "linear.file.upload@1", comment, "write", grant.EffectOutward)
		},
		"mcp": func() verify.Result { return w.mcpExec(con, "linear", "create_comment", "write", nil, `{}`) },
	}
}

func (w *world) reads(t *testing.T, service, con string) verify.Result {
	if service == "gitlab" {
		return w.gitlabProject(con, fakes.HostGitLab)
	}
	return w.call(con, "linear.team.list@1", linearTeams(t), "read")
}

// An account that could write and is signed in to again only to read isn't written to any more, in no way and also after its token
// was renewed, though the token holds exactly what was agreed to and the connection keeps its ceiling. The other way writes again.
func TestSignedInAgainOnlyToReadStopsEveryWrite(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w := againWorld(t, service)
			host := service.servers[0][len("https://"):]
			con, _ := w.customerSignsIn(t, service, "cse_writes", "oauth_app", "")
			sent := map[string]string{"gitlab": "raw", "linear": "graphql"}[service.name] // the one the service carries out as it is
			expect(t, w.writes(t, service.name, con)[sent](), brokerv1.ExecResult_OK, "")

			w.customerSignsIn(t, service, "cse_reads", "oauth_app_read", con)
			refused := func(when string) {
				t.Helper()
				for name, write := range w.writes(t, service.name, con) {
					n := len(w.env.Requests(host))
					r := write()
					if r.Frame.GetRefusal() != grant.RefusalUseNotPermitted || r.Frame.GetRefusalDetail() != string(appuse.SignedInToRead) {
						t.Errorf("%s, %s: %s %s %s", when, name, r.Frame.GetStatus(), r.Frame.GetRefusal(), r.Frame.GetRefusalDetail())
					}
					if len(w.env.Requests(host)) != n {
						t.Errorf("%s, %s: reached the service", when, name)
					}
				}
				expect(t, w.reads(t, service.name, con), brokerv1.ExecResult_OK, "")
			}
			refused("signed in")
			cred := w.credentialOf(con)
			cred.Secret.Clear()
			renewed, err := w.oauth.Refresh(w.ctx, con, brokerlocal.SlotDefault, cred.Version)
			must(t, err)
			renewed.Secret.Clear()
			refused("renewed")
			if rec, ok, err := w.state.StoredRecord(con); err != nil || !ok || rec.Ceiling.Access != brokerlocal.AccessReadWrite {
				t.Fatalf("the connection's own ceiling changed: %+v %v", rec.Ceiling, err)
			}

			w.customerSignsIn(t, service, "cse_writes_again", "oauth_app", con)
			expect(t, w.writes(t, service.name, con)[sent](), brokerv1.ExecResult_OK, "")
		})
	}
}

// Signing in again without a way takes that of the connection's credential, never the manifest's first, which asks for more. The
// gateway may not know it, and the connection proposed for the new sign-in has none.
func TestSigningInAgainWithoutAWayKeepsIt(t *testing.T) {
	for _, service := range managedOAuthServices {
		t.Run(service.name, func(t *testing.T) {
			w := againWorld(t, service)
			con, only := w.customerSignsIn(t, service, "cse_reads", "oauth_app_read", "")
			if _, asked := w.customerSignsIn(t, service, "cse_again", "", con); asked != only {
				t.Fatalf("asked for %q, the person agreed to %q", asked, only)
			}
			w.customerSignsIn(t, service, "cse_writes", "oauth_app", con)
			if _, asked := w.customerSignsIn(t, service, "cse_writes_again", "", con); asked == only {
				t.Fatalf("a way that writes became %q", asked)
			}

			// One that isn't signed in to has no way to keep.
			c := allowsAll()
			add := state.LocalConnection{Connector: service.name, Major: 1, Scope: brokerlocal.ScopePersonal, Owner: usrA, Ceiling: &c}
			if service.name == "gitlab" {
				add.Config = map[string]string{"host": fakes.HostGitLab}
			}
			empty, err := w.state.LocalAddConnection(w.ctx, add)
			must(t, err)
			next, err := w.state.LocalAddConnection(w.ctx, add)
			must(t, err)
			a := stageAction(next.ID, "cse_unknown")
			a.StagingBegin.Reconnect = empty.ID
			if r := w.stagingCall(a); r.GetStaging().GetStatus() == "begun" || r.GetStaging().GetOauth().GetAuthorizeUrl() != "" {
				t.Fatalf("a person is sent to the service without a known way: %s", r)
			}
		})
	}
}
