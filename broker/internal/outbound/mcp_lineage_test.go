package outbound_test

import (
	"errors"
	"net/http"
	"testing"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/grant"
)

// A held confirmation must not take a replacement sign-in that arrived while its preflight ran. The outbound
// compares the credential actually prepared for injection, rather than a separate, earlier metadata read.
func TestAContinuationUsesTheSignInThatAsked(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	lineage, _, err := w.st.MCPLineage(w.ctx, con, "default")
	if err != nil {
		t.Fatal(err)
	}
	call := callFor(rec, m, issueGet())
	call.ExpectedMCPLineage = lineage
	call.TrackMCPLineage = true
	response, err := w.out.Do(w.ctx, call)
	if err != nil || response.MCPLineage != lineage {
		t.Fatal("actual origin was not recorded", err)
	}
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	_, err = w.out.Do(w.ctx, call)
	var refused *verify.OutboundError
	if !errors.As(err, &refused) || refused.Code != grant.RefusalCredentialMissing || refused.Sent {
		t.Fatal("replacement sign-in accepted", err)
	}
	if len(w.env.Requests(fakes.HostGitHubAPI)) != before {
		t.Fatal("request reached service with another sign-in")
	}
}

// A continuation is one dispatch even when the service says 401. Renewing a token before a call is still allowed;
// an answered continuation must not be repeated to find out whether that answer changed anything.
func TestAContinuationIsNotRepeatedAfter401(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	credential, tokens := stored(t, w, con)
	defer credential.Secret.Clear()
	w.env.Tokens.Revoke(string(tokens.Access))
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	call := callFor(rec, m, issueGet())
	call.NoRetry = true
	before, issued := len(w.env.Requests(fakes.HostGitHubAPI)), w.env.OAuth.Issued()
	response, err := w.out.Do(w.ctx, call)
	if err != nil || response.Status != http.StatusUnauthorized || response.Repeated {
		t.Fatal("answered continuation was repeated", err)
	}
	if len(w.env.Requests(fakes.HostGitHubAPI))-before != 1 || w.env.OAuth.Issued() != issued {
		t.Fatal("401 triggered another attempt")
	}
}

// Token renewal keeps the stable consent lineage that a pending confirmation binds.
func TestAContinuationCanRenewTheSameSignIn(t *testing.T) {
	w, con := refreshWorld(t)
	before, _, err := w.st.MCPLineage(w.ctx, con, "default")
	if err != nil {
		t.Fatal(err)
	}
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	call := callFor(rec, m, issueGet())
	call.ExpectedMCPLineage = before
	call.TrackMCPLineage = true
	response, err := w.out.Do(w.ctx, call)
	if err != nil || response.Status != http.StatusOK || response.MCPLineage != before {
		t.Fatal("renewal changed sign-in identity", err)
	}
	var occupied bool
	if err := w.st.View(func(tx *store.Tx) error { _, occupied, err = tx.CredentialMeta(con, "default"); return err }); err != nil || !occupied {
		t.Fatal("renewed credential missing")
	}
}

// A declared endpoint belongs to the MCP route; HTTP admission stops before any request to it. The ordinary API
// on another path keeps its existing route and credential handling.
func TestADeclaredMCPEndpointIsNotAnHTTPRoute(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("github", nil)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	before := len(w.env.Requests(fakes.HostGitHubMCP))
	_, err = w.out.Do(w.ctx, callFor(rec, m, httpReq{method: http.MethodGet, url: m.Manifest.MCP[0].URL}))
	var refused *verify.OutboundError
	if !errors.As(err, &refused) || refused.Code != grant.RefusalRouteMismatch || refused.Sent {
		t.Fatal("wrong protocol route accepted", err)
	}
	if len(w.env.Requests(fakes.HostGitHubMCP)) != before {
		t.Fatal("HTTP request reached MCP endpoint")
	}
	if _, err := w.out.Do(w.ctx, callFor(rec, m, issueGet())); err != nil {
		t.Fatal("ordinary API route refused", err)
	}
}
