package outbound_test

import (
	"bytes"
	"log/slog"
	"net/url"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestSlackUserTokenBeginComplete: a Slack user-token authorization end to end, Begin to
// Complete, against the fake authorization server answering as Slack's oauth.v2.access does (the user token under
// authed_user, a bot token at the top level). The named variant runs: its scopes go in user_scope and no scope
// parameter is sent; Complete keeps the user token only and pins the user as the account; neither token reaches
// the log, the committed result or an error.
func TestSlackUserTokenBeginComplete(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	w := newWorld(t)
	con := w.connection("slack", false)
	w.app(con, fakes.SlackUserClient)
	ask := []string{"im:history", "channels:history", "search:read"}
	b, err := w.oauth.Begin(w.ctx, con, "", ask, "oauth_user_read", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(b.AuthorizeURL)
	q := u.Query()
	if q.Get("user_scope") != "channels:history im:history search:read" || q.Has("scope") {
		t.Fatalf("authorize url %s: the user variant's scopes go in user_scope only", b.AuthorizeURL)
	}
	code, st := w.consent(b.AuthorizeURL)
	c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
	if err != nil {
		t.Fatal(err)
	}
	if c.Account.ID != fakes.SlackTeamID+":"+fakes.SlackUserID || !slices.Equal(c.Scopes, b.Scopes) {
		t.Fatalf("committed %+v: want the user's account and the requested scopes", c)
	}
	cred, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	tokens, err := oauth.DecodeTokens(cred.SecretUnsent())
	if err != nil || !strings.HasPrefix(string(tokens.Access), "xoxp-") || len(tokens.Refresh) != 0 {
		t.Fatalf("stored token %.5s…: want the user token (xoxp-) and no refresh token", tokens.Access)
	}
	// The answer held a bot token too (the fake app has a bot user); only the user token above is stored.
	if strings.Contains(logs.String(), canary.Marker) {
		t.Fatalf("a token reached the log: %s", logs.String())
	}
	if strings.Contains(c.ClientID+c.Account.ID+c.Account.Label+strings.Join(c.Scopes, " "), canary.Marker) {
		t.Fatal("a token reached the committed result")
	}

	// A variant that isn't an OAuth variant of the manifest, or scopes outside the named variant, are refused.
	if _, err := w.oauth.Begin(w.ctx, con, "", nil, "bot_token", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("non-OAuth variant: %v", err)
	}
	if _, err := w.oauth.Begin(w.ctx, con, "", []string{"chat:write"}, "oauth_user_read", state.SourceTunnel); refusal(err) != grant.RefusalRequestMismatch {
		t.Fatalf("a write scope on the read-only variant: %v", err)
	}
	// Without a name, a scope only the user variants list runs the first of them.
	b, err = w.oauth.Begin(w.ctx, con, "", []string{"im:history"}, "", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(b.AuthorizeURL); u.Query().Get("user_scope") != "im:history" {
		t.Fatalf("authorize url %s", b.AuthorizeURL)
	}
}

// TestSlackUserTokenWiderThanVariant: Slack adds every user scope an app and user were ever granted
// to each later user token, so the read-only variant can come back with write scopes. Complete refuses such a token
// and keeps nothing.
func TestSlackUserTokenWiderThanVariant(t *testing.T) {
	w := newWorld(t)
	held := fakes.SlackUserClient
	held.ID, held.HeldUserScopes = "kelso-test-slack-user-held", []string{"chat:write", "reactions:write"}
	w.env.OAuth.Register(held)
	con := w.connection("slack", false)
	w.app(con, held)
	b, err := w.oauth.Begin(w.ctx, con, "", []string{"im:history"}, "oauth_user_read", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
	if refusal(err) != grant.RefusalRequestMismatch || !strings.Contains(err.Error(), "chat:write") ||
		strings.Contains(err.Error(), canary.Marker) {
		t.Fatalf("a token wider than the read-only variant: %v", err)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
		t.Fatal("the wider token was stored")
	}
	// The read-write variant lists those scopes: the same answer is kept under it.
	b, err = w.oauth.Begin(w.ctx, con, "", []string{"im:history"}, "oauth_user", state.SourceTunnel)
	if err != nil {
		t.Fatal(err)
	}
	code, st = w.consent(b.AuthorizeURL)
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); err != nil {
		t.Fatalf("under oauth_user: %v", err)
	}
}

// The sign-in without search never asks for search:read, and a token that brings it back from an earlier sign-in with
// the app is refused, so that kelso can't search as a person who chose this one.
func TestSlackSignInWithoutSearch(t *testing.T) {
	w := newWorld(t)
	held := fakes.SlackUserClient
	held.ID, held.HeldUserScopes = "kelso-test-slack-searched", []string{"search:read"}
	w.env.OAuth.Register(held)
	for _, c := range []struct {
		name    string
		app     fakes.Client
		refused bool
	}{{"never searched", fakes.SlackUserClient, false}, {"searched before", held, true}} {
		con := w.connection("slack", true)
		w.app(con, c.app)
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "oauth_user_no_search", state.SourceTunnel)
		if err != nil {
			t.Fatal(err)
		}
		if u, _ := url.Parse(b.AuthorizeURL); strings.Contains(u.Query().Get("user_scope"), "search") || !strings.Contains(u.Query().Get("user_scope"), "chat:write") {
			t.Errorf("%s: asks for %q", c.name, u.Query().Get("user_scope"))
		}
		code, st := w.consent(b.AuthorizeURL)
		_, err = w.oauth.Complete(w.ctx, con, "", st, code, "")
		if !c.refused {
			if err != nil {
				t.Errorf("%s: %v", c.name, err)
			}
			continue
		}
		if refusal(err) != grant.RefusalRequestMismatch || !strings.Contains(err.Error(), "search:read") {
			t.Errorf("%s: %v", c.name, err)
		}
		if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
			t.Errorf("%s: the token was stored", c.name)
		}
	}
}
