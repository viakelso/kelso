package outbound_test

import (
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"sync"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// otherGitLab stands for a self-managed instance: a host the test sees requests to.
const otherGitLab = fakes.HostFiles

// gitlabWorld is a broker with the first-party manifests and a GitLab connection to host that has an OAuth app.
func gitlabWorld(t *testing.T, host string) (*world, string) {
	t.Helper()
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	c := wide
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "gitlab", Major: 1, Ceiling: &c,
		Config: map[string]string{"host": host}})
	if err != nil {
		t.Fatal(err)
	}
	w.app(rec.ID, fakes.GitLabClient)
	return w, rec.ID
}

func (w *world) gitlabProject(con, host string) verify.Result {
	return w.call(con, "gitlab.project.get@1", httpReq{method: http.MethodGet,
		url: fmt.Sprintf("https://%s/api/v4/projects/%d", host, fakes.GitLabProject), header: http.Header{"Accept": {"application/json"}}}, "read")
}

func (w *world) gitlabTokenRequests() int {
	n := 0
	for _, r := range w.env.Requests(fakes.HostGitLab) {
		if r.Path == fakes.GitLabTokenPath {
			n++
		}
	}
	return n
}

// Signing in at GitLab.com: the default asks for api, the read variant for read_api alone, and the token works.
func TestGitLabOAuthSignIn(t *testing.T) {
	for variant, scope := range map[string]string{"": "api", "oauth_app_read": "read_api"} {
		w, con := gitlabWorld(t, fakes.HostGitLab)
		b, err := w.oauth.Begin(w.ctx, con, "", nil, variant, state.SourceLocal)
		if err != nil {
			t.Fatal(err)
		}
		u, _ := url.Parse(b.AuthorizeURL)
		if u.Host != fakes.HostGitLab || u.Query().Get("scope") != scope {
			t.Fatalf("%q: authorize url %s", variant, b.AuthorizeURL)
		}
		code, st := w.consent(b.AuthorizeURL)
		c, err := w.oauth.Complete(w.ctx, con, "", st, code, "")
		if err != nil || c.Account.Label != fakes.GitLabUsername {
			t.Fatalf("%q: %+v %v", variant, c, err)
		}
		expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
	}
}

// A refused consent and a refused exchange store nothing.
func TestGitLabOAuthRefused(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	for _, tc := range []struct {
		status int
		body   string
		want   string
	}{
		{http.StatusBadRequest, `{"error":"invalid_grant","error_description":"x"}`, grant.RefusalOAuthCodeRejected},
		{http.StatusUnauthorized, `{"error":"invalid_client"}`, grant.RefusalOAuthClientRejected},
		{http.StatusBadGateway, `<html>`, grant.RefusalUpstreamError},
	} {
		b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
		if err != nil {
			t.Fatal(err)
		}
		code, st := w.consent(b.AuthorizeURL)
		w.env.Inject(fakes.HostGitLab, fakes.Fault{Status: tc.status, Body: tc.body})
		if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != tc.want {
			t.Errorf("%d: %v, want %s", tc.status, err, tc.want)
		}
	}
	n0 := w.gitlabTokenRequests()
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", b.State, "", ""); refusal(err) != grant.RefusalRequestMismatch { // a denial has no code
		t.Fatalf("denied: %v", err)
	}
	if n := w.gitlabTokenRequests() - n0; n != 0 {
		t.Fatalf("%d token requests after a denial", n)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
		t.Fatal("a credential was stored")
	}
}

// GitLab's tokens last two hours and a renewal ends both old tokens: calls that need one together renew once, and
// the next renewal spends the rotated refresh token.
func TestGitLabOAuthRenewsOnce(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	w.env.OAuth.AccessTTL = 30 * time.Second // inside the broker's refresh skew
	w.connectOAuth(con)
	// The gateway's callback changes; GitLab wants the one the sign-in named.
	if !w.oauth.SetRedirectURI("https://moved-gateway.example/oauth/callback") {
		t.Fatal("redirect uri")
	}
	for round := range 2 {
		_, old := stored(t, w, con)
		n0 := w.gitlabTokenRequests()
		if round == 1 {
			w.env.OAuth.AccessTTL = 2 * time.Hour
		}
		var wg sync.WaitGroup
		if round == 1 {
			for range 5 {
				wg.Go(func() {
					if r := w.gitlabProject(con, fakes.HostGitLab); r.Frame.GetHttp().GetStatus() != http.StatusOK {
						t.Errorf("%s %s", r.Frame.GetStatus(), r.Frame.GetRefusal())
					}
				})
			}
			wg.Wait()
		} else {
			expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
		}
		if n := w.gitlabTokenRequests() - n0; n != 1 {
			t.Fatalf("round %d: %d renewals", round, n)
		}
		if _, now := stored(t, w, con); string(now.Refresh) == string(old.Refresh) {
			t.Fatalf("round %d: the rotated refresh token was not stored", round)
		}
	}
}

// The sign-in is GitLab.com's. A connection to another instance can't start it, so neither the app's secret nor a
// GitLab.com token has a way to that host; the person's own token still works there.
func TestGitLabOAuthOnlyAtGitLabCom(t *testing.T) {
	w, con := gitlabWorld(t, otherGitLab)
	for _, variant := range []string{"", "oauth_app", "oauth_app_read"} {
		if _, err := w.oauth.Begin(w.ctx, con, "", nil, variant, state.SourceTunnel); refusal(err) != grant.RefusalFenceViolation {
			t.Errorf("variant %q: %v", variant, err)
		}
	}
	for _, h := range []string{otherGitLab, fakes.HostGitLab} {
		if n := len(w.env.Requests(h)); n != 0 {
			t.Errorf("%d requests to %s", n, h)
		}
	}
}

// A connection that holds a sign-in can't be moved to another host, where its token would go. Other settings can
// change, and without the sign-in the host can.
func TestGitLabOAuthTokenStaysOnItsHost(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	w.connectOAuth(con)
	account := strconv.Itoa(fakes.GitLabUserID) // named, so that only the sign-in is in the way
	move := state.LocalEdit{Config: map[string]string{"host": otherGitLab}, Account: &account}
	if _, err := w.state.LocalEditConnection(w.ctx, con, move); state.Code(err) != brokerlocal.CodeInvalidObject {
		t.Fatalf("moved with a sign-in stored: %v", err)
	}
	expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
	expect(t, w.gitlabProject(con, otherGitLab), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
	if n := len(w.env.Requests(otherGitLab)); n != 0 {
		t.Fatalf("%d requests to the other host", n)
	}
	if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Config: map[string]string{"host": fakes.HostGitLab, "max_items": "5"}}); err != nil {
		t.Fatalf("another setting: %v", err)
	}
	if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault); err != nil {
		t.Fatal(err)
	}
	if _, err := w.state.LocalEditConnection(w.ctx, con, move); err != nil {
		t.Fatalf("without a sign-in: %v", err)
	}
}

// The host can change while the token endpoint answers, when the slot is still empty and the change is allowed. The
// token is GitLab.com's all the same: it isn't tried at the new host, and it isn't stored for it.
func TestGitLabOAuthHostChangedDuringSignIn(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	b, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if err != nil {
		t.Fatal(err)
	}
	code, st := w.consent(b.AuthorizeURL)
	w.env.OAuth.OnIssue = func() {
		if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Config: map[string]string{"host": otherGitLab}}); err != nil {
			t.Error(err)
		}
	}
	if _, err := w.oauth.Complete(w.ctx, con, "", st, code, ""); refusal(err) != grant.RefusalRequestMismatch {
		t.Errorf("%v, want request_mismatch", err)
	}
	if n := len(w.env.Requests(otherGitLab)); n != 0 {
		t.Errorf("%d requests to the new host", n)
	}
	if _, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault); err == nil {
		t.Error("the sign-in was stored for the new host")
	}
}

// A call waits for a renewal while the operator empties the slot, moves the connection and gives it the new host's own
// token. The call was checked for the old host, so it gets neither host's token; and the renewed tokens of the old host
// don't replace the new token, though both credentials are version 1, or the next call would take them to the new host.
func TestGitLabCallAcrossAMove(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	w.env.OAuth.AccessTTL = 30 * time.Second // inside the broker's refresh skew
	w.connectOAuth(con)
	w.env.Inject(otherGitLab, fakes.Fault{Status: http.StatusOK, Body: fmt.Sprintf(`{"id":1,"username":%q}`, fakes.GitLabUsername)})
	other := canary.New("other-gitlab")
	w.env.OAuth.OnIssue = func() {
		if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault); err != nil {
			t.Error(err)
		}
		none := ""
		if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Account: &none,
			Config: map[string]string{"host": otherGitLab}}); err != nil {
			t.Error(err)
		}
		if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
			Kind: store.KindToken, Secret: []byte(other)}); err != nil {
			t.Error(err)
		}
	}
	api := func() int { return len(w.env.Requests(fakes.HostGitLab)) - w.gitlabTokenRequests() }
	n0 := api()
	expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_REFUSED, grant.RefusalFenceViolation)
	if n := api() - n0; n != 0 {
		t.Errorf("%d API calls to the old host", n)
	}
	if n := len(w.env.Requests(otherGitLab)); n != 1 {
		t.Errorf("%d requests to the new host, want its own token's probe alone", n)
	}
	c, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	if c.Kind != store.KindToken || c.Version != 1 || string(c.SecretUnsent()) != other {
		t.Errorf("the slot holds a %s credential of version %d, want the new host's token", c.Kind, c.Version)
	}
}
