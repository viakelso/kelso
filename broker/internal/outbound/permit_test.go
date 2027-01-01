package outbound_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/appuse"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

// nobody refuses every use, from the given one on, and keeps who asked.
type nobody struct {
	after int
	whom  []string
	use   appuse.Use
}

func (n *nobody) Permit(_ store.Credential, whom []string, use appuse.Use) error {
	n.whom, n.use = whom, use
	if n.after--; n.after >= 0 {
		return nil
	}
	return &state.ChangeError{Code: grant.RefusalUseNotPermitted, Reason: string(appuse.NotAuthorizedForConsumer)}
}

func (n *nobody) PermitSlot(_ context.Context, _, _ string, whom []string, use appuse.Use) error {
	return n.Permit(store.Credential{}, whom, use)
}

func refusedUse(t *testing.T, what string, r verify.Result) {
	t.Helper()
	if f := r.Frame; f.GetStatus() != brokerv1.ExecResult_REFUSED || f.GetRefusal() != grant.RefusalUseNotPermitted {
		t.Errorf("%s: %s %q", what, f.GetStatus(), f.GetRefusal())
	}
}

// Once the workspace withdrew, no call of any kind reaches the service. The answer says so, and why, until somebody enters a
// credential again.
func TestNoCallAfterAWithdrawal(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	must(t, err)
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("github", nil)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
	n, err := w.st.NewConsent()
	must(t, err)
	w.withdraw(con, store.Workspace, n)
	requests := func() int { return len(w.env.Requests(fakes.HostGitHubAPI)) + len(w.env.Requests(fakes.HostGitHubMCP)) }
	before := requests()
	for what, r := range map[string]verify.Result{
		"a read":        w.get(con),
		"a write":       w.comment(con),
		"a raw request": w.call(con, "http.raw", issueGet(), "read"),
		"an MCP server": w.mcpExec(con, "github", manifest.ToolsList, "read", nil, `{}`),
	} {
		refusedUse(t, what, r)
		if d := r.Frame.GetRefusalDetail(); d != string(appuse.NotAuthorizedForConsumer) {
			t.Errorf("%s: detail %q", what, d)
		}
		if rc := w.receipt(r); rc.Out != "refused" || rc.Ref != grant.RefusalUseNotPermitted {
			t.Errorf("%s: receipt %+v", what, rc)
		}
	}
	if n := requests() - before; n != 0 {
		t.Errorf("%d requests reached the service", n)
	}
	if _, err := w.token(con, fakes.GitHubToken); err != nil { // the check of a new one asks the service all the same
		t.Fatal(err)
	}
	expect(t, w.get(con), brokerv1.ExecResult_OK, "")
}

// After a withdrawal the broker still serves the op that ends a kept draft, for the gateway would otherwise have to let it post:
// its look for the draft and its delete. It serves neither as another op or a raw request, nor the draft's renewal. The look says
// whether the recorded draft is there and when it posts, whether or not a deletion follows: nothing of another message, and no text.
func TestAKeptDraftEndsAfterAWithdrawal(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	must(t, err)
	w := newWorldManifests(t, ms)
	con := w.connection("slack", true)
	if _, err := w.token(con, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	n, err := w.st.NewConsent()
	must(t, err)
	w.withdraw(con, store.Workspace, n)
	const api = "https://slack.com/api/"
	list := httpReq{method: http.MethodGet, url: api + "chat.scheduledMessages.list?channel=C0KELSOGEN&limit=100"}
	post := func(method, body string) httpReq {
		return httpReq{method: http.MethodPost, url: api + method, header: http.Header{"Content-Type": {"application/json"}}, body: []byte(body)}
	}
	del := post("chat.deleteScheduledMessage", `{"channel":"C0KELSOGEN","scheduled_message_id":"Q0KELSO0001"}`)
	before := len(w.env.Requests(fakes.HostSlack))
	for what, r := range map[string]verify.Result{
		"the list":            w.call(con, "slack.draft.list@1", list, "read"),
		"the raw list":        w.call(con, "http.raw", list, "read"),
		"a person's deletion": w.call(con, "slack.draft.delete@1", del, "write", grant.EffectDestructive),
		"a renewal":           w.call(con, "slack.draft.renew@1", del, "write", grant.EffectOutward),
	} {
		refusedUse(t, what, r)
	}
	if n := len(w.env.Requests(fakes.HostSlack)) - before; n != 0 {
		t.Errorf("%d requests reached the service", n)
	}
	// The fake has a message of its own in the same conversation, which is no draft of kelso's.
	kept := w.env.Slack.ScheduleAs(w.env.Slack.Scheduled()[0].Account, "C0KELSOGEN", "the kept draft", time.Now().Add(100*24*time.Hour))
	all := w.env.Slack.Scheduled()
	slices.Reverse(all)
	if len(all) != 2 || all[0].ID != kept || kept != "Q0KELSO0001" {
		t.Fatalf("scheduled: %+v", all)
	}
	look := func(wanted string) httpReq {
		r := list
		r.header, r.body = http.Header{"Content-Type": {"application/json"}}, []byte(wanted)
		return r
	}
	discard := func(r httpReq) verify.Result {
		return w.call(con, "slack.draft.discard@1", r, "write", grant.EffectDestructive)
	}
	expect(t, discard(list), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch) // it names no item
	none := `"scheduled_messages":[]`
	for _, c := range []struct{ name, wanted, has string }{
		{"the draft", `{"id":"` + all[0].ID + `"}`, fmt.Sprintf(`"scheduled_messages":[{"channel_id":%q,"id":%q,"post_at":%d}]`, all[0].Channel, all[0].ID, all[0].PostAt)},
		{"one by its time and text", fmt.Sprintf(`{"at":%d,"digest":%q}`, all[0].PostAt, manifest.TextDigest(all[0].Text)), `"id":"` + all[0].ID + `"`},
		{"another text at that time", fmt.Sprintf(`{"at":%d,"digest":%q}`, all[0].PostAt, manifest.TextDigest("x")), none},
		{"one that isn't there", `{"id":"Q0NOWHERE"}`, none},
	} {
		r := discard(look(c.wanted))
		expect(t, r, brokerv1.ExecResult_OK, "")
		if !strings.Contains(string(r.Body), c.has) || !strings.Contains(string(r.Body), `"ok":true`) {
			t.Errorf("%s: %s", c.name, r.Body)
		}
		for i, m := range all {
			if strings.Contains(string(r.Body), m.Text) || i > 0 && strings.Contains(string(r.Body), m.ID) {
				t.Errorf("%s: the answer shows message %d: %s", c.name, i, r.Body)
			}
		}
	}
	for _, r := range w.env.Requests(fakes.HostSlack)[before:] {
		if len(r.Body) != 0 || r.Header.Get("Content-Type") != "" {
			t.Errorf("the service was sent what the broker was to look for: %s", r.Body)
		}
	}
	expect(t, discard(del), brokerv1.ExecResult_OK, "")
	if left := w.env.Slack.Scheduled(); len(left) != 1 || left[0].ID == kept {
		t.Errorf("left at the service: %+v", left)
	}
	if n := len(w.env.Requests(fakes.HostSlack)) - before; n != 5 {
		t.Errorf("%d requests of the ending reached the service", n)
	}
	posts := post("chat.postMessage", `{"channel":"C0KELSOGEN","text":"x"}`)
	expect(t, w.call(con, "slack.draft.discard@1", posts, "write", grant.EffectDestructive), brokerv1.ExecResult_REFUSED, grant.RefusalRouteMismatch)
}

// The same for file steps, on the service's own host and through a storage host's link, which carries no credential.
func TestNoFileAfterAWithdrawal(t *testing.T) {
	w := newFWorld(t)
	con := w.fconn("filesvc", filesCeiling(4), newSecret("files"))
	w.svc.handle(hostAPI+"/files/1/content", serve([]byte("data"), "text/plain"))
	w.svc.handle(hostStore+"/s/k", serve([]byte("data"), "text/plain"))
	steps := []step{{con: con, op: "filesvc.file.download@1", url: "https://" + hostAPI + "/files/1/content"},
		{con: con, op: "filesvc.signed.download@1", url: "https://" + hostStore + "/s/k?sig=1"}}
	for _, s := range steps {
		w.expect(w.run(s), brokerv1.ExecResult_OK, "")
	}
	_, err := w.state.SetHostList(brokerlocal.HostList{Products: []brokerlocal.Product{{ID: "planner", Apps: []string{"app_01"}}}})
	must(t, err)
	planner := store.Consumer{Kind: store.ConsumerProduct, ID: "planner"} // whom w.grant names
	st := w.state.Store()
	n, err := st.NewConsent()
	must(t, err)
	must(t, st.Update(func(tx *store.Tx) error { return tx.WithdrawConsent(con, "default", planner, n) }))
	w.svc.reset()
	for _, s := range steps {
		w.expect(w.run(s), brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
	}
	must(t, w.state.LocalDeleteCredential(context.Background(), con, "default")) // the link works without it
	w.expect(w.run(steps[1]), brokerv1.ExecResult_REFUSED, grant.RefusalUseNotPermitted)
	if hs := w.svc.all(); len(hs) != 0 {
		t.Errorf("sent %v", hostsHit(hs))
	}
}

// The requests that no call of a test above makes: uploads, held requests and WebSockets, with and without a credential. Also
// what is asked: whom a stream serves, and the scopes of the operation.
func TestEveryRequestAsks(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	must(t, err)
	w := newWorldManifests(t, ms)
	con := w.connection("slack", true)
	if _, err := w.token(con, fakes.SlackBotToken); err != nil {
		t.Fatal(err)
	}
	const url = "https://slack.com/api/auth.test"
	link := manifest.FileHost{ID: "slack-upload", Host: "files.slack.com", PathPrefix: "/upload/", Cred: "none"}
	upload := func(h *manifest.FileHost) func(verify.Call) error {
		return func(c verify.Call) error {
			c.Method = http.MethodPost
			if h != nil {
				c.URL = "https://files.slack.com/upload/v1/x"
			}
			_, err := w.out.Upload(w.ctx, verify.UploadCall{Call: c, FileHost: h, Body: strings.NewReader("data"), ContentLength: 4})
			return err
		}
	}
	for what, send := range map[string]func(verify.Call) error{
		"a request":              func(c verify.Call) error { _, err := w.out.Do(w.ctx, c); return err },
		"a held request":         func(c verify.Call) error { _, err := w.out.Hold(w.ctx, c, time.Second); return err },
		"a socket":               func(c verify.Call) error { _, err := w.out.Upgrade(w.ctx, c, true); return err },
		"a socket by its ticket": func(c verify.Call) error { _, err := w.out.Upgrade(w.ctx, c, false); return err },
		"an upload":              upload(nil),
		"an upload to a link":    upload(&link),
	} {
		c := w.streamCall(con, http.MethodGet, url)
		c.For = []string{"app_1", grant.ConsumerPrograms}
		c.Route = &manifest.RouteMatch{Op: manifest.Op{Scopes: []string{"chat:write"}}}
		no := &nobody{}
		w.out.SetPermits(no)
		before := len(w.env.Requests(fakes.HostSlack))
		if err := send(c); code(err) != grant.RefusalUseNotPermitted || sent(err) {
			t.Errorf("%s: %v", what, err)
		}
		if !slices.Equal(no.whom, c.For) || !slices.Equal(no.use.Scopes, c.Route.Op.Scopes) {
			t.Errorf("%s: asked for %q, %q", what, no.whom, no.use.Scopes)
		}
		if n := len(w.env.Requests(fakes.HostSlack)) - before; n != 0 {
			t.Errorf("%s: %d requests were sent", what, n)
		}

		// A rule of the service is asked in the same places. Only a use that somebody stated passes it.
		c.Manifest.Manifest.ProviderRules = []manifest.ProviderRule{demoRule(time.Now().Add(-time.Minute))}
		if err := send(c); code(err) != grant.RefusalProviderRule || sent(err) {
			t.Errorf("%s, against the rule: %v", what, err)
		}
		if n := len(w.env.Requests(fakes.HostSlack)) - before; n != 0 {
			t.Errorf("%s, against the rule: %d requests were sent", what, n)
		}
		c.Grant.Act.Use = grant.UseWithoutAgent
		if err := send(c); code(err) != grant.RefusalUseNotPermitted {
			t.Errorf("%s, without an agent: %v", what, err)
		}
		c.Manifest.Manifest.ProviderRules = nil
	}
	c := w.streamCall(con, http.MethodGet, url)
	c.Grant.Act.Consumer = "app_2"
	no := &nobody{}
	w.out.SetPermits(no)
	if _, err := w.out.Do(w.ctx, c); err == nil || !slices.Equal(no.whom, []string{"app_2"}) {
		t.Errorf("a call asks for %q: %v", no.whom, err)
	}
}

// Without anybody who decides, nothing is sent: a broker that was put together wrongly refuses.
func TestNobodyDecides(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	bare, err := outbound.New(outbound.Config{Dialer: dialer(w.env, nil), RootCAs: w.env.CA.Pool}, w.st)
	must(t, err)
	t.Cleanup(bare.CloseIdle)
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	if _, err := bare.Do(w.ctx, callFor(rec, m, issueGet())); err == nil || sent(err) {
		t.Errorf("sent: %v", err)
	}
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - before; n != 0 {
		t.Errorf("%d requests", n)
	}
}

// A renewal can bring back another credential, one that somebody signed in with meanwhile. The request isn't repeated with it
// before it was asked again.
func TestRenewedCredentialIsAskedAgain(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	_, tk := stored(t, w, con)
	w.env.Tokens.Revoke(string(tk.Access))
	w.out.SetPermits(&nobody{after: 1})
	before := len(w.env.Requests(fakes.HostGitHubAPI))
	rec, _, _ := w.state.Record(con)
	m, _ := w.state.Manifests().Get("github", 1)
	resp, err := w.out.Do(w.ctx, callFor(rec, m, issueGet()))
	if n := len(w.env.Requests(fakes.HostGitHubAPI)) - before; n != 1 || err != nil || resp.Status != http.StatusUnauthorized {
		t.Fatalf("%d requests, %+v, %v", n, resp, err)
	}
}

// The broker decides a typed history from its own manifest and sends nothing while own hosted use or a product is refused.
func TestATiedHistoryIsDecidedBeforeSending(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", false)
	w.app(con, fakes.GitHubClient)
	w.connectOAuth(con)
	rec, _, err := w.state.Record(con)
	must(t, err)
	m, _ := w.state.Manifests().Get("github", 1)
	m.Manifest.TiedUses = []manifest.TiedUse{{Use: manifest.UseHistory, OwnApp: manifest.OwnAppFree, ProductApp: manifest.AppPermission}}
	for _, tc := range []struct {
		name           string
		hosted, opened bool
		consumer       string
		want           appuse.Reason
	}{
		{"standalone own use", false, false, grant.ConsumerPrograms, appuse.Permitted},
		{"hosted closed", true, false, grant.ConsumerPrograms, appuse.OwnAppNotEnabled},
		{"hosted opened", true, true, grant.ConsumerPrograms, appuse.Permitted},
		{"hosted outside product", true, true, "app_outside", appuse.OwnAppOutsideProduct},
		{"standalone connected app", false, false, "app_outside", appuse.Permitted},
	} {
		t.Run(tc.name, func(t *testing.T) {
			list := brokerlocal.HostList{Hosted: tc.hosted}
			if tc.opened {
				list.OwnApps = []brokerlocal.OwnAppUse{{Service: "github", Use: manifest.UseHistory, RestsOn: "test permission"}}
			}
			_, err := w.state.SetHostList(list)
			must(t, err)
			c := callFor(rec, m, issueGet())
			c.Grant.Act.Consumer = tc.consumer
			c.Route = &manifest.RouteMatch{Op: manifest.Op{LongRead: true}}
			before := len(w.env.Requests(fakes.HostGitHubAPI))
			res, err := w.out.Do(w.ctx, c)
			sent := len(w.env.Requests(fakes.HostGitHubAPI)) - before
			if tc.want == appuse.Permitted {
				if err != nil || res.Status != http.StatusOK || sent != 1 {
					t.Fatalf("response %+v, error %v, sent %d", res, err, sent)
				}
			} else {
				var why *state.ChangeError
				if code(err) != grant.RefusalUseNotPermitted || !errors.As(err, &why) || why.Reason != string(tc.want) || sent != 0 {
					t.Fatalf("error %v, sent %d, want %q", err, sent, tc.want)
				}
			}
		})
	}
}
