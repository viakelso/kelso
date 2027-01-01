package outbound_test

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/conformance/fakes"
)

// Two independent stores can hold the same workspace's Slack token; removing one never revokes the other's installation.
func TestPoolEndingOneStoreLeavesOtherSlackTokenUsable(t *testing.T) {
	env := fakes.Start(t)
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	var worlds []*world
	var cons []string
	for range 2 {
		w := newWorldStore(t, ms, nil, true, func(c *outbound.Config) { c.Dialer, c.RootCAs = dialer(env, nil), env.CA.Pool })
		con := w.connection("slack", false)
		committed, err := w.token(con, fakes.SlackBotToken)
		if err != nil {
			t.Fatal(err)
		}
		if committed.Generation == 0 {
			t.Fatal("credential has no managed generation")
		}
		worlds, cons = append(worlds, w), append(cons, con)
	}
	read := func(i int) verify.Result {
		return worlds[i].call(cons[i], "slack.message.list@1", httpReq{method: http.MethodGet,
			url: "https://slack.com/api/conversations.history?channel=" + fakes.SlackGeneral}, "read")
	}
	for i := range worlds {
		expect(t, read(i), brokerv1.ExecResult_OK, "")
	}
	// Provider refusals reach both stores unchanged, for the connector to classify as auth_invalid.
	for _, code := range []string{"token_revoked", "account_inactive", "app_uninstalled"} {
		env.Slack.SetHistoryError(fakes.SlackGeneral, code)
		for i := range worlds {
			r := read(i)
			expect(t, r, brokerv1.ExecResult_OK, "")
			var failure struct {
				OK    bool   `json:"ok"`
				Error string `json:"error"`
			}
			if err := json.Unmarshal(r.Body, &failure); err != nil || failure.OK || failure.Error != code {
				t.Fatalf("store %d: provider refusal not preserved", i)
			}
		}
	}
	env.Slack.SetHistoryError(fakes.SlackGeneral, "")
	cred, err := worlds[0].st.Credential(worlds[0].ctx, cons[0], "default")
	if err != nil {
		t.Fatal(err)
	}
	worlds[0].destroy(cons[0], cred.Generation)
	worlds[0].empty(cons[0])
	before := len(env.Requests(fakes.HostSlack))
	if r := read(0); r.Frame.GetStatus() == brokerv1.ExecResult_OK {
		t.Fatal("destroyed store still used the token")
	}
	if len(env.Requests(fakes.HostSlack)) != before {
		t.Fatal("destroyed store sent a request")
	}
	r := read(1)
	expect(t, r, brokerv1.ExecResult_OK, "")
	var body struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(r.Body, &body); err != nil || !body.OK {
		t.Fatal("other store lost access")
	}
	for _, req := range env.Requests(fakes.HostSlack) {
		if req.Path == "/api/auth.revoke" || req.Path == "/api/apps.uninstall" {
			t.Fatal("ending one store revoked the shared installation")
		}
	}
}

// A provider's 429 is returned intact and pauses the other store's next admission for the same method group only.
func TestPoolProviderWaitIsShared(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	root := ceiling.NewPoolGroups()
	a, b := root.ForStore("a"), root.ForStore("b")
	now := time.Now()
	w := newWorldStore(t, ms, func() time.Time { return now }, true, func(c *outbound.Config) { c.Groups = a })
	con := w.connection("slack", false)
	if _, err := w.token(con, fakes.SlackUserToken); err != nil {
		t.Fatal(err)
	}
	for _, g := range []*ceiling.Groups{a, b} {
		g.SharedApp(con, true)
		g.Share(con, "slack\x00app\x00team")
	}
	w.env.Slack.SetSearchFault("ratelimited")
	r := w.call(con, "slack.search.messages@1", httpReq{method: http.MethodGet, url: "https://slack.com/api/search.messages?query=hello"}, "read")
	expect(t, r, brokerv1.ExecResult_OK, "")
	if r.Frame.GetHttp().GetStatus() != 429 || !strings.Contains(string(r.Body), `"ratelimited"`) {
		t.Fatalf("status %d", r.Frame.GetHttp().GetStatus())
	}
	m, _ := ms.Get("slack", 1)
	group := "search"
	if wait := ceiling.RetryAfter(b.Call(con, &m.Manifest, group, now)); wait != 30*time.Second {
		t.Fatalf("other store waits %v, want 30s", wait)
	}
	if err := b.Call(con, &m.Manifest, "history", now); err != nil {
		t.Fatal("unrelated method paused")
	}
	if err := b.Call(con, &m.Manifest, group, now.Add(30*time.Second)); err != nil {
		t.Fatal(err)
	}
}
