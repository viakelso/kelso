package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"net/http"
	"net/url"
	"testing"
	"time"

	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/oauth"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestFramesCarryNoSecret runs a session that touches every secret the broker holds (a token set locally, an OAuth
// app's client secret, an OAuth completion and calls with both credentials, Health) and checks that no frame the
// broker sent the gateway carries any of them, in any encoding the leak scan knows, in the binary or the JSON form.
func TestFramesCarryNoSecret(t *testing.T) {
	h := newHost(t)
	h.opts.healthInterval = 20 * time.Millisecond
	h.join()
	var tok, app recordJSON
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &tok); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(h.ok(wideCeiling, "connection", "add", "--connector", "github", "--ceiling", "-")), &app); err != nil {
		t.Fatal(err)
	}
	h.ok(fakes.GitHubToken+"\n", "credential", "set", "--connection", tok.ID)
	h.ok(fakes.GitHubClient.Secret+"\n", "credential", "set", "--connection", app.ID, "--slot", "app",
		"--client-id", fakes.GitHubClient.ID)
	a, s := h.run()

	var started oauthStarted
	if err := json.Unmarshal([]byte(h.ok("", "oauth", "start", "--connection", app.ID)), &started); err != nil {
		t.Fatal(err)
	}
	// Another account than the token's: one account backs one connection.
	au, _ := url.Parse(started.AuthorizeURL)
	q := au.Query()
	q.Set("login_hint", fakes.GitHubOtherLogin)
	au.RawQuery = q.Encode()
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodGet, au.String(), nil)
	resp, err := h.env.Client().Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	loc, err := resp.Location()
	if err != nil {
		t.Fatalf("authorize answered %d", resp.StatusCode)
	}
	st, code := loc.Query().Get("state"), loc.Query().Get("code")
	ch, _ := grant.ChainHash(usrA)
	gid := make([]byte, 16)
	_, _ = rand.Read(gid)
	now := uint64(time.Now().Unix())
	g, err := grant.Sign(context.Background(), h.gw.GrantKey, grant.Grant{V: 1, Kid: h.gw.GrantKey.Kid, Iss: h.gw.URL,
		Aud: a.cfg.BrokerID, Wsp: tunneltest.Workspace, Gid: gid, Iat: now, Exp: now + 60, Call: "call_o", Con: app.ID,
		Act: grant.Action{K: grant.ActionCredential, Op: state.OpOAuthComplete, Slot: brokerlocal.SlotDefault,
			SH: sha256Sum([]byte(st))},
		Cls:   grant.Class{Kind: "write", Eff: []grant.Effect{}},
		Chain: grant.Chain{Root: usrA, Leaf: usrA, H: ch},
		Dec:   grant.Decision{Out: "allow", PV: bytes.Repeat([]byte{7}, 32), Rules: []string{}}})
	if err != nil {
		t.Fatal(err)
	}
	r, _ := s.Exec(t, &brokerv1.ExecRequest{ExecId: "o1", Grant: g, Action: &brokerv1.ExecRequest_Credential{
		Credential: &brokerv1.CredentialAction{Op: state.OpOAuthComplete, Slot: brokerlocal.SlotDefault, OauthState: st,
			OauthCode: code}}}, nil)
	if r.GetStatus() != brokerv1.ExecResult_OK {
		t.Fatalf("oauth.complete: %v", r)
	}
	for i, con := range []string{tok.ID, app.ID} {
		id := []string{"c1", "c2"}[i]
		if r, _ := s.Exec(t, h.httpExec(a, id, con, "github.issue.get@1", http.MethodGet, issueURL, nil, "read"), nil); r.GetStatus() != brokerv1.ExecResult_OK {
			t.Fatalf("call %s: %v", id, r)
		}
	}
	s.Next(t, func(f *brokerv1.BrokerFrame) bool { return f.GetHealth() != nil })

	secrets := [][]byte{[]byte(fakes.GitHubToken), []byte(fakes.GitHubClient.Secret)}
	c, err := a.st.Credential(context.Background(), app.ID, brokerlocal.SlotDefault)
	if err != nil {
		t.Fatal(err)
	}
	ot, err := oauth.DecodeTokens(c.SecretUnsent())
	if err != nil {
		t.Fatal(err)
	}
	secrets = append(secrets, ot.Access)
	if len(ot.Refresh) > 0 {
		secrets = append(secrets, ot.Refresh)
	}
	var forms [][]byte
	for _, sec := range secrets {
		if len(sec) < leakscan.MinSecretLen {
			t.Fatalf("a test secret is too short to scan (%d bytes)", len(sec))
		}
		forms = append(forms, leakscan.Forms(sec)...)
	}

	frames := append([]*brokerv1.BrokerFrame{{Frame: &brokerv1.BrokerFrame_Hello{Hello: s.Hello}}}, s.Frames()...)
	kinds := map[string]bool{}
	for i, f := range frames {
		bin, err := proto.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		js, err := protojson.Marshal(f)
		if err != nil {
			t.Fatal(err)
		}
		kind := string(f.ProtoReflect().WhichOneof(f.ProtoReflect().Descriptor().Oneofs().ByName("frame")).Name())
		kinds[kind] = true
		for _, enc := range [][]byte{bin, js} {
			if hits := canary.Find(string(enc)); len(hits) > 0 {
				t.Fatalf("frame %d (%s) carries a canary", i, kind)
			}
			for _, form := range forms {
				if bytes.Contains(enc, form) {
					t.Fatalf("frame %d (%s) carries a secret", i, kind)
				}
			}
		}
	}
	for _, k := range []string{"hello", "health", "result"} {
		if !kinds[k] {
			t.Errorf("no %s frame was scanned (saw %v)", k, kinds)
		}
	}
}
