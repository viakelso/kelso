package outbound_test

import (
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

const credentialMoved = grant.RefusalCredentialMoved

// A pasted token is for the servers its connection had when it was entered, for as long as it is stored: after a move
// the new server never gets it, a call and a check say which servers are meant, and it works again once the connection
// is back.
func TestPastedTokenStaysOnItsServers(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	if _, err := w.token(con, fakes.GitLabToken); err != nil {
		t.Fatal(err)
	}
	expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
	account := strconv.Itoa(fakes.GitLabUserID)
	move := func(host string) {
		t.Helper()
		if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Config: map[string]string{"host": host}, Account: &account}); err != nil {
			t.Fatal(err)
		}
	}
	names := func(what, detail string) {
		t.Helper()
		for _, s := range []string{"https://" + fakes.HostGitLab, "https://" + otherGitLab} {
			if !strings.Contains(detail, s) {
				t.Errorf("%s doesn't name %s: %q", what, s, detail)
			}
		}
	}
	move(otherGitLab)
	r := w.gitlabProject(con, otherGitLab)
	expect(t, r, brokerv1.ExecResult_REFUSED, credentialMoved)
	names("the call's refusal", r.Frame.GetRefusalDetail())
	_, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault)
	if state.Code(err) != credentialMoved {
		t.Errorf("check: %v, want %s", err, credentialMoved)
	}
	names("the check's refusal", state.ReasonOf(err))
	if n := len(w.env.Requests(otherGitLab)); n != 0 {
		t.Fatalf("%d requests to the new server", n)
	}
	move(fakes.HostGitLab)
	expect(t, w.gitlabProject(con, fakes.HostGitLab), brokerv1.ExecResult_OK, "")
}

// The OAuth app's secret is for the token endpoint's servers it was entered for. Once the oauth fence gains one, no
// sign-in begins with it and no renewal sends it.
func TestAppSecretStaysOnItsServers(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	w.connectOAuth(con)
	if err := w.st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(con)
		if err != nil {
			return err
		}
		rec.Fence[brokerlocal.SlotOAuth] = append(rec.Fence[brokerlocal.SlotOAuth],
			brokerlocal.FenceEntry{Scheme: "https", Host: "sso.example.org", PathPrefix: "/token"})
		return tx.PutRecord(rec)
	}); err != nil {
		t.Fatal(err)
	}
	_, err := w.oauth.Begin(w.ctx, con, "", nil, "", state.SourceLocal)
	if refusal(err) != credentialMoved || !strings.Contains(err.Error(), "https://sso.example.org") {
		t.Errorf("begin: %v, want %s naming the new server", err, credentialMoved)
	}
	before := w.gitlabTokenRequests()
	w.expireToken(con)
	r := w.gitlabProject(con, fakes.HostGitLab)
	expect(t, r, brokerv1.ExecResult_REFUSED, credentialMoved)
	if !strings.Contains(r.Frame.GetRefusalDetail(), "slot app") {
		t.Errorf("the refusal doesn't name the app slot: %q", r.Frame.GetRefusalDetail())
	}
	if _, err := w.state.Check(w.ctx, con, brokerlocal.SlotDefault); state.Code(err) != credentialMoved {
		t.Errorf("check: %v, want %s", err, credentialMoved)
	}
	if n := w.gitlabTokenRequests() - before; n != 0 {
		t.Errorf("%d token requests", n)
	}
}

// expireToken makes the stored sign-in of the default slot one that has expired, so the next call renews it.
func (w *world) expireToken(con string) {
	w.t.Helper()
	cur, err := w.st.Credential(w.ctx, con, brokerlocal.SlotDefault)
	if err != nil {
		w.t.Fatal(err)
	}
	cur.ExpiresAt = time.Now().Add(-time.Minute)
	if _, err := w.st.CommitRotated(w.ctx, cur, cur.Version); err != nil {
		w.t.Fatal(err)
	}
}

// A token in the MCP server's own slot is for that server alone: a check of the slot doesn't try it at the service's API,
// whose host the config names and a config change moves.
func TestMCPTokenIsNotCheckedAtTheAPI(t *testing.T) {
	ms, err := state.EmbeddedManifests()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldManifests(t, ms)
	con := w.mcpConnection("atlassian", map[string]string{"host": fakes.HostJiraServer})
	if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: manifest.MCPSignIn,
		Kind: store.KindToken, Secret: []byte(canary.New("mcp-only"))}); err != nil {
		t.Fatal(err)
	}
	check := func() {
		t.Helper()
		if _, err := w.state.Check(w.ctx, con, manifest.MCPSignIn); err != nil {
			t.Errorf("check: %v", err)
		}
		for _, h := range []string{fakes.HostJiraServer, fakes.HostAtlassianCloud} {
			if n := len(w.env.Requests(h)); n != 0 {
				t.Errorf("%d requests to %s", n, h)
			}
		}
	}
	check()
	if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Config: map[string]string{"host": fakes.HostAtlassianCloud}}); err != nil {
		t.Fatal(err)
	}
	check()
	// The probe itself keeps to the slot's fence, whoever asks for it.
	rec, _, err := w.state.Record(con)
	if err != nil {
		t.Fatal(err)
	}
	cred, err := w.st.Credential(w.ctx, con, manifest.MCPSignIn)
	if err != nil {
		t.Fatal(err)
	}
	m, _ := ms.Get("atlassian", 1)
	if _, err := w.out.Probe(w.ctx, state.ProbeRequest{Record: rec, Manifest: m.Manifest, Slot: manifest.MCPSignIn, Credential: cred}); err == nil {
		t.Error("the API answered a probe with the MCP server's token")
	}
	if n := len(w.env.Requests(fakes.HostAtlassianCloud)); n != 0 {
		t.Errorf("%d requests to the API", n)
	}
}

// A call is answered 401 and renews its sign-in. Meanwhile the operator empties the slot, gives the connection another
// host and that host's token, and takes the connection back. The retry finds the other host's token in the slot and
// doesn't send it.
func TestRetryDoesNotSendAnotherHostsToken(t *testing.T) {
	w, con := gitlabWorld(t, fakes.HostGitLab)
	w.connectOAuth(con)
	other := canary.New("other-gitlab")
	moved := false
	w.env.OAuth.OnIssue = func() {
		moved = true
		if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotDefault); err != nil {
			t.Error(err)
		}
		none := ""
		if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Account: &none, Config: map[string]string{"host": otherGitLab}}); err != nil {
			t.Error(err)
		}
		for range 2 { // of version 2: a renewal that finds the version it started from ends the call
			w.env.Inject(otherGitLab, fakes.Fault{Status: http.StatusOK, Body: fmt.Sprintf(`{"id":1,"username":%q}`, fakes.GitLabUsername)})
			if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotDefault,
				Kind: store.KindToken, Secret: []byte(other)}); err != nil {
				t.Error(err)
			}
		}
		pinned := "1"
		if _, err := w.state.LocalEditConnection(w.ctx, con, state.LocalEdit{Account: &pinned, Config: map[string]string{"host": fakes.HostGitLab}}); err != nil {
			t.Error(err)
		}
	}
	w.env.Inject(fakes.HostGitLab, fakes.Fault{Status: http.StatusUnauthorized, Body: `{"message":"401 Unauthorized"}`})
	r := w.gitlabProject(con, fakes.HostGitLab)
	if !moved {
		t.Fatal("the call didn't renew")
	}
	if got := r.Frame.GetHttp().GetStatus(); got != http.StatusUnauthorized {
		t.Errorf("the call ended in %d %s, want the service's 401", got, r.Frame.GetRefusal())
	}
	for _, q := range w.env.Requests(fakes.HostGitLab) {
		for _, h := range q.Header {
			if strings.Contains(strings.Join(h, " "), other) {
				t.Fatalf("%s %s carried the other host's token", q.Method, q.Path)
			}
		}
	}
}
