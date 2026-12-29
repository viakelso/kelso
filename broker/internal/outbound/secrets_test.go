package outbound_test

import (
	"net/http"
	"slices"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// TestOpCallScansEveryConnectionSecret: an op call's answer that echoes the connection's OAuth refresh token and its
// app's client secret (values the call itself never sent) reaches the caller redacted, like the access token.
func TestOpCallScansEveryConnectionSecret(t *testing.T) {
	w, con := refreshWorld(t)
	expect(t, w.get(con), brokerv1.ExecResult_OK, "") // renews the expiring first token
	_, tk := stored(t, w, con)
	if len(tk.Refresh) == 0 {
		t.Fatal("no refresh token issued")
	}
	echo := string(tk.Access) + "|" + string(tk.Refresh) + "|" + fakes.GitHubClient.Secret
	w.env.Inject(fakes.HostGitHubAPI, fakes.Fault{Status: http.StatusOK, Body: `{"echo":"` + echo + `"}`})
	r := w.get(con)
	expect(t, r, brokerv1.ExecResult_OK, "")
	for name, v := range map[string]string{"access token": string(tk.Access), "refresh token": string(tk.Refresh),
		"client secret": fakes.GitHubClient.Secret} {
		if strings.Contains(string(r.Body), v) {
			t.Errorf("the %s is in the answer", name)
		}
	}
	if rc := w.receipt(r); rc.Scrub < 3 {
		t.Errorf("scrub = %d", rc.Scrub)
	}
}

// TestInjectedListsEveryConnectionSecret: a call of one slot reports the other slots' values (here the app slot's
// client secret) and the values concealed for the connection; a concealed value leaves the list when released, a
// replaced credential's old value when the slot's version changes; another connection's values never appear.
func TestInjectedListsEveryConnectionSecret(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", true)
	other := w.connection("github", true)
	for _, c := range []string{con, other} {
		if _, err := w.token(c, fakes.GitHubToken); err != nil {
			t.Fatal(err)
		}
	}
	setApp := func(c, secret string) {
		t.Helper()
		if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: c, Slot: brokerlocal.SlotApp,
			Kind: store.KindApp, Secret: []byte(secret), ClientID: fakes.GitHubClient.ID}); err != nil {
			t.Fatal(err)
		}
	}
	const app, otherApp = "app-secret-KELSO-first-0001", "app-secret-KELSO-other-0002"
	setApp(con, app)
	setApp(other, otherApp)
	injected := func() []string {
		t.Helper()
		resp, err := w.out.Do(w.ctx, w.streamCall(con, http.MethodGet, "https://api.github.com/user"))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range resp.Injected {
			out = append(out, string(v))
		}
		return out
	}
	got := injected()
	if !slices.Contains(got, fakes.GitHubToken) || !slices.Contains(got, app) || slices.Contains(got, otherApp) {
		t.Errorf("token %v, app secret %v, other connection's %v", slices.Contains(got, fakes.GitHubToken),
			slices.Contains(got, app), slices.Contains(got, otherApp))
	}
	if n := len(got) - len(slices.Compact(slices.Sorted(slices.Values(got)))); n != 0 {
		t.Errorf("%d duplicate values", n)
	}

	const ticket = "ticket-KELSO-socket-0001"
	release := w.out.Conceal(con, []byte(ticket), []byte("short"))
	if got := injected(); !slices.Contains(got, ticket) || slices.Contains(got, "short") {
		t.Error("the concealed ticket is not listed, or a value too short to scan is")
	}
	release()
	release() // idempotent
	if slices.Contains(injected(), ticket) {
		t.Error("a released ticket is still listed")
	}

	const rotated = "app-secret-KELSO-rotated-0003"
	setApp(con, rotated)
	got = injected()
	if !slices.Contains(got, rotated) || slices.Contains(got, app) {
		t.Error("the app slot's new value is not listed, or the replaced one still is")
	}
}

// TestDeletedAndSetAgainIsScanned: a slot deleted and set again starts at the same version; the call
// after it scans for the new value and no longer for the deleted one, even with no call in between.
func TestDeletedAndSetAgainIsScanned(t *testing.T) {
	w := newWorld(t)
	con := w.connection("github", true)
	if _, err := w.token(con, fakes.GitHubToken); err != nil {
		t.Fatal(err)
	}
	setApp := func(secret string) {
		t.Helper()
		if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: con, Slot: brokerlocal.SlotApp,
			Kind: store.KindApp, Secret: []byte(secret), ClientID: fakes.GitHubClient.ID}); err != nil {
			t.Fatal(err)
		}
	}
	injected := func() []string {
		t.Helper()
		resp, err := w.out.Do(w.ctx, w.streamCall(con, http.MethodGet, "https://api.github.com/user"))
		if err != nil {
			t.Fatal(err)
		}
		var out []string
		for _, v := range resp.Injected {
			out = append(out, string(v))
		}
		return out
	}
	const leaked, fresh = "app-secret-KELSO-leaked-00001", "app-secret-KELSO-fresh-000002"
	setApp(leaked)
	if !slices.Contains(injected(), leaked) {
		t.Fatal("the app secret is not listed")
	}
	if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotApp); err != nil {
		t.Fatal(err)
	}
	setApp(fresh)
	if m, ok, _ := credMeta(w, con, brokerlocal.SlotApp); !ok || m.Version != 1 {
		t.Fatalf("the slot set again is at version %d, not 1: the test no longer covers the case", m.Version)
	}
	got := injected()
	if !slices.Contains(got, fresh) || slices.Contains(got, leaked) {
		t.Errorf("after delete and set: fresh listed %v, deleted listed %v", slices.Contains(got, fresh), slices.Contains(got, leaked))
	}
	if err := w.state.LocalDeleteCredential(w.ctx, con, brokerlocal.SlotApp); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(injected(), fresh) {
		t.Error("a deleted slot's value is still listed")
	}
}

func credMeta(w *world, con, slot string) (store.CredentialMeta, bool, error) {
	var m store.CredentialMeta
	var ok bool
	err := w.st.View(func(tx *store.Tx) error {
		var err error
		m, ok, err = tx.CredentialMeta(con, slot)
		return err
	})
	return m, ok, err
}
