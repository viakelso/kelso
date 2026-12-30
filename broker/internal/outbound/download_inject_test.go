package outbound_test

import (
	"bytes"
	"strings"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
)

// TestFileStepInjectDomainAfterConfigChange: a self-hosted connection's inject file host comes from config. Once
// a config edit moves it off the fence's registrable domain (the state takes the edit; only `connection add` and
// `connection set` check it), the download refuses at placement with nothing sent: FAILED upstream_error, as any
// step the broker can't place (REFUSED is for fence, SSRF and route codes only).
func TestFileStepInjectDomainAfterConfigChange(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("selfhost")
	c := filesCeiling(4)
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "selfhost", Major: 1, Ceiling: &c,
		AllowSharedAccount: true, Config: map[string]string{"host": hostAPI, "files": hostMedia}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: rec.ID, Slot: brokerlocal.SlotDefault,
		Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{hostMedia, hostEvil} {
		w.svc.handle(h+"/f/", serve([]byte("file"), "text/plain"))
	}
	o := w.run(step{con: rec.ID, op: "selfhost.file.download@1", url: "https://" + hostMedia + "/f/a.txt"})
	w.expect(o, brokerv1.ExecResult_OK, "")
	hits := w.svc.all()
	if len(hits) != 1 || !carries(hits[0], []byte(secret)) {
		t.Fatalf("the inject host on the fence's domain: %+v", hits)
	}

	if _, err := w.state.LocalEditConnection(w.ctx, rec.ID, state.LocalEdit{
		Config: map[string]string{"host": hostAPI, "files": hostEvil}}); err != nil {
		t.Fatal(err)
	}
	w.svc.reset()
	o = w.run(step{con: rec.ID, op: "selfhost.file.download@1", url: "https://" + hostEvil + "/f/a.txt"})
	w.expect(o, brokerv1.ExecResult_FAILED, grant.RefusalUpstreamError)
	if hits := w.svc.all(); len(hits) != 0 {
		t.Fatalf("requests sent with a foreign inject host: %+v", hits)
	}
	if bytes.Contains(o.receipt(), []byte(secret)) {
		t.Fatal("the credential is in the receipt")
	}
}

// A file host that gets the credential is one of the servers it was entered for. Moved to another host of the same
// domain, which the inject rule allows, it gets nothing until the credential is entered again.
func TestTokenStaysOnItsFileHosts(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("selfhost")
	c := filesCeiling(4)
	rec, err := w.state.LocalAddConnection(w.ctx, state.LocalConnection{Connector: "selfhost", Major: 1, Ceiling: &c,
		AllowSharedAccount: true, Config: map[string]string{"host": hostAPI, "files": hostMedia}})
	if err != nil {
		t.Fatal(err)
	}
	enter := func() {
		t.Helper()
		if _, err := w.state.LocalSetCredential(w.ctx, state.Commit{Connection: rec.ID, Slot: brokerlocal.SlotDefault,
			Kind: store.KindToken, Secret: []byte(secret)}); err != nil {
			t.Fatal(err)
		}
	}
	enter()
	for _, h := range []string{hostMedia, hostMedia2} {
		w.svc.handle(h+"/f/", serve([]byte("file"), "text/plain"))
	}
	rec, err = w.state.LocalEditConnection(w.ctx, rec.ID, state.LocalEdit{Config: map[string]string{"host": hostAPI, "files": hostMedia2}})
	if err != nil {
		t.Fatal(err)
	}
	if why := strings.Join(w.state.MovedCredentials(rec), "\n"); !strings.Contains(why, "https://"+hostMedia2) {
		t.Errorf("the change doesn't say to enter the token again: %q", why)
	}
	download := step{con: rec.ID, op: "selfhost.file.download@1", url: "https://" + hostMedia2 + "/f/a.txt"}
	w.expect(w.run(download), brokerv1.ExecResult_REFUSED, credentialMoved)
	if hits := w.svc.all(); len(hits) != 0 {
		t.Fatalf("sent to the new file host: %+v", hits)
	}
	enter()
	w.expect(w.run(download), brokerv1.ExecResult_OK, "")
	if hits := w.svc.all(); len(hits) != 1 || !carries(hits[0], []byte(secret)) {
		t.Fatalf("after it was entered again: %+v", hits)
	}
}
