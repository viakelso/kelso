package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
)

// After an identity change without a chain the broker doesn't connect; the local operator re-pins and it does.
func TestTrustRepinAndRevoke(t *testing.T) {
	h := newHost(t)
	h.join()
	next := h.gw.RotateIdentity(false)
	if _, errs, code := h.cmd("", "trust", "repin"); code != 1 || !strings.Contains(errs, "nothing to repin") {
		t.Fatalf("repin without arguments: %d %s", code, errs)
	}
	h.ok("", "trust", "repin", "--gateway-identity", gatewayid.Fingerprint(next))
	cfg, err := loadConfig(h.dir)
	if err != nil || cfg.GatewayIdentity != gatewayid.Fingerprint(next) ||
		cfg.JoinGatewayIdentity != gatewayid.Fingerprint(h.gw.GID) {
		t.Fatalf("config after repin: %+v", cfg)
	}
	h.ok("", "trust", "revoke-key", tunneltest.GrantKid)
	a, err := openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	if ks := a.keys.Keyset(); len(ks.Keys) != 0 {
		t.Fatal("a revoked key is still pinned")
	}
	a.close()
	_, s := h.run()
	if s.Hello.GetBrokerId() != cfg.BrokerID {
		t.Fatal("no session after the repin")
	}
}

func TestCommandLine(t *testing.T) {
	h := newHost(t)
	tests := []struct {
		args []string
		code int
		msg  string
	}{
		{nil, 2, "usage"},
		{nil, 2, "receipts         export"},
		{[]string{"connection", "delete", "con_1", "--connection", "con_2"}, 2, "different connections"},
		{[]string{"nope"}, 2, "unknown command"},
		{[]string{"connection"}, 2, "missing subcommand"},
		{[]string{"connection", "enable"}, 2, "missing id"},
		{[]string{"connection", "enable", "con_1", "extra"}, 2, "unexpected argument"},
		{[]string{"connection", "set", "con_1", "--allow-shared-account", "maybe"}, 2, "true or false"},
		{[]string{"connection", "add", "--config", "novalue"}, 2, "key=value"},
		{[]string{"status"}, 1, "run kelso-broker join first"},
		{[]string{"join", "--gateway", "https://kelso.example.org", "--token", "x"}, 1, "--gateway-identity"},
		{[]string{"join", "--gateway", "http://kelso.example.org", "--token", "kelso_join_1_s", "--gateway-identity", "kelso-gw:x", "--trust-bundle-hash", "x"}, 1, "--gateway"},
		{[]string{"trust", "repin", "--bundle", "f"}, 2, "go together"},
	}
	for _, tc := range tests {
		_, errs, code := h.cmd("", tc.args...)
		if code != tc.code || !strings.Contains(errs, tc.msg) {
			t.Errorf("%v: exit %d, %q", tc.args, code, errs)
		}
	}
}

func TestParseHelpers(t *testing.T) {
	if _, err := parseGID("kelso-gw:nope"); err == nil {
		t.Fatal("bad fingerprint accepted")
	}
	if _, err := parseHash(strings.Repeat("A", 43)); err != nil {
		t.Fatal(err)
	}
	if _, err := parseHash("short"); err == nil {
		t.Fatal("short hash accepted")
	}
	m, err := configMap(multi{"owner=a", "repo=b=c"})
	if err != nil || m["repo"] != "b=c" {
		t.Fatalf("configMap %v %v", m, err)
	}
	if got := splitList(" a, ,b "); len(got) != 2 {
		t.Fatalf("splitList %v", got)
	}
	var c ceilingJSON
	e := &env{stdin: strings.NewReader(`{"access":"read","extra":1}`)}
	if err := readJSONInput("", e, &c); err == nil {
		t.Fatal("unknown field accepted")
	}
}

// A repin ends the live session to the gateway the operator stopped trusting, at once; dials against the new pin
// fail until a gateway with that identity answers.
func TestRepinDropsTheLiveTunnel(t *testing.T) {
	h := newHost(t)
	h.join()
	a, s := h.run()
	other := gatewayid.Fingerprint(bytesOf(0x42, 32))
	h.ok("", "trust", "repin", "--gateway-identity", other)
	select {
	case <-s.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the session to the distrusted gateway stayed up after the repin")
	}
	_, _, d0 := h.gw.Counts()
	deadline := time.Now().Add(5 * time.Second)
	for {
		if _, _, d := h.gw.Counts(); d >= d0+2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the broker did not try to reconnect")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if a.client.Connected() {
		t.Fatal("connected to a gateway whose identity is not the pinned one")
	}
	h.ok("", "trust", "repin", "--gateway-identity", gatewayid.Fingerprint(h.gw.GID))
	if s2 := h.gw.Session(t); s2.Hello.GetBrokerId() != a.cfg.BrokerID {
		t.Fatal("no session after repinning the real identity")
	}
}

func bytesOf(b byte, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = b
	}
	return out
}

// An app's secret was entered for one server; --app-from doesn't take it to a connection of another.
func TestAppFromAnotherServer(t *testing.T) {
	h := newHost(t)
	h.join()
	add := func() string {
		var rec recordJSON
		if err := json.Unmarshal([]byte(h.ok("", "connection", "add", "--connector", "github")), &rec); err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	first, second := add(), add()
	h.ok(fakes.GitHubClient.Secret+"\n", "credential", "set", "--connection", first, "--slot", "app",
		"--client-id", fakes.GitHubClient.ID)
	a, err := openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	err = a.st.Update(func(tx *store.Tx) error { // the second is of a server of its own
		rec, _, err := tx.Record(second)
		if err != nil {
			return err
		}
		rec.Fence[brokerlocal.SlotOAuth][0].Host = "git.example.org"
		return tx.PutRecord(rec)
	})
	a.close()
	if err != nil {
		t.Fatal(err)
	}
	if _, errs, code := h.cmd("", "credential", "set", "--connection", second, "--app-from", first); code == 0 ||
		!strings.Contains(errs, "was entered for https://auth.fakes.test") || !strings.Contains(errs, "https://git.example.org") {
		t.Fatalf("app shared with another server: %d %s", code, errs)
	}
	// The host's list says which connection's credential no longer fits it: its own here, after the same change.
	a, err = openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	err = a.st.Update(func(tx *store.Tx) error {
		rec, _, err := tx.Record(first)
		if err != nil {
			return err
		}
		rec.Fence[brokerlocal.SlotOAuth][0].Host = "git.example.org"
		return tx.PutRecord(rec)
	})
	a.close()
	if err != nil {
		t.Fatal(err)
	}
	var recs []recordJSON
	if err := json.Unmarshal([]byte(h.ok("", "connection", "list")), &recs); err != nil {
		t.Fatal(err)
	}
	for _, r := range recs {
		if moved := len(r.EnterAgain) == 1 && strings.Contains(r.EnterAgain[0], "slot app"); moved != (r.ID == first) {
			t.Errorf("%s (first %v): enter_again %q", r.ID, r.ID == first, r.EnterAgain)
		}
	}
}

// --app-from shares one OAuth app among connections of one connector; the secret never passes the command line.
func TestAppFrom(t *testing.T) {
	h := newHost(t)
	h.join()
	add := func(connector string) string {
		var rec recordJSON
		if err := json.Unmarshal([]byte(h.ok("", "connection", "add", "--connector", connector)), &rec); err != nil {
			t.Fatal(err)
		}
		return rec.ID
	}
	first, second, slack := add("github"), add("github"), add("slack")
	h.ok(fakes.GitHubClient.Secret+"\n", "credential", "set", "--connection", first, "--slot", "app",
		"--client-id", fakes.GitHubClient.ID)
	var cm committedJSON
	if err := json.Unmarshal([]byte(h.ok("", "credential", "set", "--connection", second, "--app-from", first)), &cm); err != nil ||
		cm.ClientID != fakes.GitHubClient.ID || cm.Slot != "app" {
		t.Fatalf("app-from: %+v %v", cm, err)
	}
	if _, errs, code := h.cmd("", "credential", "set", "--connection", slack, "--app-from", first); code == 0 ||
		!strings.Contains(errs, "one connector") {
		t.Fatalf("app shared across connectors: %d %s", code, errs)
	}
	if _, errs, code := h.cmd("", "credential", "set", "--connection", first, "--app-from", second+"x"); code == 0 {
		t.Fatalf("app-from an unknown connection: %s", errs)
	}
	a, err := openApp(context.Background(), h.dir, h.opts)
	if err != nil {
		t.Fatal(err)
	}
	defer a.close()
	c, err := a.st.Credential(context.Background(), second, "app")
	if err != nil || string(c.SecretUnsent()) != fakes.GitHubClient.Secret {
		t.Fatal("the shared app secret was not stored")
	}
}
