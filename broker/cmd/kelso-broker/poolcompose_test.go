package main

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/broker/internal/tunnel/tunneltest"
	"viakelso.com/kelso/pkg/gatewayid"
)

// composed runs a command as in the pool's container of an installation with Docker Compose.
func (h *testPool) composed(args ...string) (stdout, stderr string) {
	var out, errs bytes.Buffer
	e := &env{stdin: strings.NewReader(""), stdout: &out, stderr: &errs, opts: h.opts, getenv: func(name string) string {
		if name == "KELSO_COMPOSE" {
			return "true"
		}
		return ""
	}}
	_ = cli(context.Background(), append([]string{"--state-dir", h.dir}, args...), e)
	return out.String(), errs.String()
}

// Docker Compose has the programs only in containers, so a message that names kelso-broker names nothing that can be run there.
func TestPoolMessagesNameWhatRunsWithCompose(t *testing.T) {
	_, h := newPool(t)
	const app = "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"
	const exec = "docker compose -f compose.yaml -f pool.yaml exec pool /usr/local/bin/kelso --state-dir "
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"pool", "help"}, []string{"usage: ./kelso-pool <command>", exec}},
		{[]string{"pool", "managing-app", "allow", app}, []string{"./kelso-pool managing-app allow " + app + " --allow-changes"}},
		{[]string{"pool", "managing-app", "allow", app, "--allow-changes"}, []string{
			exec + filepath.Join(h.dir, storesDir) + "/WORKSPACE ceiling apply --connection ID --allow-changes"}},
		{[]string{"pool", "store", "accept", "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, []string{"(docker compose -f compose.yaml -f pool.yaml up -d pool)"}},
		{[]string{"pool", "oauth-app", "forget-previous", "github", "--client-id", "x"}, []string{"./kelso-pool oauth-app list"}},
		{[]string{"pool", "setup", "--allow-changes"}, []string{"./kelso-pool managing-app allow APP --allow-changes", "settings apply"}},
		{[]string{"status"}, []string{"use ./kelso-pool"}},
	} {
		out, errs := h.composed(tc.args...)
		for _, want := range tc.want {
			if !strings.Contains(out+errs, want) {
				t.Errorf("%v: no %q in\n%s%s", tc.args, want, out, errs)
			}
		}
		if text := strings.ReplaceAll(out+errs, "kelso-broker: ", ""); strings.Contains(text, "kelso-broker") || strings.Contains(text, "<pool folder>") {
			t.Errorf("%v names a command that isn't there:\n%s", tc.args, text)
		}
	}
	var end bytes.Buffer
	printPoolJoined(fitted{&end, h.dir})
	if text := end.String(); !strings.Contains(text, "./kelso-pool managing-app allow APP") || !strings.Contains(text, "up -d pool") || strings.Contains(text, "kelso-broker") {
		t.Errorf("the end of setup:\n%s", text)
	}
}

// Only messages are fitted: what a command gives out to be kept, such as receipts, stays as it is.
func TestComposeLeavesWhatIsNoMessage(t *testing.T) {
	for _, text := range []string{"a broker pool status page", "kelso-broker joined", "the pool store is full"} {
		if got := fitCompose(text, "/p"); got != text {
			t.Errorf("%q became %q", text, got)
		}
	}
}

// A setup that waits for its approval is approved and resumed by other commands than a broker's join. It has to get the same flags
// again: without --binding-only it can't reach a gateway with a certificate of its own.
func TestAPendingPoolSaysHowItGoesOn(t *testing.T) {
	h := newHost(t)
	id, err := tunnel.NewIdentity()
	if err != nil {
		t.Fatal(err)
	}
	if err := errors.Join(id.Save(filepath.Join(h.dir, identityFile)), savePendingJoin(h.dir, pendingJoin{V: 1, Gateway: "https://gateway.invalid",
		GatewayIdentity: gatewayid.Fingerprint(make([]byte, 32)), Token: tunneltest.JoinToken, TokenID: tunneltest.JoinTokenID, Pool: true})); err != nil {
		t.Fatal(err)
	}
	out, _, _ := h.cmd("", "pool", "status")
	for _, want := range []string{"kelso-gateway admin broker-pools approve --pool " + id.BrokerID() + " --sas ", "kelso-broker pool setup", "the same flags"} {
		if !strings.Contains(out, want) {
			t.Errorf("no %q in\n%s", want, out)
		}
	}
	if strings.Contains(out, "Brokers") || strings.Contains(out, "kelso-broker join") {
		t.Errorf("it names a broker's way:\n%s", out)
	}
}
