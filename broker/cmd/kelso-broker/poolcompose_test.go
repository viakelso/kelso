package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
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
	const execJSON = "docker compose -f compose.yaml -f pool.yaml exec -T pool /usr/local/bin/kelso --state-dir "
	for _, tc := range []struct {
		args []string
		want []string
	}{
		{[]string{"pool", "help"}, []string{"usage: ./kelso-pool <command>", exec}},
		{[]string{"pool", "managing-app", "allow", app}, []string{"./kelso-pool managing-app allow " + app + " --allow-changes"}},
		{[]string{"pool", "managing-app", "allow", app, "--allow-changes"}, []string{
			exec + filepath.Join(h.dir, storesDir) + "/WORKSPACE ceiling apply --connection ID --allow-changes"}},
		// A command that reads JSON gets it through a pipe, which docker compose exec takes only with -T.
		{[]string{"pool", "managing-app", "allow", app, "--allow-changes=false"}, []string{execJSON + filepath.Join(h.dir, storesDir) + "/WORKSPACE ceiling apply --connection ID\n"}},
		{[]string{"pool", "store", "accept", "wsp_aaaaaaaaaaaaaaaaaaaaaaaaaa"}, []string{"(docker compose -f compose.yaml -f pool.yaml up -d pool)"}},
		{[]string{"pool", "oauth-app", "forget-previous", "github", "--client-id", "x"}, []string{"./kelso-pool oauth-app list"}},
		{[]string{"pool", "setup", "--allow-changes"}, []string{"./kelso-pool managing-app allow APP --allow-changes", execJSON + h.dir + "/stores/WORKSPACE settings apply, while"}},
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

// Before setup there is no broker to join: the pool's commands name the pool's setup, under Docker Compose the script for it.
func TestPoolCommandsBeforeSetup(t *testing.T) {
	h := &testPool{t: t, dir: filepath.Join(t.TempDir(), "p"), opts: options{log: slog.New(slog.DiscardHandler)}}
	for _, args := range [][]string{{"pool", "status"}, {"pool", "run"}, {"pool", "managing-app", "allow", "app_aaaaaaaaaaaaaaaaaaaaaaaaaa"}} {
		if _, err := h.cmd(args...); err == nil || !strings.Contains(err.Error(), "run kelso-broker pool setup first") || strings.Contains(err.Error(), "kelso-broker join") {
			t.Errorf("%v: %v", args, err)
		}
		if _, errs := h.composed(args...); !strings.Contains(errs, "run ./kelso-pool setup first") {
			t.Errorf("%v with Docker Compose: %s", args, errs)
		}
	}
}

// Messages and the log are fitted whatever the command, also where they name the gateway's host. What a command other than a pool's
// prints is left alone.
func TestComposeFitsMessagesAndTheLog(t *testing.T) {
	for command, want := range map[string]string{"pool": "./kelso-pool repin", "run": "kelso-broker pool repin"} {
		var out, errs bytes.Buffer
		e := &env{stdout: &out, stderr: &errs, getenv: func(string) string { return "" }}
		e.fitMessages("/p", command)
		_, _ = io.WriteString(e.stdout, "kelso-broker pool repin")
		if out.String() != want {
			t.Errorf("%s printed %q, want %q", command, out.String(), want)
		}
		if err := e.runFlags(newFlags(command, e), nil); err != nil {
			t.Fatal(err)
		}
		e.opts.log.Warn("run kelso-broker pool repin")
		if !strings.Contains(errs.String(), "run ./kelso-pool repin") {
			t.Errorf("the log of %s: %s", command, errs.String())
		}
	}
	if got := fitCompose("this pool doesn't know app_x (see pool status)", "/p"); !strings.HasSuffix(got, "(see ./kelso-pool status)") {
		t.Errorf("%q", got)
	}
	const text = "On the gateway's host:\nkelso-gateway admin broker-pools approve (kelso-gateway admin broker-pools list)"
	if got := fitCompose(text, "/p"); strings.Count(got, "./kelso-gateway admin") != 2 {
		t.Errorf("%q", got)
	}
}

// What only looks like a command in a message stays as it is.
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
	if err := errors.Join(id.Save(t.Context(), filepath.Join(h.dir, identityFile), nil), savePendingJoin(h.dir, pendingJoin{V: 1, Gateway: "https://gateway.invalid",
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
