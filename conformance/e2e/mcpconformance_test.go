package e2e

import (
	"context"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	mcpconf "viakelso.com/kelso/conformance/mcp"
	"viakelso.com/kelso/conformance/testkit/stack"
	kelso "viakelso.com/kelso/sdk/go"
)

// TestMCPConformance runs the official MCP conformance suite (pinned in tools/mcp-conformance) against both of
// kelso's MCP legs, for every revision kelso serves: the gateway's /mcp through the authenticating relay, and
// `kelso mcp` through the stdio bridge (the logic is in conformance/mcp). The world has
// a joined broker with a GitHub connection on the fakes, so the tools listed are real ops. It then breaks one
// behaviour on purpose, the protocol version header, and requires the suite to fail, which proves the wiring.
//
// The suite runs offline: node loads tools/mcp-conformance/offline.mjs first, which refuses anything but loopback.
// It runs under `make mcp-conformance`, which installs the suite and sets KELSO_MCP_CONFORMANCE=1.
func TestMCPConformance(t *testing.T) {
	if os.Getenv("KELSO_MCP_CONFORMANCE") != "1" {
		t.Skip("the MCP conformance suite runs under make mcp-conformance (KELSO_MCP_CONFORMANCE=1)")
	}
	suiteDir, err := filepath.Abs(filepath.Join(repoRoot, "tools", "mcp-conformance"))
	if err != nil {
		t.Fatal(err)
	}
	if !mcpconf.Installed(suiteDir) {
		t.Fatalf("the suite isn't installed in %s: run make mcp-conformance", suiteDir)
	}
	exps, err := mcpconf.ExpectedFailures()
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	w.initGateway()
	w.startGateway()
	b := newBrowser(t, w)
	b.enrol(w.enrol)
	b.signIn()
	w.owner = b
	h := w.joinBroker(b, "broker-a")
	w.addGitHubAtBroker(b, h, "github")
	cli := w.newCLI("owner-cli")
	cli.login(b)
	// Each run has an agent of its own: the gateway's request budget and listen streams are per principal, so a run
	// starts with the whole budget and no stream an earlier run left open (`kelso mcp` keeps a listen stream until
	// the gateway ends it).
	newAgent := func(label string) (string, http.RoundTripper) {
		t.Helper()
		_, dir := cli.newAgent("mcp-conformance-"+label, "--connections", "github", "--ttl", "1h", "--resource", "both")
		key, toks := w.readAgentDir(dir)
		return dir, w.sdkClient(key, toks).HTTPClient(kelso.ResourceMCP).Transport
	}
	target, err := url.Parse(w.origin + kelso.ResourceMCP)
	if err != nil {
		t.Fatal(err)
	}
	runner := mcpconf.Runner{Dir: suiteDir, Out: filepath.Join(w.dir, "mcp-conformance"),
		Env: []string{"PATH=" + os.Getenv("PATH"), "HOME=" + w.dir, "TZ=UTC", "NO_COLOR=1"}}
	if out := os.Getenv("KELSO_MCP_CONFORMANCE_OUT"); out != "" {
		if runner.Out, err = filepath.Abs(out); err != nil {
			t.Fatal(err)
		}
	}
	run := func(leg mcpconf.Leg, rev, u, label string) mcpconf.Result {
		t.Helper()
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
		defer cancel()
		res, err := runner.Execute(ctx, mcpconf.Run{Leg: leg, Revision: rev, URL: u, Label: label}, exps)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	report := func(res mcpconf.Result) {
		t.Helper()
		if !res.Offline {
			t.Errorf("%s leg, revision %s: the suite tried to leave loopback (%s in its output)", res.Leg, res.Revision,
				mcpconf.OfflineMarker)
		}
		if !res.Passed {
			// The suite's own verdict on the baseline; every failed check, the expected ones too, is in the output.
			why := res.Unexpected()
			if len(why) == 0 {
				why = append([]string{"(the suite named no unexpected failure or stale entry; failed checks:)"}, res.Failed()...)
			}
			t.Errorf("%s leg, revision %s: the suite failed (results in %s)\n  %s\n%s",
				res.Leg, res.Revision, res.Dir, strings.Join(why, "\n  "), tail(res.Output, 6000))
		}
	}
	relayFor := func(transport http.RoundTripper, mutate func(*http.Request)) *mcpconf.Relay {
		t.Helper()
		relay := &mcpconf.Relay{Target: target, Transport: transport, Mutate: mutate}
		if err := relay.Start(); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = relay.Close() })
		return relay
	}

	for _, rev := range mcpconf.Revisions {
		_, transport := newAgent("http-" + rev)
		relay := relayFor(transport, nil)
		res := run(mcpconf.LegHTTP, rev, relay.URL(), "")
		t.Logf("http leg, revision %s: %d requests met the gateway's rate limit", rev, relay.RateLimited())
		report(res)
		// A green run must also have run the core scenarios.
		required, err := mcpconf.RequiredScenarios(suiteDir, rev)
		if err != nil {
			t.Fatal(err)
		}
		if err := res.CoreRan(required, exps); err != nil {
			t.Errorf("http leg, revision %s: %v", rev, err)
		}
	}

	for _, rev := range mcpconf.Revisions {
		// One `kelso mcp` per revision: a stdio server learns a legacy client's revision from its initialize.
		agentDir, _ := newAgent("stdio-" + rev)
		bridge, stop := w.stdioBridge(agentDir)
		res := run(mcpconf.LegStdio, rev, bridge.URL(), "")
		t.Logf("stdio leg, revision %s: %d requests met the gateway's rate limit", rev, bridge.RateLimited())
		report(res)
		if len(res.Checks) == 0 {
			t.Errorf("stdio leg, revision %s: the run recorded no checks", rev)
		}
		stop()
	}

	// The wiring: a relay that sends a protocol version the gateway doesn't serve must fail the suite.
	_, transport := newAgent("broken")
	broken := relayFor(transport, func(r *http.Request) { r.Header.Set("MCP-Protocol-Version", "1999-01-01") })
	if res := run(mcpconf.LegHTTP, mcpconf.Revisions[0], broken.URL(), "broken-version-header"); res.Passed || len(res.Failed()) == 0 {
		t.Errorf("the suite passed against a relay that breaks the protocol version header:\n%s", tail(res.Output, 4000))
	}
}

// stdioBridge starts `kelso mcp` with the agent's configuration and serves it through a Bridge; stop ends both.
func (w *world) stdioBridge(cfgDir string) (*mcpconf.Bridge, func()) {
	w.t.Helper()
	cmd := exec.Command(bins.cli, "mcp") //nolint:gosec // G204: the CLI this test built
	cmd.Env = append(w.baseEnv(cfgDir), "KELSO_CONFIG_DIR="+cfgDir, "KELSO_KEYSTORE=file")
	in, err := cmd.StdinPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		w.t.Fatal(err)
	}
	stderr := &stack.SyncBuffer{}
	cmd.Stderr = stderr
	if err := cmd.Start(); err != nil {
		w.t.Fatal(err)
	}
	br := mcpconf.NewBridge(in, out)
	if err := br.Start(); err != nil {
		w.t.Fatal(err)
	}
	stopped := false
	stop := func() {
		if stopped {
			return
		}
		stopped = true
		_ = br.Close()
		_ = in.Close()
		done := make(chan error, 1)
		go func() { done <- cmd.Wait() }()
		select {
		case err := <-done:
			if err != nil {
				w.t.Errorf("kelso mcp: %v\nstderr: %s", err, tail(stderr.String(), 3000))
			}
		case <-time.After(10 * time.Second):
			// kelso mcp waits for its requests in flight when stdin ends, and a subscriptions/listen the suite left
			// open runs at the gateway until MaxListen: the shim relays notifications/cancelled but doesn't end its
			// own HTTP request for it. TestCoreFlow checks that kelso mcp ends with no stream open.
			_ = cmd.Process.Kill()
			w.t.Logf("kelso mcp still had a listen stream open when its stdin closed; stopped it (%v)", <-done)
		}
		if strings.Contains(stderr.String(), "KELSOCANARY") {
			w.t.Error("kelso mcp printed a secret")
		}
	}
	w.t.Cleanup(stop)
	return br, stop
}
