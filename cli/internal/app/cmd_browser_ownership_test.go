package app

import (
	"context"
	"encoding/base64"
	"io"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// An expected name cannot authorize adoption or deletion of another tool's volume, even when keeping profiles.
func TestBrowserVolumesRequireTheirWorkerLabel(t *testing.T) {
	for _, command := range []string{"setup", "remove", "delete"} {
		for _, suffix := range []string{"state", "sockets"} {
			for _, owner := range []string{"", "other"} {
				t.Run(command+"/"+suffix+"/"+owner, func(t *testing.T) {
					h, m, src := setupHarness(t)
					if command != "setup" {
						removable(m)
					}
					volume := "kelso-browserd-den-" + suffix
					m.volumes[volume] = owner
					if command == "setup" {
						m.containers["manual-browser"] = [2]string{"den", ""}
					}
					verb := command
					if verb == "delete" {
						verb = "remove"
					}
					args := []string{"browser", verb, "--name", "den", "--yes"}
					if command == "delete" {
						args = append(args, "--delete-profiles")
					}
					if command == "setup" {
						args = append(args, "--source", src)
					}
					r := h.run(args...)
					if r.code == 0 || !strings.Contains(r.err, volume) || !strings.Contains(r.err, "--name") {
						t.Fatalf("%d %s", r.code, r.err)
					}
					if changes := m.changes(); len(changes) != 0 {
						t.Errorf("changed foreign volume: %v", changes)
					}
					if _, ok := m.volumes[volume]; !ok {
						t.Error("foreign volume deleted")
					}
				})
			}
		}
	}
}

func pendingContext(h *harness) map[string]string {
	return map[string]string{setupGatewayLabel: h.g.URL(), setupIdentityLabel: base64.RawURLEncoding.EncodeToString(h.g.BrowserHostGID()),
		setupWorkspaceLabel: fakegw.Workspace, setupUserLabel: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}
}

// Unfinished state is resumed only in its original context; replacement is named before consent and clears no helper
// until then. Profiles survive replacement of the unfinished state volume.
func TestBrowserSetupReplacesAnUnfinishedContextAfterConsent(t *testing.T) {
	for _, key := range []string{"", setupIdentityLabel, setupWorkspaceLabel, setupUserLabel, "unknown"} {
		t.Run(key, func(t *testing.T) {
			h, m, src := setupHarness(t)
			n := namesOf("den")
			m.volumes[n.state], m.volumes[n.sockets], m.volumes[n.profilePrefix()+"prf_keep"] = "den", "den", "den"
			m.contexts[n.state] = pendingContext(h)
			if key == "unknown" {
				m.contexts[n.state] = nil
			} else if key != "" {
				m.contexts[n.state][key] = "other"
			}
			m.containers[n.container+"-enrol"] = [2]string{"den", ""}
			r := h.runTTYIn("\nn\n", "browser", "setup", "--source", src, "--name", "den")
			if r.code == 0 || !strings.Contains(r.err, "cancelled") {
				t.Fatalf("no: %d %s", r.code, r.err)
			}
			if key != "" && (!strings.Contains(r.err, "unfinished setup for") || !strings.Contains(r.err, "replaced after your yes")) {
				t.Fatalf("context omitted from plan: %s", r.err)
			}
			if changes := m.changes(); len(changes) != 0 {
				t.Fatalf("changed before yes: %v", changes)
			}
			r = h.run("browser", "setup", "--source", src, "--name", "den", "--yes")
			if r.code != 0 {
				t.Fatalf("yes: %d %s", r.code, r.err)
			}
			rm, _ := m.call(t, func(c []string) bool { return c[0] == "volume" && c[1] == "rm" && c[2] == n.state })
			if (rm != nil) != (key != "") {
				t.Errorf("state replacement: %v", rm)
			}
			if _, ok := m.volumes[n.profilePrefix()+"prf_keep"]; !ok {
				t.Error("profile deleted")
			}
			if key != "" {
				for label, want := range pendingContext(h) {
					if m.contexts[n.state][label] != want {
						t.Errorf("context label %s not renewed", label)
					}
				}
			}
		})
	}
}

// A healthy process and a historical gateway acceptance do not establish that the current certificate works.
func TestBrowserSetupNeedsAFreshGatewayAcceptance(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	m.accepted, m.connects = 5, false
	started := h.clock.Now()
	m.said += "{\"msg\":\"certificate refused\",\"error\":\"test-old-ca\"}\n"
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "worker_not_connected") || !strings.Contains(r.err, "--enrol-again") || !strings.Contains(r.err, "test-old-ca") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if elapsed := h.clock.Now().Sub(started); elapsed < workerStarts || elapsed > workerStarts+2*time.Second {
		t.Errorf("connection wait took %s", elapsed)
	}
	if len(h.g.BrowserHostTokens) != 0 {
		t.Error("made an unrequested enrolment token")
	}
}

// Re-enrolment of an active owned worker changes its certificate, not its identity, memory or profiles.
func TestBrowserSetupEnrolAgainKeepsTheState(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	m.volumes["kelso-browser-den-profile-prf_keep"] = "den"
	r := h.run("browser", "setup", "--source", src, "--yes", "--enrol-again")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if !strings.Contains(r.err, "existing key, memory and profile volumes") || len(h.g.BrowserHostTokens) != 1 {
		t.Fatalf("%s", r.err)
	}
	if tok := h.g.BrowserHostTokens[0]; tok.Key == nil || *tok.Key != "brk_den" {
		t.Errorf("token not bound to retained key: %+v", tok)
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "volume" && (c[1] == "rm" || c[1] == "create") }); c != nil {
		t.Errorf("state changed: %v", c)
	}
	if got := r.json(t); got["browser_host_id"] != "brh_den" || got["enrolled_now"] != true {
		t.Errorf("%v", got)
	}
	if _, ok := m.volumes["kelso-browser-den-profile-prf_keep"]; !ok {
		t.Error("profile deleted")
	}
}

func TestBrowserRemoveNamesTheRecordedGateway(t *testing.T) {
	h, m, _ := setupHarness(t)
	removable(m)
	m.contexts["kelso-browserd-den-state"] = pendingContext(h)
	r := h.run("browser", "remove", "--name", "den", "--yes")
	if r.code != 0 || !strings.Contains(r.err, "records gateway "+h.g.URL()) || !strings.Contains(r.err, "local maintenance") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}

// Recovery flags must not bypass setup's completed-enrolment ownership and status checks.
func TestBrowserSetupEnrolAgainNeedsAnOwnedActiveWorker(t *testing.T) {
	for _, kind := range []string{"no state", "unfinished", "withdrawn", "foreign user", "foreign gateway"} {
		t.Run(kind, func(t *testing.T) {
			h, m, src := setupHarness(t)
			enrolledHere(h, m, gen.BrowserHostStatusActive, true)
			switch kind {
			case "no state":
				delete(m.volumes, "kelso-browserd-den-state")
			case "unfinished":
				m.gateway = ""
			case "withdrawn":
				h.g.BrowserHosts[0].Status = gen.BrowserHostStatusRemoved
			case "foreign user":
				h.g.BrowserHosts[0].Owner = ptrTo("usr_bbbbbbbbbbbbbbbbbbbbbbbbbb")
			case "foreign gateway":
				m.gateway = strings.ReplaceAll(m.gateway, base64.RawURLEncoding.EncodeToString(h.g.BrowserHostGID()), "b3RoZXI")
			}
			r := h.run("browser", "setup", "--source", src, "--yes", "--enrol-again")
			if r.code == 0 {
				t.Fatalf("accepted %s", kind)
			}
			if changes := m.changes(); len(changes) != 0 {
				t.Fatalf("changed %s: %v", kind, changes)
			}
			if len(h.g.BrowserHostTokens) != 0 {
				t.Fatal("issued a token")
			}
		})
	}
}

// A failed inspection is not evidence that enrolment is unfinished and may be replaced.
func TestBrowserSetupDoesNotReplaceUnreadableEnrolment(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusActive, true)
	m.readFailure = "permission denied"
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "permission denied") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if changes := m.changes(); len(changes) != 0 {
		t.Fatalf("changed unreadable enrolment: %v", changes)
	}
}

// afterDocker lets a pending worker finish at a specific point of the next setup, without another goroutine or Docker.
type afterDocker struct {
	machine
	after func([]string)
}

func (m afterDocker) docker(ctx context.Context, in io.Reader, args ...string) (string, error) {
	out, err := m.machine.docker(ctx, in, args...)
	if err == nil {
		m.after(args)
	}
	return out, err
}

type afterRead struct {
	io.Reader
	after func()
}

func (r *afterRead) Read(p []byte) (int, error) {
	if r.after != nil {
		r.after()
		r.after = nil
	}
	return r.Reader.Read(p)
}

// A yes to replace unfinished work cannot authorize deleting an enrolment that finished meanwhile. Stopping its
// helper must finish before the final read, including when that stop itself lets the worker finish writing state.
func TestBrowserSetupRechecksPendingEnrolmentAfterConsentAndBuild(t *testing.T) {
	for _, when := range []string{"question", "build", "helper stop"} {
		t.Run(when, func(t *testing.T) {
			h, m, src := setupHarness(t)
			n := namesOf("den")
			m.volumes[n.state], m.volumes[n.sockets], m.volumes[n.profilePrefix()+"prf_keep"] = "den", "den", "den"
			m.contexts[n.state] = pendingContext(h)
			m.contexts[n.state][setupIdentityLabel] = "b3RoZXI"
			m.containers[n.container+"-enrol"] = [2]string{"den", ""}
			completed := `{"gateway":"https://elsewhere.test","gateway_identity":"b3RoZXI","host":"brh_elsewhere","workspace":"` + fakegw.Workspace + `"}`
			finish := func() { m.mu.Lock(); m.gateway = completed; m.mu.Unlock() }
			h.machine = afterDocker{machine: m, after: func(args []string) {
				if when == "build" && args[0] == "buildx" && args[1] == "build" || when == "helper stop" && args[0] == "stop" && args[len(args)-1] == n.container+"-enrol" {
					finish()
				}
			}}
			args := []string{"browser", "setup", "--source", src, "--name", "den", "--browsers", "2"}
			var r result
			if when == "question" {
				h.stdin = &afterRead{Reader: strings.NewReader("y\n"), after: finish}
				r = h.runTTYIn("", args...)
			} else {
				r = h.run(append(args, "--yes")...)
			}
			if r.code == 0 || !strings.Contains(r.err, "enrolled with another gateway") {
				t.Fatalf("%d %s", r.code, r.err)
			}
			if m.gateway != completed {
				t.Fatal("completed enrolment overwritten")
			}
			for _, v := range []string{n.state, n.sockets, n.profilePrefix() + "prf_keep"} {
				if m.volumes[v] != "den" {
					t.Fatalf("volume changed: %s", v)
				}
			}
			for _, c := range m.changes() {
				if c[0] == "volume" || c[0] == "rm" || c[0] == "run" {
					t.Errorf("changed completed enrolment: %v", c)
				}
			}
			if len(h.g.BrowserHostTokens) != 0 {
				t.Fatal("made a new enrolment token")
			}
			if c, _ := m.call(t, func(c []string) bool { return c[0] == "stop" && c[len(c)-1] == n.container+"-enrol" }); c == nil {
				t.Error("never waited for the pending enrolment helper to end")
			}
		})
	}
}

func TestBrowserSetupNamesAPausedWorkerBeforeBuilding(t *testing.T) {
	h, m, src := setupHarness(t)
	enrolledHere(h, m, gen.BrowserHostStatusPaused, true)
	r := h.run("browser", "setup", "--source", src, "--yes")
	if r.code == 0 || !strings.Contains(r.err, "paused") || !strings.Contains(r.err, "resume") {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if changes := m.changes(); len(changes) != 0 {
		t.Fatalf("changed a paused worker: %v", changes)
	}
}

// Completion in this person's context is resumed from the fresh record, not classified by the earlier absent key.
func TestBrowserSetupKeepsAnEnrolmentThatFinishesDuringTheBuild(t *testing.T) {
	h, m, src := setupHarness(t)
	n := namesOf("den")
	m.volumes[n.state], m.volumes[n.sockets], m.volumes[n.profilePrefix()+"prf_keep"] = "den", "den", "den"
	m.contexts[n.state] = pendingContext(h)
	m.containers[n.container+"-enrol"] = [2]string{"den", ""}
	finished := false
	h.machine = afterDocker{machine: m, after: func(args []string) {
		if !finished && args[0] == "buildx" && args[1] == "build" {
			finished = true
			enrolledHere(h, m, gen.BrowserHostStatusActive, false)
		}
	}}
	r := h.run("browser", "setup", "--source", src, "--name", "den", "--yes")
	if r.code != 0 {
		t.Fatalf("%d %s", r.code, r.err)
	}
	if got := r.json(t); got["browser_host_id"] != "brh_den" || got["enrolled_now"] != false {
		t.Errorf("%v", got)
	}
	if len(h.g.BrowserHostTokens) != 0 {
		t.Fatal("enrolled again instead of using the finished enrolment")
	}
	if c, _ := m.call(t, func(c []string) bool { return c[0] == "volume" && (c[1] == "rm" || c[1] == "create") }); c != nil {
		t.Errorf("changed retained state: %v", c)
	}
	if m.volumes[n.profilePrefix()+"prf_keep"] != "den" {
		t.Fatal("profile lost")
	}
}
