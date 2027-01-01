//go:build kelso_container

// kelso-browserd in a container of its own, as a person runs it (38 Where the worker runs), with a real browser, against
// the fake gateway in this process: `make browser-worker`. It needs Docker 28 or later and about 2 GB of memory, and isn't
// part of `make check`.
//
// KELSO_TEST_BROWSER_NAME names the worker; everything the test starts carries it, and only that is removed.
// KELSO_TEST_BROWSER_IMAGE and KELSO_TEST_WORKER_IMAGE name the images that it builds.
package main

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	v1 "viakelso.com/kelso/api/gen/kelso/browserhost/v1"
	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/pkg/clock"
)

const (
	hostLabel = "com.viakelso.browser.host" // package containers
	stateDir  = "/var/lib/kelso-browserd"   // browser/image/Dockerfile
	socket    = "/var/run/docker.sock"
)

type worker struct {
	*testing.T
	name           string
	browser, image string // the images of a session and of the worker
	gateway        *browserhost.FakeGateway
}

func TestWorkerInAContainer(t *testing.T) {
	w := &worker{T: t, name: env("KELSO_TEST_BROWSER_NAME", "test-"+strings.ToLower(rand.Text()[:8])),
		browser: env("KELSO_TEST_BROWSER_IMAGE", "kelso-browser-test"), image: env("KELSO_TEST_WORKER_IMAGE", "kelso-browserd-test"),
		gateway: browserhost.NewFakeGateway(t, clock.NewFake(time.Now()))}
	if out, err := exec.Command("../../../scripts/browser-image.sh", w.browser, w.image).CombinedOutput(); err != nil {
		t.Fatalf("the images: %v\n%s", err, out)
	}
	t.Cleanup(w.clean)
	w.prepare()
	w.start()
	p, _ := w.gateway.Profiles()

	session := w.gateway.Open(p)
	w.until(session, browserhost.Agent, 3*time.Minute)
	if n := w.browsers(); n != 1 {
		t.Fatalf("%d browsers run", n)
	}
	w.hello(p, v1.Presence_PRESENCE_RUNNING)

	// The agent's CDP reaches the browser through a stream of the worker's own connection.
	cdp, err := w.gateway.OpenCDP(session)
	if err != nil {
		t.Fatal(err)
	}
	if err := cdp.Send([]byte(`{"id":1,"method":"Browser.getVersion"}`)); err != nil {
		t.Fatal(err)
	}
	if reply, err := cdp.Receive(); err != nil || !bytes.Contains(reply, []byte(`"product":"`)) {
		t.Errorf("the browser's answer: %s, %v", reply, err)
	}
	page := w.page(cdp)
	// The whole page is a field, so that the person's click lands on it.
	w.eval(cdp, page, `document.body.innerHTML = '<input id=i style="position:fixed;inset:0;width:100%;height:100%">'; 1`)

	// A person sees the screen, takes over and types; the agent finds it once it has control again.
	view, err := w.gateway.OpenView(session, "person", 0)
	if err != nil {
		t.Fatal(err)
	}
	if pic, err := view.Picture(); err != nil || pic.GetWidth() != 1280 || pic.GetHeight() != 720 || len(pic.GetJpeg()) == 0 {
		t.Fatalf("the first picture: %dx%d, %v", pic.GetWidth(), pic.GetHeight(), err)
	}
	w.gateway.TakeOver(session, "person")
	w.until(session, browserhost.Person, time.Minute)
	view = w.view(session, "person")
	if _, err := view.Picture(); err != nil { // the worker passes a pointer only within what the person has seen
		t.Fatal(err)
	}
	for _, in := range []*v1.Input{
		{Event: &v1.Input_Pointer_{Pointer: &v1.Input_Pointer{X: 640, Y: 500}}},
		{Event: &v1.Input_Pointer_{Pointer: &v1.Input_Pointer{X: 640, Y: 500, Button: 1, Down: true}}},
		{Event: &v1.Input_Pointer_{Pointer: &v1.Input_Pointer{X: 640, Y: 500, Button: 1}}},
		{Event: &v1.Input_Key_{Key: &v1.Input_Key{Keysym: 'k', Down: true}}},
		{Event: &v1.Input_Key_{Key: &v1.Input_Key{Keysym: 'k'}}},
	} {
		if in.GetKey() != nil && in.GetKey().GetDown() {
			// This is the first click in that browser: Chromium's window only now gets the focus, and a key that comes
			// at once goes nowhere.
			time.Sleep(100 * time.Millisecond)
		}
		if err := view.Input(in); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(time.Second) // Neko types on its own time
	w.gateway.HandBack(session)
	w.until(session, browserhost.Agent, time.Minute)
	for end := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		if cdp, err = w.gateway.OpenCDP(session); err == nil || time.Now().After(end) {
			break
		}
	}
	if err != nil {
		t.Fatal(err)
	}
	if got := w.eval(cdp, w.page(cdp), `document.getElementById('i').value`); got != `"k"` {
		t.Errorf("the page has %s, not what the person typed", got)
	}
	view = w.view(session, "person") // the one before ended with its number
	w.gateway.EndView("person")
	for {
		if _, err := view.Picture(); err != nil {
			if !strings.Contains(err.Error(), "VIEWER") {
				t.Errorf("an ended viewer's stream: %v", err)
			}
			break
		}
	}

	w.gateway.End(session)
	w.until(session, browserhost.Ended, time.Minute)
	if n := w.browsers(); n != 0 {
		t.Errorf("%d browsers are left after the end", n)
	}
	w.hello(p, v1.Presence_PRESENCE_NONE)

	// docker stop: the browser ends before the worker, and the gateway hears it.
	session = w.gateway.Open(p)
	w.until(session, browserhost.Agent, 3*time.Minute)
	began := time.Now()
	w.docker("stop", w.name+"-worker")
	if code := w.docker("inspect", "-f", "{{.State.ExitCode}}", w.name+"-worker"); code != "0" {
		t.Errorf("the worker ended with %s: %s", code, w.logs())
	}
	if s := w.gateway.State(session); s != browserhost.Ended {
		t.Errorf("after a stop the gateway has the session %s", s)
	}
	if n := w.browsers(); n != 0 {
		t.Errorf("%d browsers are left after a stop", n)
	}
	t.Logf("the stop took %v", time.Since(began))

	// What it remembers is on its volume: it comes back with the gateway's numbers, and starts again.
	w.docker("start", w.name+"-worker")
	w.hello(p, v1.Presence_PRESENCE_NONE)
	session = w.gateway.Open(p)
	w.until(session, browserhost.Agent, 3*time.Minute)
	w.gateway.End(session)
	w.until(session, browserhost.Ended, time.Minute)
}

// page attaches to the browser's page, and returns the CDP session.
func (w *worker) page(cdp *browserhost.Stream) string {
	var targets struct {
		Result struct {
			TargetInfos []struct{ TargetID, Type string } `json:"targetInfos"`
		} `json:"result"`
	}
	w.call(cdp, `{"id":2,"method":"Target.getTargets"}`, &targets)
	for _, t := range targets.Result.TargetInfos {
		if t.Type == "page" {
			var a struct {
				Result struct{ SessionID string } `json:"result"`
			}
			w.call(cdp, `{"id":3,"method":"Target.attachToTarget","params":{"targetId":"`+t.TargetID+`","flatten":true}}`, &a)
			return a.Result.SessionID
		}
	}
	w.Fatalf("no page among %+v", targets)
	return ""
}

// eval returns what a script gives in the page, as JSON.
func (w *worker) eval(cdp *browserhost.Stream, session, script string) string {
	expr, _ := json.Marshal(script)
	var r struct {
		Result struct {
			Result struct {
				Value json.RawMessage `json:"value"`
			} `json:"result"`
		} `json:"result"`
	}
	w.call(cdp, `{"id":4,"sessionId":"`+session+`","method":"Runtime.evaluate","params":{"expression":`+string(expr)+`}}`, &r)
	return string(r.Result.Result.Value)
}

// call sends a command and waits for its answer, past the events that come before it.
func (w *worker) call(cdp *browserhost.Stream, cmd string, out any) {
	w.Helper()
	var id struct{ ID int }
	_ = json.Unmarshal([]byte(cmd), &id)
	if err := cdp.Send([]byte(cmd)); err != nil {
		w.Fatal(err)
	}
	for {
		msg, err := cdp.Receive()
		if err != nil {
			w.Fatal(err)
		}
		var got struct{ ID int }
		if json.Unmarshal(msg, &got) == nil && got.ID == id.ID {
			if err := json.Unmarshal(msg, out); err != nil {
				w.Fatal(err)
			}
			return
		}
	}
}

// view opens a viewer's stream once the worker has reached the gateway's number.
func (w *worker) view(session, viewer string) *browserhost.Stream {
	w.Helper()
	for end := time.Now().Add(time.Minute); ; time.Sleep(100 * time.Millisecond) {
		st, err := w.gateway.OpenView(session, viewer, 0)
		if err == nil {
			return st
		}
		if time.Now().After(end) {
			w.Fatal(err)
		}
	}
}

// prepare makes the worker's volumes and enrols it as setup does: the worker makes its key in its own container, and gets
// a local token for it on standard input. Only ca.pem is put into the state by hand: the fake gateway's TLS certificate is
// from no CA the worker knows.
func (w *worker) prepare() {
	var files bytes.Buffer
	tw := tar.NewWriter(&files)
	ca := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.gateway.CA().Raw})
	if err := tw.WriteHeader(&tar.Header{Name: "ca.pem", Mode: 0o600, Size: int64(len(ca))}); err != nil {
		w.Fatal(err)
	}
	if _, err := tw.Write(ca); err != nil {
		w.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		w.Fatal(err)
	}
	for _, v := range []string{"-state", "-sockets"} {
		w.docker("volume", "create", "--label", hostLabel+"="+w.name, w.name+v)
	}
	state := "type=volume,src=" + w.name + "-state,dst=" + stateDir
	limits := []string{"--label", hostLabel + "=" + w.name, "--memory", "128m", "--pids-limit", "64", "--cap-drop", "ALL",
		"--security-opt", "no-new-privileges", "--mount", state}
	cmd := exec.Command("docker", append(append([]string{"run", "--rm", "-i", "--name", w.name + "-files"}, limits...), //nolint:gosec // the test's own arguments
		"--entrypoint", "tar", w.image, "-x", "-C", stateDir)...)
	cmd.Stdin = &files
	if out, err := cmd.CombinedOutput(); err != nil {
		w.Fatalf("ca.pem: %v: %s", err, out)
	}
	key := w.docker(append(append([]string{"run", "--rm", "--name", w.name + "-key"}, limits...), w.image, "-key")...)
	if again := w.docker(append(append([]string{"run", "--rm", "--name", w.name + "-key"}, limits...), w.image, "-key")...); again != key {
		w.Fatalf("the key %s, then %s", key, again)
	}
	tok := w.gateway.HostToken(key)
	cmd = exec.Command("docker", append(append([]string{"run", "--rm", "-i", "--name", w.name + "-enrol", "--network", "host"}, limits...), //nolint:gosec // the test's own arguments
		w.image, "-enrol", "-gateway", tok.Gateway, "-gateway-identity", tok.GatewayIdentity, "-trust-bundle-hash", tok.TrustBundleHash)...)
	cmd.Stdin = strings.NewReader(tok.Token + "\n")
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "enrolled as "+w.gateway.Host()) || strings.Contains(string(out), tok.Token) {
		w.Fatalf("the enrolment: %v: %s", err, out)
	}
}

// start runs the worker as setup does: with Docker's socket, on the machine's network, so that it reaches a gateway on
// loopback and sees the machine's addresses.
func (w *worker) start() {
	var st syscall.Stat_t
	if err := syscall.Stat(socket, &st); err != nil {
		w.Fatal(err)
	}
	w.docker("run", "-d", "--name", w.name+"-worker", "--label", hostLabel+"="+w.name, "--network", "host",
		"--group-add", strconv.FormatUint(uint64(st.Gid), 10), "--mount", "type=bind,src="+socket+",dst="+socket,
		"--mount", "type=volume,src="+w.name+"-state,dst="+stateDir,
		"--mount", "type=volume,src="+w.name+"-sockets,dst=/run/kelso-browser",
		"--read-only", "--tmpfs", "/tmp", "--cap-drop", "ALL", "--security-opt", "no-new-privileges",
		"--memory", "256m", "--pids-limit", "256", "--stop-timeout", "60",
		w.image, "-name", w.name, "-image", w.browser,
		"-socket-volume", w.name+"-sockets", "-memory", "1610612736", "-slots", "1")
}

// until waits for the gateway's state of a session.
func (w *worker) until(session string, want browserhost.State, d time.Duration) {
	w.Helper()
	for end := time.Now().Add(d); w.gateway.State(session) != want; time.Sleep(200 * time.Millisecond) {
		if time.Now().After(end) {
			w.Fatalf("the session is %s, not %s; the last hello: %v; containers:\n%s\nthe worker said:\n%s", w.gateway.State(session), want,
				w.gateway.Said(), w.docker("ps", "-a", "--filter", "label="+hostLabel+"="+w.name, "--format", "{{.Names}} {{.Status}}"), w.logs())
		}
	}
}

// hello makes the worker connect again and checks what it says of a profile.
func (w *worker) hello(profile string, want v1.Presence) {
	w.Helper()
	w.gateway.Restart()
	var got v1.Presence
	for end := time.Now().Add(time.Minute); time.Now().Before(end); time.Sleep(200 * time.Millisecond) {
		for _, s := range w.gateway.Said() {
			if s.GetProfileId() == profile {
				got = s.GetPresence()
			}
		}
		if got == want {
			return
		}
	}
	w.Errorf("the hello says %v, not %v", got, want)
}

// browsers counts the worker's browser containers.
func (w *worker) browsers() int {
	return len(strings.Fields(w.docker("ps", "-q", "--filter", "label="+hostLabel+"="+w.name, "--filter", "name=-browser$")))
}

func (w *worker) logs() string {
	out, _ := exec.Command("docker", "logs", "--tail", "40", w.name+"-worker").CombinedOutput()
	return string(out)
}

// clean removes what carries the worker's name, and nothing else.
func (w *worker) clean() {
	_ = exec.Command("docker", "rm", "-f", w.name+"-worker").Run()
	for _, kind := range []string{"container", "network", "volume"} {
		out, _ := exec.Command("docker", kind, "ls", "-q", "--filter", "label="+hostLabel+"="+w.name).Output()
		if ids := strings.Fields(string(out)); len(ids) > 0 {
			args := append([]string{kind, "rm"}, ids...)
			if kind == "container" {
				args = append([]string{"rm", "-f"}, ids...)
			}
			if out, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
				w.Logf("cleaning up: %v: %s", err, out)
			}
		}
	}
}

func (w *worker) docker(args ...string) string {
	w.Helper()
	out, err := exec.Command("docker", args...).Output()
	if err != nil {
		var said []byte
		if e := (*exec.ExitError)(nil); errors.As(err, &e) {
			said = e.Stderr
		}
		w.Fatalf("docker %s: %v: %s", args[0], err, said)
	}
	return strings.TrimSpace(string(out))
}

func env(name, otherwise string) string {
	if v := os.Getenv(name); v != "" {
		return v
	}
	return otherwise
}
