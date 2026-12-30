//go:build kelso_e2e

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/conformance/testkit/appclient"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// freePorts returns n different ports. All are held until the last is picked: picked one by one, two could be the same.
func freePorts(t *testing.T, n int) []int {
	t.Helper()
	ports := make([]int, n)
	for i := range ports {
		addr, release, err := testkit.ReserveAddr("127.0.0.1")
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		_, port, _ := net.SplitHostPort(addr)
		ports[i], _ = strconv.Atoi(port)
	}
	return ports
}

// syncWriter is a buffer run's goroutine writes and the test reads.
type syncWriter struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (w *syncWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.Write(p)
}

func (w *syncWriter) String() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.b.String()
}

// TestRun runs the command as a developer does: flags, an apps file whose jwks_file is relative to it, the info
// file; then stops it as Ctrl-C does and checks it removed its state.
func TestRun(t *testing.T) {
	dsn := os.Getenv(testkit.EnvPG)
	if dsn == "" {
		t.Fatalf("%s is required", testkit.EnvPG)
	}
	dir := t.TempDir()
	app, err := appclient.New("https://placeholder", redirectURI, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "jwks.json"), app.JWKS(), 0o600); err != nil {
		t.Fatal(err)
	}
	apps := `[{"name":"Example app (test)","redirect_uris":["` + redirectURI + `"],"jwks_file":"jwks.json",` +
		`"scopes":["ops:read"],"automation":"interactive"}]`
	if err := os.WriteFile(filepath.Join(dir, "apps.json"), []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	rules := "- id: dev-search\n  match: { op: { id: [github.search.issues] } }\n  outcome: allow\n"
	if err := os.WriteFile(filepath.Join(dir, "rules.yaml"), []byte(rules), 0o600); err != nil {
		t.Fatal(err)
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		t.Fatal(err)
	}
	ports := freePorts(t, 3)
	gw, fr, cp := ports[0], ports[1], ports[2]
	infoFile := filepath.Join(dir, "info.json")
	args := []string{"--database-url", dsn, "--root", abs, "--apps", filepath.Join(dir, "apps.json"), "--info-file", infoFile,
		"--gateway-port", strconv.Itoa(gw), "--fakes-port", strconv.Itoa(fr), "--control-port", strconv.Itoa(cp),
		"--connectors", "github", "--policy-rules", filepath.Join(dir, "rules.yaml")}
	if raceEnabled {
		args = append(args, "--race")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var stdout, stderr syncWriter
	done := make(chan error, 1)
	go func() { done <- run(ctx, args, &stdout, &stderr) }()

	deadline := time.Now().Add(8 * time.Minute)
	for {
		if _, err := os.Stat(infoFile); err == nil {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("run ended early: %v\n%s", err, stderr.String())
		default:
		}
		if time.Now().After(deadline) {
			t.Fatalf("no info file:\n%s", stderr.String())
		}
		time.Sleep(200 * time.Millisecond)
	}
	b, err := os.ReadFile(infoFile)
	if err != nil {
		t.Fatal(err)
	}
	var info stack.Info
	if err := json.Unmarshal(b, &info); err != nil {
		t.Fatal(err)
	}
	if info.Gateway != "https://localhost:"+strconv.Itoa(gw) || info.Control != "http://127.0.0.1:"+strconv.Itoa(cp) ||
		len(info.Connections) != 1 || info.Connections[0].Connector != "github" || len(info.Apps) != 1 ||
		!strings.HasPrefix(info.Apps[0].ClientID, "app_") {
		t.Fatalf("info %s", b)
	}
	if st, err := os.Stat(infoFile); err != nil || st.Mode().Perm() != 0o600 {
		t.Errorf("info file mode %v, %v", st.Mode(), err)
	}
	res, err := http.Get(info.Control + "/status")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status: %d", res.StatusCode)
	}
	state := filepath.Dir(info.CAFile)
	cancel() // as SIGINT does
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v\n%s", err, stderr.String())
		}
	case <-time.After(2 * time.Minute):
		t.Fatal("run didn't stop")
	}
	if _, err := os.Stat(state); !os.IsNotExist(err) {
		t.Errorf("the stack's state %s is still there: %v", state, err)
	}
	if !strings.Contains(stderr.String(), "policy: admin rules added, version 2 active") {
		t.Errorf("the rules file wasn't applied:\n%s", stderr.String())
	}
	if !strings.Contains(stdout.String(), info.Apps[0].ClientID) {
		t.Errorf("stdout lacks the info:\n%s", stdout.String())
	}
}
