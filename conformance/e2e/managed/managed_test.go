package managed_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// Management must work with a real gateway and pool: a fake store binding cannot make the workspace active here.
func TestRealManagedWorkspaces(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end processes")
	}
	var log bytes.Buffer
	s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: filepath.Join(t.TempDir(), "s"),
		DatabaseURL: os.Getenv("KELSO_TEST_PG"), Bins: stack.Bins{Gateway: bins.Gateway, Broker: bins.Broker},
		Connectors: []string{"github"}, Log: &log})
	if err != nil {
		t.Fatalf("stack: %v", err)
	}
	t.Cleanup(s.Close)
	target, pool, err := s.ManagedTarget(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	history := func() string {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, s.Origin+"/.well-known/kelso", nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := target.HTTP.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var d struct {
			Features []string `json:"features"`
			History  string   `json:"history"`
		}
		if err := json.NewDecoder(res.Body).Decode(&d); err != nil {
			t.Fatal(err)
		}
		if res.StatusCode != http.StatusOK || d.History == "" || !slices.Equal(d.Features, []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"}) {
			t.Fatal("discovery does not name exactly the features served and a history")
		}
		return d.History
	}
	before := history()

	findings, err := managed.Management(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	findings, err = managed.Assertions(t.Context(), target)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}
	findings, err = managed.Restart(t.Context(), target, func() error {
		if err := s.RestartGateway(); err != nil {
			return err
		}
		pool.Run.Stop(15 * time.Second)
		return pool.StartRun()
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range findings {
		t.Error(f)
	}

	if history() != before {
		t.Fatal("a restart changed the database history")
	}
	stores, err := os.ReadDir(filepath.Join(pool.Dir, "stores"))
	if err != nil || len(stores) < 2 {
		t.Fatalf("the pool did not enrol both workspaces: %v", err)
	}

	if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
		t.Fatal("a gateway or pool process raced or leaked a canary")
	}
}
