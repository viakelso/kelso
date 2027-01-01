package e2e

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/stack"
)

// Real pool and gateway processes exercise the entire deletion, including receipt retransmission after either stops.
func TestWorkspaceDeletionEndsItsIndependentGitHubToken(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end processes")
	}
	for _, tc := range []struct {
		name, window             string
		fault                    *fakes.Fault
		restart                  bool
		ended, notEnded, unknown int
	}{
		{name: "ended", window: "none", ended: 1},
		{name: "refused", window: "none", fault: &fakes.Fault{Status: http.StatusForbidden}, notEnded: 1},
		{name: "lost answer", window: "none", fault: &fakes.Fault{LoseAnswer: true}, unknown: 1},
		{name: "time over", window: "5s", fault: &fakes.Fault{Delay: 10 * time.Second}, unknown: 1},
		{name: "gateway and broker stopped", window: "1h", fault: &fakes.Fault{LoseAnswer: true}, restart: true, unknown: 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var log bytes.Buffer
			dir, err := os.MkdirTemp("", "ke") // Store command sockets need a short path even in named subtests.
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = os.RemoveAll(dir) })
			s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: filepath.Join(dir, "s"), DatabaseURL: os.Getenv("KELSO_TEST_PG"), Bins: stack.Bins{Gateway: bins.gateway, Broker: bins.broker}, Connectors: []string{"github"}, Log: &log})
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(s.Close)
			target, pool, err := s.ManagedTarget(t.Context())
			if err != nil {
				t.Fatal(err)
			}
			pool.Run.Stop(15 * time.Second)
			path := filepath.Join(pool.Dir, "broker.json")
			b, err := os.ReadFile(path)
			if err != nil {
				t.Fatal(err)
			}
			var cfg map[string]any
			if err = json.Unmarshal(b, &cfg); err != nil {
				t.Fatal(err)
			}
			cfg["service_ending_for"] = tc.window
			b, err = json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err = os.WriteFile(path, b, 0600); err != nil {
				t.Fatal(err)
			}
			if err = pool.StartRun(); err != nil {
				t.Fatal(err)
			}
			client := fakes.GitHubClient
			client.NoExpiry = true
			s.Fakes.OAuth.Register(client)
			for _, cmd := range [][]string{
				{"pool", "oauth-app", "set", "github", "--client-id", client.ID},
				{"pool", "oauth-app", "allow", "github", "--client-id", client.ID, "--managing-app", target.App.ClientID},
			} {
				stdin := ""
				if cmd[2] == "set" {
					stdin = client.Secret
				}
				if _, err = pool.Cmd(t.Context(), stdin, cmd...); err != nil {
					t.Fatal(err)
				}
			}
			connect := func(workspace string) error {
				h := pool.Store(workspace)
				out, err := h.Cmd(t.Context(), "", "connection", "add", "--connector", "github", "--label", "independent", "--preset", "approve-writes")
				if err != nil {
					return err
				}
				var record struct {
					ID string `json:"id"`
				}
				if err = json.Unmarshal([]byte(out), &record); err != nil {
					return err
				}
				out, err = h.Cmd(t.Context(), "", "oauth", "start", "--connection", record.ID)
				if err != nil {
					return err
				}
				var begun struct {
					URL string `json:"authorize_url"`
				}
				if err = json.Unmarshal([]byte(out), &begun); err != nil {
					return err
				}
				req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, begun.URL, nil)
				if err != nil {
					return err
				}
				res, err := target.HTTP.Do(req)
				if err != nil {
					return err
				}
				_ = res.Body.Close()
				if res.StatusCode != http.StatusFound && res.StatusCode != http.StatusSeeOther {
					return fmt.Errorf("authorization status %d", res.StatusCode)
				}
				callback := res.Header.Get("Location")
				if !strings.HasPrefix(callback, s.Origin+"/oauth/callback?") {
					return fmt.Errorf("authorization returned an unexpected callback")
				}
				// Local changes are reported asynchronously; the callback is routed only after the record arrives.
				err = stack.WaitFor("the broker record", 30*time.Second, func() (bool, error) {
					req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, callback, nil)
					if err != nil {
						return false, err
					}
					res, err := target.HTTP.Do(req)
					if err != nil {
						return false, err
					}
					_ = res.Body.Close()
					return res.StatusCode == http.StatusSeeOther && strings.Contains(res.Header.Get("Location"), "result=connected"), nil
				})
				if err != nil {
					return err
				}
				if tc.fault != nil {
					fault := *tc.fault
					fault.Path = "/token"
					s.Fakes.Inject(fakes.HostGitHubAPI, fault)
				}
				return nil
			}
			interrupted := func() error {
				if !tc.restart {
					return nil
				}
				if err := stack.WaitFor("the first ending request", time.Minute, func() (bool, error) {
					for _, r := range s.Fakes.Requests(fakes.HostGitHubAPI) {
						if r.Method == http.MethodDelete {
							return true, nil
						}
					}
					return false, nil
				}); err != nil {
					return err
				}
				pool.Run.Stop(15 * time.Second)
				if err := s.RestartGateway(); err != nil {
					return err
				}
				return pool.StartRun()
			}
			findings, err := managed.Deletion(t.Context(), target, connect, interrupted, tc.ended, tc.notEnded, tc.unknown)
			if err != nil {
				t.Fatal(err)
			}
			for _, f := range findings {
				t.Error(f)
			}
			if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
				t.Fatal("gateway or broker raced or leaked a canary")
			}
		})
	}
}
