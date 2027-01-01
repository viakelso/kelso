package managed_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/fakes"
	"viakelso.com/kelso/conformance/managed"
	"viakelso.com/kelso/conformance/testkit/stack"
	"viakelso.com/kelso/conformance/testkit/team"
)

// Real pool and gateway processes exercise the entire deletion, including receipt retransmission after either stops.
func TestWorkspaceDeletionEndsItsIndependentGitHubToken(t *testing.T) {
	if testing.Short() {
		t.Skip("end-to-end processes")
	}
	t.Run("confirmed and interrupted", func(t *testing.T) {
		began := time.Now()
		var log bytes.Buffer
		dir, err := os.MkdirTemp("", "ke") // Store command sockets need a short path even in named subtests.
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.RemoveAll(dir) })
		s, err := stack.Start(t.Context(), stack.Config{Root: repoRoot, Dir: filepath.Join(dir, "s"), DatabaseURL: os.Getenv("KELSO_TEST_PG"), Bins: stack.Bins{Gateway: bins.Gateway, Broker: bins.Broker}, Connectors: []string{"github"}, Log: &log})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(s.Close)
		target, pool, err := s.ManagedTarget(t.Context())
		if err != nil {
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
		held := s.Fakes.GitHub.Script.Hold(func(r *http.Request) bool {
			return r.Method == http.MethodDelete && strings.HasSuffix(r.URL.Path, "/token")
		})
		t.Cleanup(held.Release)
		t.Logf("stack ready after %s", time.Since(began))
		connectOne := func(workspace, account string) error {
			h := pool.Store(workspace)
			out, err := h.Cmd(t.Context(), "", "connection", "add", "--connector", "github", "--label", account, "--preset", "approve-writes")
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
			authorization, err := url.Parse(begun.URL)
			if err != nil {
				return err
			}
			query := authorization.Query()
			query.Set("login_hint", account)
			authorization.RawQuery = query.Encode()
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, authorization.String(), nil)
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
			// Wait for the local record's report, rather than spending anonymous callback attempts while it travels.
			ready := team.New(t, s.DB)
			until := time.NewTimer(10 * time.Second)
			defer until.Stop()
			tick := time.NewTicker(100 * time.Millisecond)
			defer tick.Stop()
			for ready.Count(`SELECT count(*) FROM connections c JOIN brokers b ON b.workspace_id=c.workspace_id AND b.id=c.broker_id WHERE c.workspace_id=$1 AND c.id=$2 AND c.status<>'removed' AND b.status='active' AND octet_length(c.record)>0 AND sha256(c.record)=c.record_digest`, workspace, record.ID) != 1 {
				select {
				case <-tick.C:
				case <-until.C:
					return fmt.Errorf("local connection report did not reach the gateway")
				case <-t.Context().Done():
					return t.Context().Err()
				}
			}
			request, err := http.NewRequestWithContext(t.Context(), http.MethodGet, callback, nil)
			if err != nil {
				return err
			}
			response, err := target.HTTP.Do(request)
			if err != nil {
				return err
			}
			_ = response.Body.Close()
			location, err := url.Parse(response.Header.Get("Location"))
			if err != nil || response.StatusCode != http.StatusSeeOther {
				return fmt.Errorf("public callback status %d", response.StatusCode)
			}
			if location.Query().Get("result") != "connected" {
				return fmt.Errorf("public callback refused: %s", location.Query().Get("reason"))
			}

			return nil
		}
		connect := func(workspace string) error {
			// Pool unit tests cover refusal and timeout variants; one whole deletion keeps a confirmed
			// token and an uncertain one across both processes stopping, without repeating stack setup.
			// Different accounts preserve the broker's unique account pin.
			for _, account := range []string{fakes.GitHubLogin, fakes.GitHubOtherLogin} {
				if err := connectOne(workspace, account); err != nil {
					return err
				}
			}

			exchanges := 0
			for _, request := range s.Fakes.Requests(fakes.HostOAuth) {
				if request.Method == http.MethodPost && request.Path == fakes.OAuthTokenPath {
					exchanges++
				}
			}
			if exchanges != 2 {
				return fmt.Errorf("want two real token exchanges, got %d", exchanges)
			}
			t.Logf("two tokens exchanged after %s", time.Since(began))
			s.Fakes.Inject(fakes.HostGitHubAPI, fakes.Fault{Path: "/token", LoseAnswer: true})
			return nil
		}
		interrupted := func() error {
			// Stop while the fake holds an ending request, rather than racing a completed deletion.
			select {
			case <-held.Held():
				t.Logf("ending request held after %s", time.Since(began))
			case <-time.After(time.Minute):
				return fmt.Errorf("no ending request reached the fake")
			case <-t.Context().Done():
				return t.Context().Err()
			}
			pool.Run.Stop(15 * time.Second)
			if err := s.RestartGatewayOnly(); err != nil {
				return err
			}
			held.Release()
			t.Logf("gateway restarted after %s", time.Since(began))
			return pool.StartRun()
		}
		findings, err := managed.Deletion(t.Context(), target, connect, interrupted, 1, 0, 1)
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("permanent record checked after %s", time.Since(began))
		for _, f := range findings {
			t.Error(f)
		}
		if s.Gateway.Raced() || pool.Run.Raced() || s.Gateway.Leaked() || pool.Run.Leaked() {
			t.Fatal("gateway or broker raced or leaked a canary")
		}
	})
}
