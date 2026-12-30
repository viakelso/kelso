package config

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"sync"
	"testing"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/dpop"
)

// TestUpkeepProcess is the process that TestKilledDuringUpkeep kills.
func TestUpkeepProcess(t *testing.T) {
	dir, url := os.Getenv("UPKEEP_DIR"), os.Getenv("UPKEEP_URL")
	if dir == "" {
		t.Skip("only as a child process")
	}
	requestMCP(t, dir, url, nil)
	time.Sleep(time.Minute)
}

func requestMCP(t *testing.T, dir, url string, lost func(error)) *kelso.Client {
	t.Helper()
	key, err := dpop.Generate()
	if err != nil {
		t.Fatal(err)
	}
	c, err := kelso.New(kelso.Config{BaseURL: url, Key: key, Tokens: Store{Dir: dir}.Tokens()})
	if err != nil {
		t.Fatal(err)
	}
	stop := c.KeepLogin(lost)
	resp, err := c.HTTPClient(kelso.ResourceMCP).Get(url + "/mcp") //nolint:gosec // G704: the test server of the parent process
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if lost != nil {
		stop()
	}
	return c
}

// A process that is killed while the gateway renews its login leaves a note on the disk. The next one doesn't send that
// token again, says that the login is lost, and goes on with the exchanged token.
func TestKilledDuringUpkeep(t *testing.T) {
	var mu sync.Mutex
	logins, arrived, done := 0, make(chan struct{}, 2), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/oauth2/token" {
			return
		}
		_ = r.ParseForm()
		if r.PostForm.Get("refresh_token") == "login-rt" {
			mu.Lock()
			logins++
			mu.Unlock()
			arrived <- struct{}{}
			<-done
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "mcp-at", "token_type": "DPoP", "expires_in": 600, "refresh_token": "mcp-rt"})
	}))
	defer srv.Close()
	defer close(done)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // G302: a directory
		t.Fatal(err)
	}
	store := Store{Dir: dir}.Tokens()
	edit := func(f func(*kelso.Tokens)) {
		t.Helper()
		if err := store.Update(t.Context(), func(tok *kelso.Tokens) (*kelso.Tokens, error) {
			if tok == nil {
				tok = &kelso.Tokens{}
			}
			f(tok)
			return tok, nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	edit(func(tok *kelso.Tokens) {
		tok.Refresh, tok.Exchanged = "login-rt", map[string]string{kelso.ResourceMCP: "mcp-rt"}
	})
	child := exec.Command(os.Args[0], "-test.run=^TestUpkeepProcess$") //nolint:gosec // G204: this test binary
	child.Env = append(os.Environ(), "UPKEEP_DIR="+dir, "UPKEEP_URL="+srv.URL)
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-arrived:
	case <-time.After(30 * time.Second):
		t.Error("the child sent no renewal")
	}
	_ = child.Process.Kill()
	_ = child.Wait()
	edit(func(tok *kelso.Tokens) {
		if tok.LoginRenewal == nil {
			t.Fatal("no note on the disk")
		}
		tok.LoginRenewal.Started = tok.LoginRenewal.Started.Add(-time.Minute) // a minute later
		delete(tok.Access, kelso.ResourceMCP)
	})
	told := make(chan error, 2)
	c := requestMCP(t, dir, srv.URL, func(err error) { told <- err })
	if len(told) != 1 || !errors.Is(<-told, kelso.ErrLoginLost) {
		t.Fatal("not told that the login is lost")
	}
	if _, err := c.HTTPClient(kelso.ResourceAPI).Get(srv.URL + "/v1/me"); !errors.Is(err, kelso.ErrLoginLost) { //nolint:bodyclose // it fails
		t.Fatalf("/v1: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if logins != 1 {
		t.Fatalf("the login's token was sent %d times", logins)
	}
}
