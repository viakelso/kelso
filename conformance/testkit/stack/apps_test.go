package stack

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// TestRegisterAppConcurrently: apps registered at once each get their own inline JWKS file and their own entry in
// Apps (run under -race). The host command is a script that answers an app id derived from the JWKS file it was
// given, so an app registered with another app's keys gets the wrong id.
func TestRegisterAppConcurrently(t *testing.T) {
	dir := t.TempDir()
	gw := filepath.Join(dir, "kelso-gateway")
	// admin apps add --name N --jwks-file F ...: print "id app_<the kid in F>".
	script := "#!/bin/sh\nwhile [ $# -gt 0 ]; do\n  if [ \"$1\" = --jwks-file ]; then f=$2; fi\n  shift\ndone\n" +
		"printf 'id app_%s\\n' \"$(tr -dc 'a-z0-9' < \"$f\" | sed 's/^keyskid//')\"\n"
	if err := os.WriteFile(gw, []byte(script), 0o700); err != nil { //nolint:gosec // an executable test script
		t.Fatal(err)
	}
	s := &Stack{cfg: Config{Dir: dir, Bins: Bins{Gateway: gw}}, gwEnv: []string{"PATH=" + os.Getenv("PATH")}}
	const n = 16
	got := make([]RegisteredApp, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			ra, err := s.RegisterApp(t.Context(), AppSpec{Name: fmt.Sprintf("app%d", i),
				RedirectURIs: []string{"http://127.0.0.1/cb"}, Scopes: []string{"ops:read"}, Automation: "interactive",
				JWKS: fmt.Appendf(nil, `{"keys":[{"kid":"k%d"}]}`, i)})
			if err != nil {
				t.Error(err)
			}
			got[i] = ra
		})
	}
	wg.Wait()
	for i, ra := range got {
		if want := fmt.Sprintf("app_k%d", i); ra.ClientID != want {
			t.Errorf("app%d registered as %q, want %q (another app's keys)", i, ra.ClientID, want)
		}
	}
	if len(s.Apps) != n {
		t.Fatalf("%d apps recorded, want %d", len(s.Apps), n)
	}
}

// TestAppSpecSettings: every setting of an apps file entry reaches the host command as its flag, with the admin
// API's names and values (approval_max_age in seconds); unset ones are left to the command's defaults. The command,
// not the stack, checks them: a spec the registry would refuse is passed through as it is.
func TestAppSpecSettings(t *testing.T) {
	dir := t.TempDir()
	gw := filepath.Join(dir, "kelso-gateway")
	argsFile := filepath.Join(dir, "args")
	script := "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '" + argsFile + "'; done\nprintf 'id app_x\\n'\n"
	if err := os.WriteFile(gw, []byte(script), 0o700); err != nil { //nolint:gosec // an executable test script
		t.Fatal(err)
	}
	apps := `[{"name": "Board", "redirect_uris": ["https://localhost:4901/cb"], "jwks_url": "https://board.example/jwks.json",
	  "scopes": ["approvals:read", "approvals:decide", "approvals:read_all"], "grants": ["authorization_code", "refresh_token"],
	  "level": "standard", "automation": "interactive", "signed_approval_decisions": true, "approval_max_age": 120},
	 {"name": "", "redirect_uris": [], "scopes": [], "automation": ""}]`
	appsFile := filepath.Join(dir, "apps.json")
	if err := os.WriteFile(appsFile, []byte(apps), 0o600); err != nil {
		t.Fatal(err)
	}
	specs, err := ReadAppSpecs(appsFile)
	if err != nil {
		t.Fatal(err)
	}
	s := &Stack{cfg: Config{Dir: dir, Bins: Bins{Gateway: gw}}, gwEnv: []string{"PATH=" + os.Getenv("PATH")}}
	args := func() string {
		b, err := os.ReadFile(argsFile)
		if err != nil {
			t.Fatal(err)
		}
		_ = os.Remove(argsFile)
		return strings.ReplaceAll(strings.TrimSpace(string(b)), "\n", " ")
	}
	ra, err := s.RegisterApp(t.Context(), specs[0])
	if err != nil {
		t.Fatal(err)
	}
	want := "admin apps add --name Board --automation interactive --jwks-url https://board.example/jwks.json " +
		"--redirect-uri https://localhost:4901/cb --scope approvals:read --scope approvals:decide --scope approvals:read_all " +
		"--grant authorization_code --grant refresh_token --level standard --signed-approval-decisions --approval-max-age 120s"
	if got := args(); got != want {
		t.Fatalf("args\n%s\nwant\n%s", got, want)
	}
	if !ra.SignedApprovalDecisions || ra.ApprovalMaxAge != 120 {
		t.Fatalf("registered %+v", ra)
	}
	// An empty spec is the command's to refuse: the stack adds no check of its own.
	if _, err := s.RegisterApp(t.Context(), specs[1]); err != nil {
		t.Fatal(err)
	}
	if got := args(); got != "admin apps add --name  --automation" { // empty values
		t.Fatalf("empty spec args %q", got)
	}
}
