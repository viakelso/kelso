package apps

import (
	"context"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"viakelso.com/kelso/conformance/testkit/stack"
)

// CLI is the owner's kelso CLI, signed in with the device flow (05 Device login): what the response to a
// compromised gateway runs (kelso audit reconcile).
type CLI struct {
	env []string
}

// reDeviceCode is what kelso login prints for the device flow: the code and the page to confirm it on.
var reDeviceCode = regexp.MustCompile(`confirm code (\S+) at`)

// CLI signs a kelso CLI in as the owner: kelso login prints a code, the owner confirms it in the browser with a
// passkey step-up.
func (e *Env) CLI(t *testing.T) *CLI {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := &CLI{env: append(e.S.Admin.Env(dir), "KELSO_CONFIG_DIR="+filepath.Join(dir, "config"), "KELSO_KEYSTORE=file")}
	p, err := e.S.Admin.Start("kelso login", c.env, bins.CLI, "login", "--gateway", e.S.Origin, "--gateway-identity", e.S.GID,
		"--no-browser")
	if err != nil {
		t.Fatal(err)
	}
	code, err := p.WaitOutput(reDeviceCode, 30*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	e.passkey.Lock()
	_, err = e.S.Owner.Must(http.StatusOK, stack.Request{Method: "POST", Route: "/v1/device-authorizations/{user_code}/decision",
		Params: map[string]string{"user_code": code}, StepUp: true,
		Body: map[string]any{"verdict": "approve", "device_name": "app test laptop"}})
	e.passkey.Unlock()
	if err != nil {
		t.Fatalf("confirm the CLI's device code: %v", err)
	}
	select {
	case <-p.Done:
	case <-time.After(time.Minute):
		t.Fatalf("kelso login didn't finish:\n%s", stack.Tail(p.Out.String(), 2000))
	}
	if p.Err != nil {
		t.Fatalf("kelso login: %v\n%s", p.Err, stack.Tail(p.Out.String(), 2000))
	}
	return c
}

// Run runs a kelso command to completion.
func (c *CLI) Run(ctx context.Context, args ...string) stack.Result {
	return stack.Run(ctx, c.env, "", bins.CLI, args...)
}
