package app

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/conformance/testkit/canary"
	kelso "viakelso.com/kelso/sdk/go"
)

// Pairing has no personal CLI login to give away, and keeps its key and pending code across an interrupted wait.
func TestAgentPairingResumesWithoutAPersonalLogin(t *testing.T) {
	h := newHarness(t)
	h.g.AgentAccess = &gen.AccessEnd{}
	dir := filepath.Join(t.TempDir(), "agent with spaces")
	args := []string{"agent", "pair", "triage", "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint(), "--no-prompts", "--tls-binding-only"}
	h.sleep = func(context.Context, time.Duration) error { return context.Canceled }
	first := h.run(args...)
	if first.code == 0 {
		t.Fatal("interrupted pairing succeeded")
	}
	// The address is alone on its line, so it can be copied or clicked without a full stop.
	if !regexp.MustCompile(`(?m)^ *` + regexp.QuoteMeta(h.g.URL()) + `/\S*[^.\s]$`).MatchString(first.err) {
		t.Fatalf("the pairing address is not alone on its line:\n%s", first.err)
	}
	target := config.Store{Dir: dir}
	pending, err := target.LoadPairing()
	if err != nil || pending == nil {
		t.Fatalf("pending pairing was lost: %v; exit %d: %s", err, first.code, first.err)
	}
	key, err := (config.FileKeystore{S: target}).Load()
	if err != nil {
		t.Fatal(err)
	}
	if key.Thumbprint() != pending.JKT {
		t.Fatal("pending request uses another key")
	}
	h.sleep = nil
	if r := h.run(args...); r.code != 0 {
		t.Fatalf("resuming pairing failed: %d %s", r.code, r.err)
	} else {
		canary.AssertAbsent(t, "pairing output", []byte(r.out+r.err))
	}
	after, err := (config.FileKeystore{S: target}).Load()
	if err != nil || after.Thumbprint() != key.Thumbprint() {
		t.Fatal("resuming replaced the local key")
	}
	if p, err := target.LoadPairing(); err != nil || p != nil {
		t.Fatal("completed pairing kept its device code")
	}
	if _, err := target.Tokens().Load(t.Context()); err != nil {
		t.Fatal("agent login was not stored")
	}
	if _, err := (config.Store{Dir: h.dir}).Tokens().Load(t.Context()); !errors.Is(err, kelso.ErrSignedOut) {
		t.Fatal("pairing created a personal CLI login")
	}
	if len(h.g.DeviceScopes) != 1 {
		t.Fatal("resuming started another pairing instead of using the saved request")
	}
	before, _ := target.Tokens().Load(t.Context())
	if r := h.run(args...); r.code == 0 || !strings.Contains(r.err, "already holds a login") {
		t.Fatal("pairing overwrote a working login")
	}
	afterTokens, _ := target.Tokens().Load(t.Context())
	if before.Refresh != afterTokens.Refresh {
		t.Fatal("an existing login was changed")
	}
}

// The page gives the command for a machine where nobody has signed in, also for a gateway whose certificate no CA there vouches for.
func TestAgentPairWithoutASignIn(t *testing.T) {
	for name, private := range map[string]bool{"a trusted certificate": false, "a private certificate": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.g.AgentAccess = &gen.AccessEnd{}
			home, paths := h.withoutASignIn()
			dir := filepath.Join(home, "agent")
			pair := func(out string, more ...string) result {
				return h.run(append([]string{"agent", "pair", "triage", "--out", out, "--gateway", h.g.URL(), "--no-prompts"}, more...)...)
			}
			identity := []string{"--gateway-identity", h.g.Fingerprint()}
			if private {
				h.client = &http.Client{}
				if r := pair(filepath.Join(home, "unsaid"), identity...); r.code == 0 {
					t.Fatal("paired over a certificate that nobody vouches for")
				}
				identity = append(identity, "--tls-binding-only")
			}
			if r := pair(filepath.Join(home, "bare")); r.code != 2 || !strings.Contains(r.err, "--gateway-identity") {
				t.Fatalf("without an identity: %d %s", r.code, r.err)
			}
			if r := pair(filepath.Join(paths.UserDir, "x"), identity...); r.code != 2 {
				t.Fatalf("inside the user's config: %d %s", r.code, r.err)
			}
			if r := pair(dir, identity...); r.code != 0 {
				t.Fatalf("pair: %d %s", r.code, r.err)
			}
			cfg, err := config.Store{Dir: dir}.Load()
			if err != nil || cfg.GatewayIdentity != h.g.Fingerprint() || cfg.TLSBindingOnly != private {
				t.Fatalf("%+v %v", cfg, err)
			}
			if r := h.runAgent(agentRun{env: map[string]string{"KELSO_CONFIG_DIR": dir}}, "whoami"); r.code != 0 {
				t.Fatalf("whoami: %d %s", r.code, r.err)
			}
			if _, err := os.Stat(paths.Config); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("pairing made a profile: %v", err)
			}
			// Other problems with the configuration still stop it.
			if err := os.MkdirAll(paths.UserDir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(paths.Config, []byte("nonsense ["), 0o600); err != nil {
				t.Fatal(err)
			}
			if r := pair(filepath.Join(home, "broken"), identity...); r.code == 0 {
				t.Fatal("paired beside a configuration that can't be read")
			}
		})
	}
}

// A lost session read after collection must resume the saved login, rather than asking for a second agent.
func TestAgentPairingFinishesAfterTheTokenWasSaved(t *testing.T) {
	h := newHarness(t)
	h.g.AgentAccess = &gen.AccessEnd{}
	h.g.MeUnavailable.Store(true)
	dir := filepath.Join(t.TempDir(), "agent")
	args := []string{"agent", "pair", "triage", "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint(), "--no-prompts", "--tls-binding-only"}
	if r := h.run(args...); r.code == 0 {
		t.Fatal("the unavailable session read succeeded")
	}
	target := config.Store{Dir: dir}
	before, err := target.Tokens().Load(t.Context())
	if err != nil {
		t.Fatal("the collected login was lost")
	}
	if p, err := target.LoadPairing(); err != nil || p == nil {
		t.Fatal("the completion was not left resumable")
	}
	h.g.MeUnavailable.Store(false)
	if r := h.run(args...); r.code != 0 {
		t.Fatalf("finishing the saved pairing failed: %d %s", r.code, r.err)
	}
	after, err := target.Tokens().Load(t.Context())
	if err != nil || before.Refresh != after.Refresh {
		t.Fatal("completion replaced the collected login")
	}
	if p, err := target.LoadPairing(); err != nil || p != nil {
		t.Fatal("completed pairing kept its pending code")
	}
	if len(h.g.DeviceScopes) != 1 {
		t.Fatal("completion started another pairing")
	}
	if _, err := (config.Store{Dir: h.dir}).Tokens().Load(t.Context()); !errors.Is(err, kelso.ErrSignedOut) {
		t.Fatal("completion created a personal CLI login")
	}
}

// A closed pending request must not trap its key and directory under the old name; an open request stays protected.
func TestAgentPairingCanReplaceOnlyAClosedPendingRequest(t *testing.T) {
	for _, state := range []string{"expired", "invalid grant", "open"} {
		t.Run(state, func(t *testing.T) {
			h := newHarness(t)
			clock := h.fakeClock()
			h.g.Now = clock.Now
			h.g.Checker.Now = clock.Now
			h.g.AgentAccess = &gen.AccessEnd{}
			dir := filepath.Join(t.TempDir(), "agent")
			args := []string{"agent", "pair", "triage", "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint(), "--no-prompts", "--tls-binding-only"}
			h.sleep = func(context.Context, time.Duration) error { return context.Canceled }
			if r := h.run(args...); r.code == 0 {
				t.Fatal("interrupted pairing succeeded")
			}
			target := config.Store{Dir: dir}
			pending, err := target.LoadPairing()
			if err != nil || pending == nil {
				t.Fatal("the interrupted request was lost")
			}
			originalKey := pending.JKT
			h.sleep = nil
			switch state {
			case "expired":
				if err := clock.Sleep(t.Context(), 11*time.Minute); err != nil {
					t.Fatal(err)
				}
			case "invalid grant":
				pending.Authorization.DeviceCode = "dc-no-longer-open"
				if err := target.SavePairing(pending); err != nil {
					t.Fatal(err)
				}
				if r := h.run(args...); r.code == 0 || !strings.Contains(r.err, "invalid_grant") {
					t.Fatal("the refused grant did not end")
				}
				if p, err := target.LoadPairing(); err != nil || p != nil {
					t.Fatal("an unfinishable pairing kept its pending file")
				}
			}
			args[2] = "another-name"
			r := h.run(args...)
			if state == "open" {
				if r.code == 0 || !strings.Contains(r.err, "another pending pairing") {
					t.Fatal("an open request was replaced")
				}
				p, err := target.LoadPairing()
				if err != nil || p == nil || p.Name != "triage" || p.JKT != originalKey || len(h.g.DeviceScopes) != 1 {
					t.Fatal("the open request or its key changed")
				}
				return
			}
			if r.code != 0 {
				t.Fatalf("another name could not use the closed request's directory: %d %s", r.code, r.err)
			}
			key, err := (config.FileKeystore{S: target}).Load()
			if err != nil || key.Thumbprint() != originalKey || len(h.g.DeviceScopes) != 2 {
				t.Fatal("a new request did not keep the original local key")
			}
			if p, err := target.LoadPairing(); err != nil || p != nil {
				t.Fatal("the completed replacement kept its pending file")
			}
		})
	}
}
