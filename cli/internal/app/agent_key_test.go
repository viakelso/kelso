package app

import (
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

const resetAgent = "agt_eeeeeeeeeeeeeeeeeeeeeeeeee"

// The machine of an agent that was reset gets a login that works, in a new directory and in the agent's old one; the code comes from
// standard input and is in no output.
func TestAgentKey(t *testing.T) {
	for name, oldDir := range map[string]bool{"a new directory": false, "the agent's own": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.g.RequireNonce = true
			h.g.Policy.Agents = []gen.Agent{{Id: resetAgent, Name: "triage"}}
			dir := filepath.Join(t.TempDir(), "agent")
			args := []string{"agent", "key", resetAgent, "--out", dir}
			if oldDir {
				if r := h.run("agent", "import", loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/v1": "kelso_rt_old"}), "--out", dir); r.code != 0 {
					t.Fatalf("import: %d %s", r.code, r.err)
				}
			} else {
				args = append(args, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint())
			}
			h.g.Policy.KeyCode, h.g.Policy.KeyLogins = "BCDF-GHJK", 2
			r := h.runIn("BCDF-GHJK\n", args...)
			if r.code != 0 || strings.Contains(r.out+r.err, "BCDF") || !strings.Contains(r.err, "had 2 logins") {
				t.Fatalf("key: %d %s\n%s", r.code, r.err, r.out)
			}
			key, err := config.FileKeystore{S: config.Store{Dir: dir}}.Load()
			if err != nil || key.Thumbprint() != h.g.Policy.Agents[0].Jkt {
				t.Fatalf("the kept key: %v", err)
			}
			if r := h.runAgent(agentRun{env: map[string]string{"KELSO_CONFIG_DIR": dir}}, "whoami"); r.code != 0 {
				t.Fatalf("whoami: %d %s", r.code, r.err)
			}
		})
	}
}

// The agent's machine often has no kelso sign-in of its own, also for a gateway whose certificate no CA there vouches for.
func TestAgentKeyWithoutASignIn(t *testing.T) {
	for name, private := range map[string]bool{"a trusted certificate": false, "a private certificate": true} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.g.Policy.Agents = []gen.Agent{{Id: resetAgent, Name: "triage"}}
			h.g.Policy.KeyCode, h.g.Policy.KeyLogins = "BCDF-GHJK", 1
			home, paths := h.withoutASignIn()
			dir := filepath.Join(home, "agent")
			args := []string{"agent", "key", resetAgent, "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint()}
			if private {
				h.client = &http.Client{}
				if r := h.runIn("BCDF-GHJK\n", args...); r.code == 0 {
					t.Fatal("sent the code over a certificate that nobody vouches for")
				}
				if r := h.runIn("BCDF-GHJK\n", "agent", "key", resetAgent, "--out", dir, "--gateway", h.g.URL(), "--tls-binding-only"); r.code != 2 {
					t.Fatalf("the flag without an identity: %d %s", r.code, r.err)
				}
				args = append(args, "--tls-binding-only")
			}
			if r := h.runIn("BCDF-GHJK\n", args...); r.code != 0 {
				t.Fatalf("key: %d %s", r.code, r.err)
			}
			cfg, err := config.Store{Dir: dir}.Load()
			if err != nil || cfg.GatewayIdentity != h.g.Fingerprint() || cfg.TLSBindingOnly != private {
				t.Fatalf("%+v %v", cfg, err)
			}
			if r := h.runAgent(agentRun{env: map[string]string{"KELSO_CONFIG_DIR": dir}}, "whoami"); r.code != 0 {
				t.Fatalf("whoami: %d %s", r.code, r.err)
			}
			if _, err := os.Stat(paths.Config); !errors.Is(err, os.ErrNotExist) {
				t.Fatalf("the command made a profile: %v", err)
			}
		})
	}
}

// A refusal leaves a login that is in the directory as it was: the code is wrong, or that login works, so it isn't that of an agent
// that was reset. And the code goes to no gateway that nobody named the identity of.
func TestAgentKeyRefusals(t *testing.T) {
	h := newHarness(t)
	h.g.Policy.Agents = []gen.Agent{{Id: resetAgent, Name: "triage"}}
	dir := filepath.Join(t.TempDir(), "agent")
	named := []string{"--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint()}
	run := func(code string, more ...string) result {
		return h.runIn(code+"\n", append([]string{"agent", "key", resetAgent, "--out", dir}, more...)...)
	}
	asked := func() bool { return h.g.Policy.KeyCode == "" }
	h.g.Policy.KeyCode = "BCDF-GHJK"
	if r := run("BCDF-GHJK", "--gateway", h.g.URL()); r.code != 2 || !strings.Contains(r.err, "--gateway-identity") || asked() {
		t.Errorf("without an identity: %d %s", r.code, r.err)
	}
	if r := run("BCDF-GHJK", "--gateway", h.g.URL(), "--gateway-identity", "kelso-gw:"+strings.Repeat("a", 52)); r.code == 0 || asked() {
		t.Errorf("another identity: %d %s", r.code, r.err)
	}
	if r := run("BCDF-GHJK", named...); r.code != 0 {
		t.Fatalf("key: %d %s", r.code, r.err)
	}
	st := config.Store{Dir: dir}
	before, err := st.Tokens().Load(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	h.g.Policy.KeyCode = "LMNP-QRST"
	if r := run("LMNP-QRST"); r.code == 0 || !strings.Contains(r.err, "still works") || asked() {
		t.Errorf("over a login that works: %d %s", r.code, r.err)
	}
	h.g.RevokeAll()
	h.g.ExpireAccess()
	if r := run("WRNG-WRNG"); r.code == 0 {
		t.Errorf("a wrong code: %d %s", r.code, r.err)
	}
	after, err := st.Tokens().Load(t.Context())
	key, kerr := config.FileKeystore{S: st}.Load()
	if err != nil || kerr != nil || after.Session != before.Session || key.Thumbprint() != h.g.Policy.Agents[0].Jkt {
		t.Errorf("the login changed: %v %v", err, kerr)
	}
	if r := run("LMNP-QRST"); r.code != 0 || !asked() {
		t.Errorf("the right code: %d %s", r.code, r.err)
	}
}

// Two commands that put a login into one directory at once: the second is refused before its code is used, and the directory holds the
// key and the tokens of the first.
func TestTwoAgentKeysForOneDirectory(t *testing.T) {
	const other = "agt_ffffffffffffffffffffffffff"
	h := newHarness(t)
	h.g.Policy.Agents = []gen.Agent{{Id: resetAgent, Name: "triage"}, {Id: other, Name: "review"}}
	h.g.Policy.KeyCodes = map[string]string{resetAgent: "BCDF-GHJK", other: "LMNP-QRST"}
	dir := filepath.Join(t.TempDir(), "agent")
	key := func(agent, code string) result {
		return h.runIn(code+"\n", "agent", "key", agent, "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint())
	}
	first := true
	var second, imported result
	h.g.Policy.KeyAsked = func() {
		if first { // its command holds the directory while the gateway looks at the code
			first = false
			second = key(other, "LMNP-QRST")
			imported = h.run("agent", "import", loginFileFor(t, h, h.g.Fingerprint(), map[string]string{"/v1": "kelso_rt_other"}), "--out", dir)
		}
	}
	if r := key(resetAgent, "BCDF-GHJK"); r.code != 0 {
		t.Fatalf("the first: %d %s", r.code, r.err)
	}
	for what, r := range map[string]result{"the second": second, "an import": imported} {
		if r.code == 0 || !strings.Contains(r.err, "another command") {
			t.Errorf("%s: %d %s", what, r.code, r.err)
		}
	}
	if h.g.Policy.KeyCodes[other] == "" {
		t.Error("the second used its code up")
	}
	if r := h.runAgent(agentRun{env: map[string]string{"KELSO_CONFIG_DIR": dir}}, "whoami"); r.code != 0 {
		t.Errorf("whoami: %d %s", r.code, r.err)
	}
}

// When the answer to the code is lost, the person hears that the code may be used and where another one comes from.
func TestAgentKeyWithoutAnAnswer(t *testing.T) {
	h := newHarness(t)
	h.g.Policy.Agents = []gen.Agent{{Id: resetAgent, Name: "triage"}}
	h.g.Policy.KeyCode, h.g.Policy.KeyLost = "BCDF-GHJK", true
	dir := filepath.Join(t.TempDir(), "agent")
	r := h.runIn("BCDF-GHJK\n", "agent", "key", resetAgent, "--out", dir, "--gateway", h.g.URL(), "--gateway-identity", h.g.Fingerprint())
	if r.code == 0 || !strings.Contains(r.err, "may have accepted") || !strings.Contains(r.err, "New key") || strings.Contains(r.err, "BCDF") {
		t.Fatalf("%d %s", r.code, r.err)
	}
}
