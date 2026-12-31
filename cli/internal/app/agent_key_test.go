package app

import (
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
