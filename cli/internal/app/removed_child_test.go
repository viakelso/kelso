package app

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func init() { cliOnly["folder confirm"] = true }

// servedTools are the tools `kelso mcp` serves here, and its instructions.
func servedTools(t *testing.T, p *profiles, args ...string) ([]string, string) {
	t.Helper()
	cs, stop := runMCPProfiles(t, p, args...)
	tools, err := cs.ListTools(t.Context(), nil)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, tl := range tools.Tools {
		names = append(names, tl.Name)
	}
	slices.Sort(names)
	ins := cs.InitializeResult().Instructions
	if code := stop(); code != 0 {
		t.Fatalf("exit %d", code)
	}
	return names, ins
}

// A child limits what agents get in a folder. When it is removed, the login that is left must not take its place, for
// `kelso mcp` or for a command, until a person confirms the folder's entry: also where the entry named only the child, so
// that default_profile would apply without it.
func TestARemovedChildLeavesNoWiderProfile(t *testing.T) {
	for name, allowed := range map[string]string{
		"beside its parent": `["default", "acme-ro"]`,
		"alone":             `["acme-ro"]`,
	} {
		t.Run(name, func(t *testing.T) {
			p := newProfiles(t)
			p.childSetup()
			p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
			p.config("default_profile = \"default\"\n" + strings.ReplaceAll(childConfig, "%GW%", p.g.URL()) +
				"\n[[folder]]\npath = \"~/work/acme\"\nprofiles = " + allowed + "\nnote = \"ACME.\"\n")
			p.g.MCP = perProfileServer()
			p.cwd = p.mkdir("work/acme")
			if got, _ := servedTools(t, p); !slices.Contains(got, "acme-ro_only") || slices.Contains(got, "default_only") {
				t.Fatalf("with the child: %v", got)
			}

			r := p.ok(p.term("acme-ro\n", "profile", "remove", "acme-ro"))
			confirm := "kelso folder confirm ~/work/acme"
			if name == "alone" {
				confirm += " --profile '<name>'" // without it the command would only ask for one
			}
			if !strings.Contains(r.err, "`"+confirm+"`") {
				t.Errorf("the removal doesn't say what the folder waits for: %s", r.err)
			}
			before := len(p.g.Requests())
			if got, ins := servedTools(t, p); !slices.Equal(got, []string{"kelso_session_info"}) ||
				!strings.Contains(ins, "acme-ro was removed") || !strings.Contains(ins, "`"+confirm+"`") {
				t.Errorf("served %v: %s", got, ins)
			}
			r = p.fails(p.run("whoami"), "profile_not_allowed", 2)
			if !strings.Contains(r.err, "acme-ro was removed") {
				t.Errorf("%s", r.err)
			}
			// Named, the removed child gets the same answer, and the profiles that are left aren't offered in its place.
			r = p.fails(p.run("whoami", "--profile", "acme-ro"), "profile_not_allowed", 2)
			if !strings.Contains(r.err, "acme-ro was removed") || r.errJSON(t)["choices"] != nil {
				t.Errorf("%s", r.err)
			}
			if n := len(p.g.Requests()); n != before {
				t.Errorf("%d requests to the gateway", n-before)
			}
			// Only a person confirms; init asks for a terminal too, and the folder takes no second entry.
			p.fails(p.run("folder", "add", ".", "--profile", "default"), "config", 2)
			p.fails(p.run("folder", "confirm"), "terminal_required", 4)
			p.fails(p.run("init", "--profile", "default", "--no-test"), "terminal_required", 4)
			// The error follows the prompt on its line.
			if r := p.term("n\n", "folder", "confirm", "--profile", "default"); r.code != 4 || !strings.Contains(r.err, `"code":"cancelled"`) {
				t.Errorf("declined: exit %d: %s", r.code, r.err)
			}
			p.fails(p.run("whoami"), "profile_not_allowed", 2)

			r = p.ok(p.term("y\n", "folder", "confirm", "--profile", "default"))
			if !strings.Contains(r.err, "Agents here get default through `kelso mcp`.") {
				t.Errorf("%s", r.err)
			}
			p.ok(p.run("whoami"))
			if got, _ := servedTools(t, p); !slices.Contains(got, "default_only") {
				t.Errorf("after the confirmation: %v", got)
			}
			b, err := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
			if err != nil || strings.Contains(string(b), "removed") || !strings.Contains(string(b), "ACME.") {
				t.Errorf("%v\n%s", err, b)
			}
		})
	}
}

// Whoever has no child notices nothing: two logins are served together, and when one is removed the other goes on.
func TestARemovedLoginAsksNothing(t *testing.T) {
	p := newProfiles(t)
	p.ok(p.term("", "login", "--gateway", p.g.URL()))
	p.ok(p.term("", "login", "--profile", "home", "--gateway", p.g.URL()))
	p.cwd = p.mkdir("work/acme")
	r := p.ok(p.run("folder", "add", ".", "--profile", "default,home", "--default", "default"))
	if !strings.Contains(r.err, "Agents here get default and home through `kelso mcp`.") {
		t.Errorf("%s", r.err)
	}
	p.g.MCP = perProfileServer()
	if got, _ := servedTools(t, p); !slices.Contains(got, "default_only") || !slices.Contains(got, "home_only") {
		t.Fatalf("served %v", got)
	}
	p.ok(p.term("home\n", "profile", "remove", "home"))
	p.ok(p.run("whoami"))
	if got, _ := servedTools(t, p); !slices.Contains(got, "default_only") {
		t.Fatalf("served %v", got)
	}
}

// A profile that isn't allowed in a waiting folder is told that the folder waits, not which profiles are left. Confirming
// other profiles than the entry's default takes the default and the settings of the ones left out with it.
func TestConfirmingOtherProfiles(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	p.ok(p.term("", "login", "--profile", "home", "--gateway", p.g.URL()))
	p.config(strings.ReplaceAll(childConfig, "%GW%", p.g.URL()) + "\n[profile.home]\ngateway = \"" + p.g.URL() + "\"\n" +
		"\n[[folder]]\npath = \"~/work/acme\"\nprofiles = [\"default\"]\ndefault = \"default\"\nremoved = [\"acme-ro\", \"acme-rw\"]\n" +
		"\n[folder.profile.default]\nfocus = { services = [\"github\"] }\n")
	p.cwd = p.mkdir("work/acme")
	r := p.fails(p.run("whoami", "--profile", "home"), "profile_not_allowed", 2)
	if !strings.Contains(r.err, "profiles acme-ro, acme-rw were removed") || r.errJSON(t)["choices"] != nil {
		t.Errorf("%s", r.err)
	}
	p.ok(p.term("y\n", "folder", "confirm", "--profile", "home"))
	p.ok(p.run("whoami"))
	b, err := os.ReadFile(filepath.Join(p.userDir(), "config.toml"))
	if err != nil || !strings.Contains(string(b), `profiles = ["home"]`) || strings.Contains(string(b), "folder.profile") ||
		strings.Contains(string(b), "\ndefault = ") {
		t.Errorf("%v\n%s", err, b)
	}
}

// Without a folder entry the question itself says when a login applies by itself in the child's place, since the answer
// decides it. Whoever removes a login, or a child that changes nothing there, reads nothing new.
func TestRemovingAChildSaysWhatAppliesElsewhere(t *testing.T) {
	const applies = "Where no folder entry applies"
	for _, tc := range []struct{ name, config, remove, want string }{
		{"the default", "default_profile = \"acme-ro\"\n" + childConfig, "acme-ro", applies + ", agents and commands then get default."},
		{"two profiles, none chosen", childConfig, "acme-ro", applies + ", agents and commands then get default."},
		{"two logins left", "default_profile = \"acme-ro\"\n" + childConfig + "\n[profile.home]\ngateway = \"%GW%\"\n", "acme-ro",
			applies + ", kelso then chooses no profile."},
		{"not the default", "default_profile = \"default\"\n" + childConfig, "acme-ro", ""},
		{"a login", "\n[profile.default]\ngateway = \"%GW%\"\n", "default", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p := newProfiles(t)
			p.childSetup()
			p.config(strings.ReplaceAll(tc.config, "%GW%", p.g.URL()))
			r := p.term("no\n", "profile", "remove", tc.remove)
			if r.code != 4 || !strings.Contains(r.err, tc.want) || (tc.want == "") == strings.Contains(r.err, applies) {
				t.Errorf("exit %d: %s", r.code, r.err)
			}
		})
	}
}
