package app

import (
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

func (p *profiles) ownLogins() []string {
	var out []string
	for _, l := range p.g.Policy.Logins {
		out = append(out, l.Agent)
	}
	return out
}

func (p *profiles) agentIDs() []string {
	var out []string
	for _, a := range p.g.Policy.Agents {
		out = append(out, a.Id)
	}
	return out
}

// A child gets a login of its own by default, within its limits. It works on without its parent's sign-in and without a person.
func TestAChildGetsALoginOfItsOwn(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	r := p.ok(p.term("", "profile", "init", "acme-ro"))
	if !strings.Contains(r.err, "/step-up/") || !strings.Contains(r.err, "has a login of its own") || r.json(t)["lent"] != false {
		t.Errorf("%s\n%s", r.out, r.err)
	}
	if len(p.g.Exchanges) != 0 || len(p.g.Sessions) != 0 || len(p.g.Policy.Logins) != 1 {
		t.Fatalf("exchanges %v, sessions %v, logins %+v", p.g.Exchanges, p.g.Sessions, p.g.Policy.Logins)
	}
	b := p.g.Policy.Logins[0].Body
	if !slices.Equal(*b.Connections, []string{"con_acme"}) || !slices.Equal(*b.Ops, []string{"*.get"}) || b.Ttl != nil || b.UntilEnded != nil {
		t.Errorf("asked for %+v", b)
	}
	if own := p.meta("acme-ro").Child.Own; own == nil || own.Agent != p.g.Policy.Logins[0].Agent {
		t.Errorf("recorded %+v", own)
	}
	if r := p.ok(p.term("", "login", "--profile", "default")); strings.Contains(r.err, "acme-ro start new work sessions") {
		t.Errorf("a new sign-in of the parent doesn't touch it:\n%s", r.err)
	}
	if r := p.ok(p.term("", "logout", "--profile", "default")); !strings.Contains(r.err, "Child profiles acme-ro have logins of their own and go on") {
		t.Errorf("%s", r.err)
	}
	p.ok(p.run("whoami", "--profile", "acme-ro"))
	p.expireChildAccess()
	p.ok(p.run("whoami", "--profile", "acme-ro"))
	if len(p.g.Exchanges) != 0 {
		t.Errorf("it renewed from its parent: %v", p.g.Exchanges)
	}
}

// Without a login that works, or with other limits in config.toml than a person confirmed, the child asks for the person and nothing is
// lent in its place.
func TestAChildsOwnLoginNeedsAPersonAgain(t *testing.T) {
	setup := func(t *testing.T) *profiles {
		p := newProfiles(t)
		p.childSetup()
		p.ok(p.term("", "profile", "init", "acme-ro"))
		return p
	}
	refused := func(p *profiles, says string) {
		p.t.Helper()
		sent := len(p.g.Exchanges) + len(p.g.Policy.Logins)
		for _, run := range []func(...string) result{p.run, func(a ...string) result { return p.term("", a...) }} {
			r := p.fails(run("whoami", "--profile", "acme-ro"), "reauth_required", 4)
			if !slices.Contains(errNext(p.t, r), "kelso profile init acme-ro") || !strings.Contains(r.err, says) {
				p.t.Errorf("%s", r.err)
			}
		}
		if len(p.g.Exchanges)+len(p.g.Policy.Logins) != sent {
			p.t.Error("it got another login")
		}
	}
	t.Run("ended", func(t *testing.T) {
		p := setup(t)
		p.dropChildTokens()
		refused(p, "has ended")
	})
	for name, change := range map[string][2]string{
		"other ops":         {`ops = ["*.get"]`, `ops = ["*"]`},
		"fewer ops":         {`ops = ["*.get"]`, `ops = ["github.issue.get"]`},
		"other connections": {`"github-acme"`, `"github-home"`},
	} {
		t.Run(name, func(t *testing.T) {
			p := setup(t)
			src := strings.ReplaceAll(childConfig, "%GW%", p.g.URL())
			next := strings.Replace(src, change[0], change[1], 1)
			if next == src {
				t.Fatal("nothing changed")
			}
			p.config(next)
			refused(p, "aren't the ones that a person confirmed")
			p.ok(p.term("", "profile", "init", "acme-ro"))
			p.ok(p.run("whoami", "--profile", "acme-ro"))
			p.config(src)
			refused(p, "aren't the ones that a person confirmed")
			if r := p.ok(p.run("logout", "--profile", "acme-ro")); r.json(t)["revoked"] != true || !p.g.FamilyRevoked() {
				t.Errorf("the refused child can't be signed out: %s %s", r.out, r.err)
			}
		})
	}
}

// A new login takes the place of the one before, whichever kind either is; a denied one leaves the profile as it was. Agents of others
// stay.
func TestAChildsLoginIsReplaced(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	p.g.Policy.Agents = []gen.Agent{{Id: "agt_other", Name: "kelso-profile-acme-ro", Jkt: "another key", Parent: "usr_aaaaaaaaaaaaaaaaaaaaaaaaaa"}}
	p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
	lent := p.agentIDs()[1]
	if p.g.Policy.Agents[1].Name != "kelso-profile-acme-ro-2" {
		t.Errorf("its name is taken: %+v", p.g.Policy.Agents)
	}

	p.g.StepUpOutcome = "denied"
	if r := p.term("", "profile", "init", "acme-ro"); r.code == 0 {
		t.Fatal("a denied login was made")
	}
	p.g.StepUpOutcome = ""
	if got := p.agentIDs(); !slices.Equal(got, []string{"agt_other", lent}) || p.meta("acme-ro").Child.Own != nil {
		t.Fatalf("after a denial: agents %v, %+v", got, p.meta("acme-ro").Child)
	}
	p.ok(p.run("whoami", "--profile", "acme-ro"))

	p.ok(p.term("", "profile", "init", "acme-ro", "--ttl", "48h"))
	first := p.ownLogins()[0]
	if got := p.agentIDs(); !slices.Equal(got, []string{"agt_other", first}) {
		t.Fatalf("own after lent: %v", got)
	}
	// A new work session comes with a new login of the same kind.
	p.fails(p.run("session", "new", "--profile", "acme-ro"), "terminal_required", 4)
	p.ok(p.term("", "session", "new", "--profile", "acme-ro"))
	second := p.ownLogins()[1]
	if got := p.agentIDs(); !slices.Equal(got, []string{"agt_other", second}) || *p.g.Policy.Logins[1].Body.Ttl != "48h" {
		t.Fatalf("own after own: %v, %+v", got, p.g.Policy.Logins)
	}
	p.ok(p.run("whoami", "--profile", "acme-ro"))

	p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
	if got := p.agentIDs(); len(got) != 2 || slices.Contains(got, second) || p.meta("acme-ro").Child.Own != nil {
		t.Fatalf("lent after own: %v, %+v", got, p.meta("acme-ro").Child)
	}
	p.dropChildTokens()
	p.ok(p.run("whoami", "--profile", "acme-ro")) // renews from its parent

	p.ok(p.term("", "profile", "init", "acme-ro", "--until-ended"))
	p.ok(p.term("acme-ro\n", "profile", "remove", "acme-ro"))
	if got := p.agentIDs(); !slices.Equal(got, []string{"agt_other"}) {
		t.Errorf("after the profile is removed: %v", got)
	}
}

// The first use lends a child something only where config.toml gives it a lifetime for that. Otherwise the command names the way to its
// own login, also on a terminal.
func TestTheFirstUseLendsNothingUnasked(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	src := strings.ReplaceAll(childConfig, "%GW%", p.g.URL())
	p.config(strings.Replace(src, "ttl = \"1h\"\n", "", 1))
	r := p.fails(p.term("", "whoami", "--profile", "acme-ro"), "session_required", 4)
	if !slices.Contains(errNext(t, r), "kelso profile init acme-ro") || len(p.g.Exchanges)+len(p.g.Sessions)+len(p.g.Policy.Agents) != 0 {
		t.Errorf("%s", r.err)
	}
	p.config(src)
	p.ok(p.term("", "whoami", "--profile", "acme-ro"))
}

func TestChildLoginFlags(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	for _, flags := range [][]string{{"--ttl", "soon"}, {"--ttl", "-1h"}, {"--ttl", "1h", "--until-ended"}, {"--lent", "--ttl", "1h"}, {"--lent", "--until-ended"}} {
		p.fails(p.term("", append([]string{"profile", "init", "acme-ro"}, flags...)...), "usage", 2)
	}
	if len(p.g.Policy.Agents) != 0 || len(p.g.StepUpRequests) != 0 {
		t.Error("a refused command asked for something")
	}
}

// kelso init asks for the child's own login when a person sits there, writes no lifetime then, and keeps the kind a child has.
func TestInitGivesAChildItsOwnLogin(t *testing.T) {
	p, _ := initWorld(t)
	args := []string{"init", "--yes", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro", "--child-ops"}
	r := p.ok(p.term("", append(args, "*.get")...))
	f, _ := p.configFile(t)
	if child, _ := r.json(t)["child"].(map[string]any); child["minted"] != true || f.Profile["acme-ro"].TTL != "" || len(p.g.Policy.Logins) != 1 || len(p.g.Exchanges) != 0 {
		t.Fatalf("child %v, ttl %q, logins %+v\n%s", child, f.Profile["acme-ro"].TTL, p.g.Policy.Logins, r.err)
	}
	// Narrower without a terminal: the wider login stops at once, and the new one waits for the person.
	r = p.ok(p.run(append(args, "github.*.get")...))
	child, _ := r.json(t)["child"].(map[string]any)
	if child["change"] != "narrowed" || child["previous_revoked"] != true || child["minted"] != false || !strings.Contains(r.err, "kelso profile init acme-ro") ||
		len(p.g.Policy.Logins) != 1 || len(p.g.Exchanges) != 0 {
		t.Fatalf("child %v\n%s", child, r.err)
	}
	if _, err := (config.Store{Dir: p.dir("acme-ro")}).Tokens().Load(t.Context()); err == nil {
		t.Error("the wider login is still there")
	}
}
