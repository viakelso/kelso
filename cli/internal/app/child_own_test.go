package app

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/fakegw/gen"
	kelso "viakelso.com/kelso/sdk/go"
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
	next := "kelso profile init acme-ro"
	refused := func(p *profiles, says string) {
		p.t.Helper()
		sent := len(p.g.Exchanges) + len(p.g.Policy.Logins)
		for _, run := range []func(...string) result{p.run, func(a ...string) result { return p.term("", a...) }} {
			r := p.fails(run("whoami", "--profile", "acme-ro"), "reauth_required", 4)
			if !slices.Contains(errNext(p.t, r), next) || !strings.Contains(r.err, says) {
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
	t.Run("ended, with a chosen end", func(t *testing.T) {
		was := next
		defer func() { next = was }()
		p := setup(t)
		for _, end := range []string{" --until-ended", " --ttl 48h"} {
			next = was + end
			p.ok(p.term("", strings.Fields(next)[1:]...))
			p.dropChildTokens()
			refused(p, "has ended")
		}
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

// What config.toml says otherwise but means the same is no other limit: a connection by its id, and no ops for all of them.
func TestAChildsLimitsInOtherWords(t *testing.T) {
	for name, words := range map[string][2]string{
		"the id for the name": {`"github-acme"`, `"con_acme"`},
		"every op":            {`ops = ["*.get"]`, `ops = ["*", "*.get"]`},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProfiles(t)
			p.childSetup()
			src := strings.ReplaceAll(childConfig, "%GW%", p.g.URL())
			other := strings.Replace(src, words[0], words[1], 1)
			if name == "every op" {
				src = strings.Replace(src, `ops = ["*.get"]`+"\n", "", 1)
			}
			p.config(src)
			p.ok(p.term("", "profile", "init", "acme-ro"))
			for _, src := range []string{other, src} {
				p.config(src)
				p.ok(p.run("whoami", "--profile", "acme-ro"))
			}
		})
	}
}

// When a new login can't be saved, no login before it goes on under the new limits, and none is left behind at the gateway that nobody
// can use.
func TestAChildsLoginThatCantBeSaved(t *testing.T) {
	block := func(p *profiles, name string) { // a directory stands where the file goes
		at := filepath.Join(p.dir("acme-ro"), name)
		if err := errors.Join(os.RemoveAll(at), os.Mkdir(at, 0o700)); err != nil {
			p.t.Error(err)
		}
	}
	for name, c := range map[string]struct {
		before, again []string
		late          bool // it breaks once the tokens before are gone, else before anything is changed
	}{
		"nothing is changed":  {},
		"own after own":       {late: true},
		"lent after own":      {late: true, again: []string{"--lent"}},
		"own after a lent":    {late: true, before: []string{"--lent"}},
		"nothing, after lent": {before: []string{"--lent"}},
	} {
		t.Run(name, func(t *testing.T) {
			p := newProfiles(t)
			p.childSetup()
			src := strings.ReplaceAll(childConfig, "%GW%", p.g.URL())
			p.config(strings.Replace(src, `ops = ["*.get"]`, `ops = ["*"]`, 1))
			p.ok(p.term("", append([]string{"profile", "init", "acme-ro"}, c.before...)...))
			old := p.agentIDs()
			p.config(src)
			meta := filepath.Join(p.dir("acme-ro"), config.MetaFile)
			was := p.meta("acme-ro")
			if c.late {
				p.said = func(s string) { // it has read profile.json by now, and writes it after the tokens are removed
					if strings.Contains(s, "http") || strings.Contains(s, "works in a new work session") {
						p.said = nil
						block(p, config.MetaFile)
					}
				}
			} else {
				block(p, "tokens.lock")
			}
			r := p.term("", append([]string{"profile", "init", "acme-ro"}, c.again...)...)
			if r.code == 0 || p.said != nil {
				t.Fatalf("saved, or nothing broke: %s", r.err)
			}
			if !c.late {
				if got := p.agentIDs(); !slices.Equal(got, old) {
					t.Errorf("agents %v, before %v\n%s", got, old, r.err)
				}
				return
			}
			if _, err := (config.Store{Dir: p.dir("acme-ro")}).Tokens().Load(t.Context()); !errors.Is(err, kelso.ErrSignedOut) {
				t.Errorf("tokens are left: %v", err)
			}
			if err := errors.Join(os.Remove(meta), (config.Store{Dir: p.dir("acme-ro")}).SaveMeta(was)); err != nil {
				t.Fatal(err)
			}
			if r := p.run("whoami", "--profile", "acme-ro"); len(c.before) == 0 && r.code == 0 {
				t.Errorf("the login before goes on: %s", r.out)
			}
			if got := p.agentIDs(); len(c.before) == 0 && len(got) != 0 || !strings.Contains(r.err, "has none now: it and the one before are removed") {
				t.Errorf("agents %v, before %v\n%s", got, old, r.err)
			}
		})
	}
}

// An agent works as a lent child while its person gives it a login of its own. Whatever its commands find in between, the login stays
// recorded as the child's own, since only so do the limits in config.toml hold for it.
func TestALentChildAtWorkDoesntUndoItsNewLogin(t *testing.T) {
	p := newProfiles(t)
	p.childSetup()
	src := strings.ReplaceAll(childConfig, "%GW%", p.g.URL())
	for range 8 {
		p.config(src)
		p.ok(p.term("", "profile", "init", "acme-ro", "--lent"))
		agent, done, ended := *p, make(chan struct{}), make(chan struct{})
		go func() {
			defer close(ended)
			for {
				select {
				case <-done:
					return
				default:
					agent.run("whoami", "--profile", "acme-ro")
				}
			}
		}()
		r := p.term("", "profile", "init", "acme-ro")
		close(done)
		<-ended
		p.ok(r)
		if p.meta("acme-ro").Child.Own == nil {
			t.Fatal("the child is recorded as lent")
		}
		p.config(strings.Replace(src, `ops = ["*.get"]`, `ops = ["github.issue.get"]`, 1))
		p.fails(p.run("whoami", "--profile", "acme-ro"), "reauth_required", 4)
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
	r = p.fails(p.term("", "session", "new", "--profile", "acme-ro"), "session_required", 4)
	if !slices.Contains(errNext(t, r), "kelso profile init acme-ro") || len(p.g.Exchanges)+len(p.g.Sessions)+len(p.g.Policy.Agents) != 0 {
		t.Errorf("session new: %s", r.err)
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

// kelso init on a child whose connections stand in config.toml by name writes their ids, and a lifetime means nothing to a login of its
// own: neither is another limit, so the login stays and works.
func TestInitLeavesTheSameLimitsAlone(t *testing.T) {
	p, _ := initWorld(t)
	p.ok(p.term("", "init", "--yes", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro", "--child-ops", "*.get"))
	f, src := p.configFile(t)
	id := f.Profile["acme-ro"].Connections[0]
	head, child, ok := strings.Cut(string(src), "[profile.acme-ro]")
	if !ok || !strings.Contains(child, id) {
		t.Fatalf("no child with %s in\n%s", id, src)
	}
	p.config(head + "[profile.acme-ro]" + strings.Replace(child, id, "github-work", 1))
	p.ok(p.term("", "profile", "init", "acme-ro"))
	made := len(p.g.Policy.Logins)
	for _, more := range [][]string{nil, {"--child-ttl", "4h"}} {
		r := p.ok(p.run(append([]string{"init", "--yes", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro",
			"--child-ops", "*.get"}, more...)...))
		child, _ := r.json(t)["child"].(map[string]any)
		f, _ := p.configFile(t)
		if child["ttl"] != nil || f.Profile["acme-ro"].TTL != "" {
			t.Errorf("%v: a lifetime of a lent login: %v, %q", more, child["ttl"], f.Profile["acme-ro"].TTL)
		}
		if child["change"] != "unchanged" || child["minted"] != true || len(p.g.Policy.Logins) != made ||
			(len(more) > 0) != strings.Contains(r.err, "profile init acme-ro --lent") {
			t.Fatalf("%v: %v\n%s", more, child, r.err)
		}
		p.ok(p.run("whoami", "--profile", "acme-ro"))
	}
	// Narrowed, it needs the person, and the command that it names keeps the end that they chose.
	p.ok(p.term("", "profile", "init", "acme-ro", "--until-ended"))
	r := p.ok(p.run("init", "--yes", "--profile", "default", "--accounts", "default=github-work", "--child", "acme-ro", "--child-ops", "github.*.get"))
	if !strings.Contains(r.err, "run `kelso profile init acme-ro --until-ended`") {
		t.Errorf("the command it names: %s", r.err)
	}
}
