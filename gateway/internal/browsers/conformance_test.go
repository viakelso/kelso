package browsers

import (
	"net/http"
	"testing"

	"viakelso.com/kelso/conformance/browserhost"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/clock"
)

// The cases that the gateway and a browser host must pass together, with this gateway and a fake host.
func TestConformance(t *testing.T) {
	browserhost.Run(t, browserhost.Sides{NoViewers: true, Host: browserhost.Fakes.Host,
		Gateway: func(t *testing.T, c *clock.Fake) browserhost.Gateway {
			w := newWorld(t, c)
			g := &gateway{world: w, p: w.profile("p"), q: w.profile("q"), agents: map[string]core.Principal{}}
			g.url, g.client = w.serve()
			return g
		}})
}

// gateway is the service as the cases use one. A case runs its steps one after the other, except for Token.
type gateway struct {
	*world
	p, q   string
	agents map[string]core.Principal
	url    string
	client *http.Client
}

func (g *gateway) check(err error) {
	g.Helper()
	if err != nil {
		g.Error(err)
	}
}

func (g *gateway) Profiles() (p, q string)         { return g.p, g.q }
func (g *gateway) Address() (string, *http.Client) { return g.url, g.client }

func (g *gateway) Open(profile string) string {
	p := g.agent(g.owner.ID)
	id := g.approved(p, profile)
	g.agents[id] = p
	return id
}

func (g *gateway) End(session string) { g.check(g.s().Close(g.ctx, g.agents[session], session)) }

func (g *gateway) TakeOver(session, viewer string) {
	g.check(g.s().control(g.ctx, g.agents[session], session, viewer))
}

func (g *gateway) HandBack(session string) { g.TakeOver(session, "") }

func (g *gateway) Lose(session string) {
	g.check(g.tokens.RevokeFamily(g.ctx, g.wsp, g.agents[session].Family, "test"))
}

func (g *gateway) Token(session string) (string, error) {
	return g.s().Token(g.ctx, g.agents[session], session)
}

func (g *gateway) Accepts(profile, token string) bool {
	id := deref(g.wanted(profile).SessionID)
	a, err := g.s().byToken(g.ctx, id, token, nil)
	return err == nil && a.con == profile
}

func (g *gateway) View(string, string) error { return kelso.New("not_found", "viewers") }
func (g *gateway) EndView(string)            {}

func (g *gateway) State(session string) browserhost.State {
	switch s := g.row(session).State; s {
	case stateReady, stateActive:
		return browserhost.Agent
	default:
		return browserhost.State(s)
	}
}

func (g *gateway) Stored() []uint64 {
	var out []uint64
	for _, e := range g.audit.Entries() {
		if e.Event == EventFileMoved || e.Event == EventUnknown {
			out = append(out, e.Fields["sequence"].(uint64))
		}
	}
	return out
}

func (g *gateway) Restart() { g.restart() }

// Backup copies the tables, as they are at one moment.
func (g *gateway) Backup() (restore func()) {
	g.exec(`CREATE TABLE saved_sessions AS SELECT * FROM browser_sessions;
	  CREATE TABLE saved_profiles AS SELECT * FROM browser_profiles;
	  CREATE TABLE saved_hosts AS SELECT * FROM browser_hosts`)
	return func() {
		l := g.s().line(g.host)
		l.turn.Lock() // nothing is being handled
		defer l.turn.Unlock()
		g.exec(`DELETE FROM browser_profiles;
		  DELETE FROM browser_sessions;
		  INSERT INTO browser_sessions OVERRIDING SYSTEM VALUE SELECT * FROM saved_sessions;
		  INSERT INTO browser_profiles SELECT * FROM saved_profiles;
		  UPDATE browser_hosts h SET events_stored = s.events_stored FROM saved_hosts s WHERE s.id = h.id`)
		g.restart()
	}
}

func (g *gateway) Tick() { g.check(g.s().Sweep(g.ctx)) }

// approved puts a session of p in the queue, as an approval does.
func (w *world) approved(p core.Principal, con string) string {
	w.Helper()
	b := session(w, p, con)
	w.tx(func(q *store.Queries) error {
		return w.s().changeIn(w.ctx, q, con, func(pr *profile) error { return pr.open(&b, "", p.ID) })
	})
	return b.ID
}
