package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
	"viakelso.com/kelso/sdk/go/seal"
)

// Child profiles (24 Soft and hard limits per folder, Work sessions; ADR-0034 point 6): a child is minted from its
// parent without a browser, by agent registration and token exchange, and renews the same way whenever its own
// family has ended, while the parent is signed in. Its connections are pinned by id at the first mint; each child
// has a work session of its own, created under the parent's family by a person at a terminal, and joined with
// kelso_session=<wsid> by every mint and renewal. Only a parent re-login (a new login_id) lets the CLI start a new
// session without a terminal.

// childTTL is a child's family lifetime when config.toml gives none.
const childTTL = "8h"

// childSessionTTL is what the CLI asks for a child's work session: the gateway's maximum (7 days).
const childSessionTTL = "168h"

// child is a child profile being opened or minted.
type child struct {
	name, parentName string
	cfg              *profile.Profile
	store            config.Store // the child's directory
	parentStore      config.Store
}

func (inv *invocation) childOf(ctx context.Context, name string) (*child, error) {
	cfg, paths, err := inv.userConfig(ctx)
	if err != nil {
		return nil, err
	}
	p := cfg.File.Profile[name]
	if p == nil || !p.IsChild() {
		return nil, clierr.Usage(name + " is not a child profile in config.toml")
	}
	return &child{name: name, parentName: p.Parent, cfg: p,
		store:       config.Store{Dir: config.ProfileDir(paths.UserDir, name)},
		parentStore: config.Store{Dir: config.ProfileDir(paths.UserDir, p.Parent)}}, nil
}

// openChild opens a child profile: its config.json follows the parent's (gateway, pinned identity, audit keys),
// its key is its own, and its tokens renew from the parent when they end.
func (inv *invocation) openChild(r resolve.Resolved) (*session, error) {
	ctx := inv.runCtx()
	c, err := inv.childOf(ctx, r.Profile.Name)
	if err != nil {
		return nil, err
	}
	pcfg, err := c.parentStore.Load()
	if err != nil {
		return nil, configError(err)
	}
	if pcfg.Gateway == "" {
		return nil, reauthRequired(c.parentName)
	}
	ccfg, err := c.store.Load()
	if err != nil {
		return nil, configError(err)
	}
	merged := *pcfg
	merged.Pins = maps.Clone(pcfg.Pins)
	for k, v := range ccfg.Pins {
		if merged.Pins == nil {
			merged.Pins = map[string]seal.Pin{}
		}
		if _, ok := merged.Pins[k]; !ok {
			merged.Pins[k] = v
		}
	}
	if !sameConfig(ccfg, &merged) {
		if err := c.store.Save(&merged); err != nil {
			return nil, configError(err)
		}
	}
	ks := inv.keystore(c.store)
	if _, _, err := config.LoadOrCreateKey(ks); err != nil {
		return nil, err
	}
	return inv.openStoreWith(c.store, &merged, func(ctx context.Context, _ *kelso.Tokens) (*kelso.Tokens, error) {
		return inv.mintChild(ctx, c, mintOptions{})
	})
}

func sameConfig(a, b *config.Config) bool {
	x, _ := json.Marshal(a)
	y, _ := json.Marshal(b)
	return string(x) == string(y)
}

// mintOptions are what a person at a terminal asked for.
type mintOptions struct {
	newSession bool // kelso session new: always a new work session
	confirm    bool // kelso profile init: accept connections whose label now names another id
}

// mintChild mints the child's tokens from the parent: it pins the child's connections, makes sure the child has its
// work session, registers (or finds) the child's agent under the parent's device and exchanges the parent's token
// for each resource. It returns the tokens; the caller saves them.
func (inv *invocation) mintChild(ctx context.Context, c *child, opt mintOptions) (*kelso.Tokens, error) {
	parent, err := inv.openStoreWith(c.parentStore, nil, func(ctx context.Context, cur *kelso.Tokens) (*kelso.Tokens, error) {
		return nil, reauthRequired(c.parentName)
	})
	if err != nil {
		var ce *clierr.Error
		if errors.As(err, &ce) && ce.Code == "unauthenticated" {
			return nil, reauthRequired(c.parentName)
		}
		return nil, err
	}
	if _, err := parent.tokens.Load(ctx); err != nil {
		return nil, reauthRequired(c.parentName)
	}
	pmeta, err := parentMeta(c.parentStore, c.parentName)
	if err != nil {
		return nil, err
	}
	meta, err := c.store.LoadMeta()
	if err != nil {
		return nil, configError(err)
	}
	if meta == nil || meta.Kind != config.KindChild || meta.Child == nil || meta.Child.Parent != c.parentName {
		meta = &config.Meta{Version: 1, Name: c.name, Kind: config.KindChild,
			Child: &config.ChildMeta{Parent: c.parentName, Connections: map[string]string{}}}
	}
	pinned, err := inv.pinConnections(ctx, parent, c, meta.Child.Connections, opt.confirm)
	if err != nil {
		return nil, err
	}
	meta.Child.Connections = pinned

	newSession := func(why string) error {
		sttl := childSessionTTL
		sr, err := parent.api().CreateSessionWithResponse(ctx, &api.CreateSessionParams{}, api.CreateSessionJSONRequestBody{Ttl: &sttl})
		if err := check(sr, err, http.StatusCreated); err != nil {
			return err
		}
		now := inv.env.Now().UTC().Truncate(time.Second)
		meta.Child.Session = &config.SessionMeta{WSID: sr.JSON201.Id, ParentLoginID: pmeta.LoginID, CreatedAt: &now}
		inv.note("Profile %s works in a new work session %s (%s).", c.name, sr.JSON201.Id, why)
		return nil
	}
	switch {
	case opt.newSession || meta.Child.Session == nil:
		if !inv.interactive() {
			return nil, sessionRequired(c.name)
		}
		why := "started from this terminal"
		if opt.newSession {
			why = "kelso session new"
		}
		if err := newSession(why); err != nil {
			return nil, err
		}
	}

	key, err := inv.keystore(c.store).Load()
	if err != nil {
		return nil, clierr.New("config", clierr.ExitOther, "profile "+c.name+" has no key: "+output.Clean(err.Error()), "")
	}
	agent, err := inv.childAgent(ctx, parent, c.name, key)
	if err != nil {
		return nil, err
	}
	cons, err := childConstraints(c.cfg, pinned)
	if err != nil {
		return nil, err
	}
	toks, err := exchangeChild(ctx, parent, agent, key, cons, meta.Child.Session.WSID)
	if err != nil && outsideLineage(err) && pmeta.LoginID != meta.Child.Session.ParentLoginID {
		// The parent signed in again (a person's act): a new session without a terminal, once.
		if err := newSession("the parent profile " + c.parentName + " signed in again"); err != nil {
			return nil, err
		}
		toks, err = exchangeChild(ctx, parent, agent, key, cons, meta.Child.Session.WSID)
	}
	if err != nil {
		if outsideLineage(err) || oauthCode(err) == string(problem.SessionEnded) {
			return nil, sessionEnded(c.name)
		}
		return nil, clierr.New("exchange_failed", clierr.ExitOther, "minting profile "+c.name+" from "+c.parentName+" failed: "+output.Clean(err.Error()),
			"check the profile's connections and ops in config.toml against the parent's sign-in")
	}
	if err := c.store.SaveMeta(meta); err != nil {
		return nil, configError(err)
	}
	return toks, nil
}

// parentMeta reads the parent's profile.json, giving it a login_id when it has none (a login from before
// profiles), so a later re-login is told apart.
func parentMeta(st config.Store, name string) (*config.Meta, error) {
	m, err := st.LoadMeta()
	if err != nil {
		return nil, configError(err)
	}
	if m == nil {
		m = &config.Meta{Version: 1, Name: name, Kind: config.KindLogin}
	}
	if m.Kind != config.KindLogin {
		return nil, clierr.Usage("profile " + name + " is not a login profile")
	}
	if m.LoginID == "" {
		m.LoginID = config.NewLoginID()
		if err := st.SaveMeta(m); err != nil {
			return nil, configError(err)
		}
	}
	return m, nil
}

func sessionRequired(name string) error {
	return resolveErr(&resolve.Error{Code: problem.SessionRequired,
		Message: "profile " + name + " has no work session yet, and only a person at a terminal can start one; ask the user to run the command below",
		Next:    [][]string{{"kelso", "profile", "init", name}}})
}

func sessionEnded(name string) error {
	return resolveErr(&resolve.Error{Code: problem.SessionEnded,
		Message: "the work session of profile " + name + " has ended; only a person at a terminal can start a new one; ask the user to run the command below",
		Next:    [][]string{{"kelso", "session", "new", "--profile", name}}})
}

func oauthCode(err error) string {
	var oe *kelso.OAuthError
	if errors.As(err, &oe) {
		return oe.Code
	}
	return ""
}

// outsideLineage reports the gateway's refusal of a session outside the subject's lineage (24 Work sessions, point 5).
func outsideLineage(err error) bool {
	var oe *kelso.OAuthError
	return errors.As(err, &oe) && oe.Code == "invalid_request" && strings.HasPrefix(oe.Description, "kelso_session") &&
		strings.Contains(oe.Description, "outside the lineage")
}

// pinConnections resolves the child's connections (labels or ids, as config.toml has them) to ids among the
// parent's connections. A label that now names another id than the one pinned is refused unless confirm (a person
// at a terminal, kelso profile init).
func (inv *invocation) pinConnections(ctx context.Context, parent *session, c *child, pinned map[string]string, confirm bool) (map[string]string, error) {
	out := map[string]string{}
	if len(c.cfg.Connections) == 0 {
		return out, nil
	}
	conns, err := parent.listConnections(ctx, false)
	if err != nil {
		return nil, err
	}
	var changed []string
	for _, ref := range c.cfg.Connections {
		var ids []string
		for _, k := range conns {
			if k.ID == ref || k.Label == ref {
				ids = append(ids, k.ID)
			}
		}
		slices.Sort(ids)
		ids = slices.Compact(ids)
		switch len(ids) {
		case 0:
			return nil, resolveErr(&resolve.Error{Code: problem.AccountUnknown,
				Message: "profile " + c.name + ": connection " + ref + " names nothing profile " + c.parentName + " can use"})
		case 1:
		default:
			return nil, resolveErr(&resolve.Error{Code: problem.AccountAmbiguous,
				Message: "profile " + c.name + ": connection " + ref + " names " + fmt.Sprint(len(ids)) + " connections; write its id in config.toml"})
		}
		if old, ok := pinned[ref]; ok && old != ids[0] {
			changed = append(changed, fmt.Sprintf("%s: %s → %s", ref, old, ids[0]))
		}
		out[ref] = ids[0]
	}
	if len(changed) > 0 {
		if !confirm {
			return nil, clierr.New("child_connections_changed", clierr.ExitDenied,
				"profile "+c.name+": a connection label now names another connection ("+output.Clean(strings.Join(changed, "; "))+")",
				"ask the user to confirm on a terminal: `kelso profile init "+c.name+"`")
		}
		inv.note("Profile %s now covers: %s", c.name, output.Clean(strings.Join(changed, "; ")))
	}
	return out, nil
}

func childConstraints(p *profile.Profile, pinned map[string]string) (json.RawMessage, error) {
	c := map[string]any{}
	if len(pinned) > 0 {
		ids := slices.Sorted(maps.Values(pinned))
		c["connections"] = slices.Compact(ids)
	}
	if len(p.Ops) > 0 {
		c["ops"] = p.Ops
	}
	ttl := p.TTL
	if ttl == "" {
		ttl = childTTL
	}
	if strings.HasSuffix(ttl, "d") { // config.toml's days; token constraints take Go durations
		var n int
		if _, err := fmt.Sscanf(ttl, "%dd", &n); err != nil {
			return nil, clierr.Usage("invalid ttl " + ttl)
		}
		ttl = fmt.Sprintf("%dh", 24*n)
	}
	c["ttl"] = ttl
	return json.Marshal(c)
}

// childAgent finds the agent registered for the child's key under the parent's current device, or registers one.
// An agent registered under an earlier device (before a parent re-login) is no longer in the parent's chain.
func (inv *invocation) childAgent(ctx context.Context, parent *session, name string, key *dpop.Key) (string, error) {
	me, err := parent.api().GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return "", err
	}
	params := &api.ListAgentsParams{}
	for range 100 {
		r, err := parent.api().ListAgentsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return "", err
		}
		for _, a := range r.JSON200.Items {
			if a.Jkt == key.Thumbprint() && a.Parent == me.JSON200.Principal {
				return a.Id, nil
			}
		}
		if r.JSON200.Complete || r.JSON200.Next == nil {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	agentName := "kelso-profile-" + name
	for i := 0; ; i++ {
		n := agentName
		if i > 0 {
			n = fmt.Sprintf("%s-%d", agentName, i+1)
		}
		ar, err := parent.api().CreateAgentWithResponse(ctx, &api.CreateAgentParams{}, api.CreateAgentJSONRequestBody{Name: n, Jkt: key.Thumbprint()})
		if err == nil && ar.StatusCode() == http.StatusConflict && i < 5 {
			continue
		}
		if err := check(ar, err, http.StatusCreated); err != nil {
			return "", err
		}
		return ar.JSON201.Id, nil
	}
}

// exchangeChild exchanges the parent's token for the child's families (/v1 and /mcp), both joining session.
func exchangeChild(ctx context.Context, parent *session, agent string, key *dpop.Key, cons json.RawMessage, session string) (*kelso.Tokens, error) {
	toks := &kelso.Tokens{Access: map[string]kelso.AccessToken{}}
	for i, res := range []string{kelso.ResourceAPI, kelso.ResourceMCP} {
		t, err := parent.client.ExchangeForAgent(ctx, kelso.AgentExchange{Agent: agent, AgentKey: key, Resource: res,
			Scope: agentScope, Constraints: cons, Session: session})
		if err != nil {
			return nil, err
		}
		toks.Access[res] = t.Access[res]
		if i == 0 {
			toks.Refresh, toks.Session = t.Refresh, t.Session
		} else {
			toks.Exchanged = map[string]string{res: t.Refresh}
		}
	}
	if toks.Session == "" {
		toks.Session = session
	}
	return toks, nil
}

// saveChildTokens replaces the child's tokens (profile init, session new).
func saveChildTokens(ctx context.Context, c *child, toks *kelso.Tokens) error {
	return c.store.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return toks, nil })
}

// childProfilesOf lists the child profiles of a parent that have a work session recorded.
func childProfilesOf(cfg *profile.Config, userDir, parent string) []string {
	var out []string
	for _, n := range cfg.File.Names() {
		p := cfg.File.Profile[n]
		if !p.IsChild() || p.Parent != parent {
			continue
		}
		m, err := (config.Store{Dir: filepath.Join(userDir, config.ProfilesDir, n)}).LoadMeta()
		if err == nil && m != nil && m.Child != nil && m.Child.Session != nil {
			out = append(out, n)
		}
	}
	return out
}
