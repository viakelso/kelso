package app

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/pkg/gatewayid"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/dpop"
)

// Agents from the terminal (05 Agent identity): `kelso agent token` registers an agent with a DPoP key of its own and gives it a
// login of its own, which the person confirms once in a browser. It outlives this CLI's sign-in. With --lent the agent gets a part of
// this sign-in instead (05 Delegation), which needs no confirmation and ends with it. Either is written as a separate kelso config
// directory. The agent runs `kelso mcp` or `kelso call` with KELSO_CONFIG_DIR set to it. The directory holds only the agent's own key
// and tokens; keeping this login's tokens and key away from the agent is up to where it runs: an agent running as the same OS user can
// read this CLI's config directory too, so run it as another user or in a sandbox when that matters.
//
// --connections or --bundle is required (`all` only when asked for by name).

// agentScope is what an agent gets unless --scope narrows it: ops, the catalog and waiting on its approvals.
const agentScope = "ops:read ops:write catalog:read approvals:wait"

// agentTTL is how long a lent login lives without --ttl: the gateway ends it then, whatever its use.
const agentTTL = 8 * time.Hour

var agentColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "NAME", Path: "name"}, {Header: "PARENT", Path: "parent"}, {Header: "CREATED", Path: "created_at"},
}

func init() {
	register(&command{
		name:    "agent token",
		summary: "Set up an agent with its own key and a login of its own, which you confirm once in the browser",
		examples: []string{
			"kelso agent token my-agent --connections github --out ~/.config/kelso-agent",
			"KELSO_CONFIG_DIR=~/.config/kelso-agent kelso mcp",
			"kelso agent token my-agent --bundle work --bundle private --connections linear --out ./agent",
			"kelso agent token triage --connections all --read-only --out ./agent",
			"kelso agent token triage --connections slack:read,github:read+write,linear --out ./agent",
			"kelso agent token my-agent --bundle work --follow --out ./agent",
			"kelso agent token triage --connections github,gmail --ops github.issue.list,google.message.list --ttl 48h --out ./agent",
			"kelso agent token job --connections github --lent --ttl 1h --out ./job",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "name", Required: true}}, Flags: []argv.Flag{
			{Name: "out", Kind: argv.String, Required: true, Help: "the agent's new config directory (created 0700; must not hold a login)"},
			{Name: "connections", Kind: argv.String, Help: "comma-separated connections the agent may use, by label or id, or `all` for every connection you can use, later ones too; " +
				"slack:read limits it to reading there, slack:read+write to these of read, write, outward and high_risk"},
			{Name: "read-only", Kind: argv.Bool, Help: "the agent may only read, on every connection"},
			{Name: "bundle", Kind: argv.Each, Help: "one access bundle, by its name or id (`kelso bundle list`), whose connections the agent may use, as they are now; repeat it for several, also beside --connections"},
			{Name: "follow", Kind: argv.Bool, Help: "let the login follow the bundles of --bundle: what you add to one later reaches the agent, and what you take out is gone at once, unless it also has it from elsewhere"},
			{Name: "ops", Kind: argv.String, Help: "comma-separated op ids the agent may call (default: all); ops that look up state read through other ops, which must be listed too (GitHub writes need github.repo.get)"},
			{Name: "ttl", Kind: argv.String, Help: "end the login after this time, used or not: a Go duration, 1m to 720h (default: it goes on until you end it, " +
				"or the agent hasn't worked for 30 days or the time that whoever runs kelso or your workspace has set); with --lent at most 168h, default 8h"},
			{Name: "until-ended", Kind: argv.Bool, Help: "keep the login until you end it, also if the agent doesn't work for a long time; a longest time of this kelso or your workspace still ends it"},
			{Name: "lent", Kind: argv.Bool, Help: "lend the agent a part of your own sign-in instead: no confirmation, for scripts that nobody watches; " +
				"it ends with your sign-in, after 24h without use (the gateway's default) and after --ttl"},
			noBrowser,
			{Name: "scope", Kind: argv.String, Help: `space-separated scopes (default "` + agentScope + `")`},
			{Name: "resource", Kind: argv.String, Values: []string{"both", "api", "mcp"}, Help: `families to issue: /v1 for kelso call, /mcp for kelso mcp (default "both")`},
		}},
		run: runAgentToken,
	})
	register(&command{
		name:     "agent list",
		summary:  "List your agents: those with a login of their own, and those this CLI lent one",
		examples: []string{"kelso agent list", "kelso agent list --json"},
		run:      runAgentList,
	})
	register(&command{
		name: "agent limits",
		summary: "Show or change what an agent with a login of its own may do; it keeps its key and login " +
			"(needs kelso login --admin; anything more than it may do now takes a confirmation)",
		examples: []string{
			"kelso agent limits triage",
			"kelso agent limits triage --connections slack:read,github",
			"kelso agent limits triage --add linear:read --remove github",
			"kelso agent limits triage --read-only",
			"kelso agent limits triage --connections all --read-write",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "agent", Required: true}}, Flags: []argv.Flag{
			{Name: "connections", Kind: argv.String, Help: "the whole new list, as for `kelso agent token`: slack:read limits the agent to reading there, and `all` is every connection you can use, later ones too"},
			{Name: "add", Kind: argv.String, Help: "connections to add to what it has, comma-separated, each with a limit if you want one (slack:read); the rest stays"},
			{Name: "remove", Kind: argv.String, Help: "connections to take away, comma-separated; the rest stays"},
			{Name: "read-only", Kind: argv.Bool, Help: "the agent may only read, on every connection"},
			{Name: "read-write", Kind: argv.Bool, Help: "take --read-only back: the agent may change things where its connections allow it"},
		}},
		run: runAgentLimits,
	})
	register(&command{
		name:     "agent remove",
		summary:  "Remove an agent and revoke its tokens",
		examples: []string{"kelso agent remove triage", "kelso agent remove agt_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "agent", Required: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			ref := inv.str("agent")
			id, err := idByName(ctx, ref, agentsNamed(s))
			if err != nil {
				return err
			}
			r, err := s.api().DeleteAgentWithResponse(ctx, id)
			if err := check(r, err, http.StatusNoContent); err != nil {
				return err
			}
			if id != ref {
				inv.note("Removed %s (%s); its tokens are revoked.", output.Clean(ref), id)
			} else {
				inv.note("Removed %s; its tokens are revoked.", id)
			}
			return nil
		},
	})
}

// splitList splits a comma-separated flag, dropping empty items.
func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// maxAgentTTL is the longest --ttl of a lent login: the agent works in a work session of the same lifetime, and POST /v1/sessions
// creates none longer than 7 days (the gateway's SessionMax default).
const maxAgentTTL = 168 * time.Hour

// limitNames are the words of --connections for what an agent may do on one connection, and how they are said.
var limitNames = []struct {
	category api.ActionCategory
	say      string
}{
	{api.ActionCategoryRead, "reads"}, {api.ActionCategoryWrite, "writes"},
	{api.ActionCategoryOutward, "writes other people see"}, {api.ActionCategoryHighRisk, "risky actions"},
}

// sayLimit is name with its limit, nil for none.
func sayLimit(name string, limit []api.ActionCategory) string {
	if limit == nil {
		return name
	}
	var words []string
	for _, n := range limitNames {
		if slices.Contains(limit, n.category) {
			words = append(words, n.say)
		}
	}
	if len(words) == 0 {
		return name + " (may do nothing)"
	}
	return name + " (only " + strings.Join(words, ", ") + ")"
}

// splitLimits takes the limits off the connections of a flag such as --connections (slack:read+write). What can't be meant is
// refused here, before an agent is registered.
func splitLimits(flag string, items []string) ([]string, api.ConnectionRights, error) {
	var conns []string
	may, named := api.ConnectionRights{}, map[string]bool{}
	for _, item := range items {
		ref, words, limited := strings.Cut(item, ":")
		ref = strings.TrimSpace(ref)
		if ref == "" {
			return nil, nil, clierr.Usage(flag + ": " + output.Clean(item) + " names no connection")
		}
		if _, before := may[ref]; named[ref] && (limited || before) {
			return nil, nil, clierr.Usage(flag + " names " + output.Clean(ref) + " twice, with a limit")
		}
		conns, named[ref] = append(conns, ref), true
		if !limited {
			continue
		}
		if ref == "all" {
			return nil, nil, clierr.Usage(flag + " all takes no limit: name the connections, or give --read-only, which holds on every one")
		}
		for _, w := range strings.Split(words, "+") {
			c := api.ActionCategory(strings.TrimSpace(w))
			if !c.Valid() {
				return nil, nil, clierr.Usage(flag + " " + output.Clean(item) + ": after the colon come read, write, outward and high_risk, joined by +")
			}
			may[ref] = append(may[ref], c)
		}
	}
	return conns, may, nil
}

// agentConnections are the connections of --connections, nil for all, and the limits of some of them. With bundles there may be
// none beside them.
func agentConnections(inv *invocation, bundles []string) ([]string, api.ConnectionRights, error) {
	conns, may, err := splitLimits("--connections", splitList(inv.str("connections")))
	switch {
	case err != nil:
		return nil, nil, err
	case len(bundles) > 0 && slices.Contains(conns, "all"):
		return nil, nil, clierr.Usage("--connections all already holds every bundle; give one or the other")
	case len(bundles) > 0:
		return conns, may, nil
	case len(conns) == 0:
		return nil, nil, clierr.New("usage", clierr.ExitUsage, "--connections is missing: it names the connections that the agent may use, or `all`; --bundle takes them from an access bundle",
			"for every connection you can use, now and later: "+withAllConnections(inv.env.Args))
	case len(conns) == 1 && conns[0] == "all":
		return nil, nil, nil
	case slices.Contains(conns, "all"):
		return nil, nil, clierr.Usage("--connections all stands alone")
	}
	return conns, may, nil
}

// onlyReads refuses limits that allow changes beside --read-only.
func onlyReads(may api.ConnectionRights) error {
	for ref, limit := range may {
		if slices.ContainsFunc(limit, func(c api.ActionCategory) bool { return c != api.ActionCategoryRead }) {
			return clierr.Usage("--read-only and a limit that allows changes contradict each other: give " + output.Clean(ref) + " without one")
		}
	}
	return nil
}

// agentScopes are the scopes the flags ask for, nil for what an agent gets by default. may are the limits of --connections.
func agentScopes(inv *invocation, may api.ConnectionRights) ([]string, error) {
	scopes := strings.Fields(inv.str("scope"))
	if !inv.flag("read_only") {
		return scopes, nil
	}
	if slices.Contains(scopes, "ops:write") {
		return nil, clierr.Usage("--read-only and the scope ops:write contradict each other")
	}
	if err := onlyReads(may); err != nil {
		return nil, err
	}
	if len(scopes) == 0 {
		scopes = slices.DeleteFunc(strings.Fields(agentScope), func(s string) bool { return s == "ops:write" })
	}
	return scopes, nil
}

// withAllConnections is the command of args once more, with every connection.
func withAllConnections(args []string) string {
	out := []string{"kelso"}
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--connections": // given, but empty
			i++
		case strings.HasPrefix(args[i], "--connections="):
		default:
			out = append(out, args[i])
			if args[i] == "token" && i > 0 && args[i-1] == "agent" {
				out = append(out, "--connections", "all")
			}
		}
	}
	return clierr.ShellQuote(out)
}

// agentConstraints is the kelso_constraints JSON of a lent login's flags, and its lifetime.
func agentConstraints(inv *invocation, conns []string, may api.ConnectionRights, follow []api.FollowBundle) (json.RawMessage, time.Duration, error) {
	c := map[string]any{}
	if conns != nil {
		c["connections"] = conns
	}
	if len(may) > 0 {
		c["may"] = may
	}
	if follow != nil {
		c["follow"] = follow
	}
	if v := splitList(inv.str("ops")); len(v) > 0 {
		c["ops"] = v
	}
	ttl, v := agentTTL, "8h"
	if f := inv.str("ttl"); f != "" {
		d, err := time.ParseDuration(f)
		if err != nil || d <= 0 {
			return nil, 0, clierr.Usage("--ttl takes a duration like 1h")
		}
		if d > maxAgentTTL {
			return nil, 0, clierr.Usage("--ttl is at most 168h with --lent: the agent's work session, which its tokens need, lasts at most 7 days")
		}
		ttl, v = d, f
	}
	c["ttl"] = v
	b, err := json.Marshal(c)
	return b, ttl, err
}

func runAgentToken(ctx context.Context, inv *invocation) error {
	fromBundle := inv.list("bundle")
	conns, may, err := agentConnections(inv, fromBundle)
	if err != nil {
		return err
	}
	scopes, err := agentScopes(inv, may)
	if err != nil {
		return err
	}
	lent := inv.flag("lent")
	switch {
	case inv.flag("follow") && len(fromBundle) == 0:
		return clierr.Usage("--follow needs --bundle: it names the access bundle to follow")
	case lent && inv.flag("until_ended"):
		return clierr.Usage("--until-ended is for a login of the agent's own; what is lent ends with your sign-in")
	case inv.str("ttl") != "" && inv.flag("until_ended"):
		return clierr.Usage("--ttl and --until-ended exclude each other")
	}
	var cons json.RawMessage
	var ttl time.Duration
	if lent {
		// Checked before anything is asked of the gateway; the bundles' connections are added below.
		if cons, ttl, err = agentConstraints(inv, conns, may, nil); err != nil {
			return err
		}
	} else if f := inv.str("ttl"); f != "" {
		if d, err := time.ParseDuration(f); err != nil || d <= 0 {
			return clierr.Usage("--ttl takes a duration like 48h")
		}
	}
	n, unlock, err := inv.agentDirectory(ctx)
	if err != nil {
		return err
	}
	defer unlock()
	s := n.s

	body := api.CreateAgentJSONRequestBody{Name: inv.str("name"), Jkt: n.key.Thumbprint()}
	var follow []api.FollowBundle
	if len(fromBundle) > 0 {
		from, err := inv.fromBundles(ctx, s, fromBundle, conns, may)
		if err != nil {
			return err
		}
		if conns = from.connections; inv.flag("follow") {
			follow = from.follow
		} else {
			body.Bundles = &from.bundles
		}
		if lent {
			if cons, ttl, err = agentConstraints(inv, conns, may, follow); err != nil {
				return err
			}
		}
	}
	ar, err := s.api().CreateAgentWithResponse(ctx, &api.CreateAgentParams{}, body)
	if err := check(ar, err, http.StatusCreated); err != nil {
		if failure := clierr.From(err); failure.Code == "conflict" {
			recoverable := *failure
			recoverable.Hint = "Inspect `kelso agent list`. If an interrupted attempt left this agent, end it with `kelso agent remove <id>` before retrying; otherwise choose another name."
			return &recoverable
		}
		return err
	}
	n.Agent = *ar.JSON201
	var res map[string]any
	if lent {
		res, err = inv.lendAgent(ctx, n, scopes, cons, ttl)
	} else {
		res, err = inv.agentOwnLogin(ctx, n, scopes, conns, may, follow)
	}
	if err == nil {
		// The agent's login is saved and works: from here nothing takes it back.
		if err := inv.print(res, nil); err != nil {
			return clierr.New("output", clierr.ExitOther, "agent "+n.Id+" is set up and can sign in, but the result could not be written: "+output.Clean(err.Error()),
				"its login is in "+output.Clean(n.out.Dir)+"; don't run the command again")
		}
		return nil
	}
	// Anything failing leaves a registered agent, also when the command was interrupted.
	inv.takeBack(ctx, s, n.Id)
	return err
}

// agentDirectory opens the session and takes out the directory --out for a new agent, with a fresh key that is not stored yet.
func (inv *invocation) agentDirectory(ctx context.Context) (n newAgent, unlock func(), err error) {
	dir, err := filepath.Abs(inv.str("out"))
	if err != nil {
		return n, nil, clierr.Usage("--out: " + err.Error())
	}
	s, err := inv.open()
	if err != nil {
		return n, nil, err
	}
	if same, _ := filepath.Abs(s.store.Dir); same == dir {
		return n, nil, clierr.Usage("--out is this CLI's own config directory; give the agent a directory of its own")
	}
	if err := inv.outsideUserConfig(dir); err != nil {
		return n, nil, err
	}
	out := config.Store{Dir: dir}
	if unlock, err = lockLogin(ctx, out); err != nil {
		return n, nil, err
	}
	if _, err := out.Tokens().Load(ctx); !errors.Is(err, kelso.ErrSignedOut) {
		unlock()
		if err == nil {
			return n, nil, clierr.New("conflict", clierr.ExitOther, output.Clean(dir)+" already holds a login",
				"choose another --out, or remove the agent's old directory first")
		}
		return n, nil, configError(err)
	}
	// The agent always gets a fresh key. A dpop-key.pem left in the directory by an earlier attempt makes
	// ChooseKeystore pick the file keystore, and the new key replaces that file.
	ks := config.ChooseKeystore(out, inv.env.Getenv)
	key, err := dpop.Generate()
	if err != nil {
		unlock()
		return n, nil, err
	}
	return newAgent{s: s, key: key, out: out, ks: ks}, unlock, nil
}

// takeBack removes an agent whose setup failed, which revokes any family already issued, and says how if that fails too.
func (inv *invocation) takeBack(ctx context.Context, s *session, id string) {
	ctx, cancel := cleanup(ctx)
	defer cancel()
	dr, err := s.api().DeleteAgentWithResponse(ctx, id)
	if err = check(dr, err, http.StatusNoContent); err != nil {
		inv.note("Agent %s was registered but not set up; remove it with `kelso agent remove %s` (%v).", id, id, err)
	} else {
		inv.note("Agent %s was registered but not set up; it is removed again.", id)
	}
}

// lockLogin takes the directory out for a command that puts a login into it (config.Store.LockLogin).
func lockLogin(ctx context.Context, out config.Store) (func(), error) {
	unlock, err := out.LockLogin(ctx)
	if errors.Is(err, config.ErrLoginBusy) {
		return nil, clierr.New("conflict", clierr.ExitOther, "another command is putting a login into "+output.Clean(out.Dir)+" right now",
			"wait until it is done, and look at what it did")
	}
	if err != nil {
		return nil, configError(err)
	}
	return unlock, nil
}

// newAgent is an agent that was registered and gets a login.
type newAgent struct {
	api.Agent
	s   *session
	key *dpop.Key
	out config.Store
	ks  config.Keystore
}

// cleanup is the context of what takes a failed setup back.
func cleanup(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
}

func agentResources(inv *invocation) []string {
	switch inv.str("resource") {
	case "api":
		return []string{kelso.ResourceAPI}
	case "mcp":
		return []string{kelso.ResourceMCP}
	}
	return []string{kelso.ResourceAPI, kelso.ResourceMCP}
}

// save writes the agent's configuration and key.
func (n newAgent) save() error {
	c := n.s.cfg
	if err := n.out.Save(&config.Config{Gateway: c.Gateway, GatewayIdentity: c.GatewayIdentity, TLSBindingOnly: c.TLSBindingOnly,
		ClientID: c.ClientID, Pins: c.Pins, AuditOrigin: c.AuditOrigin, AuditKeys: c.AuditKeys}); err != nil {
		return configError(err)
	}
	if err := n.ks.Save(n.key); err != nil {
		return clierr.New("config", clierr.ExitOther, "cannot store the agent's key: "+output.Clean(err.Error()), "")
	}
	return nil
}

func (n newAgent) saveTokens(ctx context.Context, toks *kelso.Tokens) error {
	err := n.out.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return toks, nil })
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, config.ErrPermissions) {
		return configError(err)
	}
	return err
}

// agentOwnLogin gives the agent a login of its own, which the person confirms, and returns what to print. An error means that the
// agent has none.
func (inv *invocation) agentOwnLogin(ctx context.Context, n newAgent, scopes, conns []string, may api.ConnectionRights, follow []api.FollowBundle) (map[string]any, error) {
	// Before the person is asked, so that a directory that can't be written doesn't cost them a confirmation.
	if err := n.save(); err != nil {
		return nil, err
	}
	resources := agentResources(inv)
	var body api.CreateAgentLoginJSONRequestBody
	if conns != nil {
		body.Connections = &conns
	}
	if len(may) > 0 {
		body.May = &may
	}
	if follow != nil {
		body.Follow = &follow
	}
	if v := splitList(inv.str("ops")); len(v) > 0 {
		body.Ops = &v
	}
	if len(scopes) > 0 {
		body.Scopes = &scopes
	}
	if v := inv.str("resource"); v == "api" || v == "mcp" {
		body.Resources = &[]api.CreateAgentLoginJSONBodyResources{api.CreateAgentLoginJSONBodyResources(v)}
	}
	if v := inv.str("ttl"); v != "" {
		body.Ttl = &v
	}
	kept := inv.flag("until_ended")
	if kept {
		body.UntilEnded = &kept
	}
	if me, err := n.s.api().GetMeWithResponse(ctx); check(me, err, http.StatusOK) == nil && me.JSON200.WithOthers != nil { // only a hint: never a reason to stop
		inv.note("It is yours and ends when you leave the workspace. For automation that has to outlast a person, make it the workspace's from the start: an owner or admin does that with `kelso team agent add`.")
	}
	l, toks, err := inv.ownLogin(ctx, n.s, n.Agent, body)
	if err != nil {
		return nil, err
	}
	if err := n.saveTokens(ctx, toks); err != nil {
		return nil, err
	}
	dir := output.Clean(n.out.Dir)
	inv.note("Agent %s (%s) can sign in from %s; its tokens are bound to its own key (%s).", n.Id, output.Clean(n.Name), dir, n.ks.Name())
	inv.note("%s", ownLoginEnds(l))
	inv.note("It doesn't depend on your own sign-in. Run the agent with KELSO_CONFIG_DIR=%s, e.g. `kelso mcp` or `kelso call …`; end it with `kelso agent remove %s`.",
		dir, n.Id)
	inv.agentMCPClients(n.out.Dir, resources)
	res := map[string]any{"agent": l.Agent, "config_dir": n.out.Dir, "scope": strings.Join(l.Scopes, " "), "resources": resources,
		"lent": false, "until_ended": l.UntilEnded, "session": deref(l.Session), "reach": l.Reach}
	if l.Follows != nil {
		res["follows"] = *l.Follows
	}
	if l.Connections != nil {
		res["connections"] = *l.Connections
	}
	if l.May != nil {
		res["may"] = *l.May
	}
	if body.Ops != nil {
		res["ops"] = *body.Ops
	}
	if l.ExpiresAt != nil {
		res["expires_at"] = l.ExpiresAt.UTC()
	}
	return res, nil
}

// ownLoginEnds says until when an agent's own login goes on.
func ownLoginEnds(l *api.AgentLogin) string {
	switch {
	case l.ExpiresAt != nil:
		return "Its login ends at " + l.ExpiresAt.UTC().Format(time.RFC3339) + ", used or not."
	case l.UntilEnded:
		return "Its login goes on until you end it, or a longest time of this kelso or your workspace is over."
	}
	return "Its login goes on until you end it, or the agent hasn't worked for 30 days or the time that whoever runs kelso or your workspace has set."
}

// ownLogin asks the person to confirm a login of its own for a, which s registered, and makes it.
func (inv *invocation) ownLogin(ctx context.Context, s *session, a api.Agent, body api.CreateAgentLoginJSONRequestBody) (*api.AgentLogin, *kelso.Tokens, error) {
	hdr, err := inv.confirmAs(ctx, s, asSelf(s), http.MethodPost, "/v1/agents/{agent}/login", map[string]string{"agent": a.Id}, body, "",
		"a login of its own for the agent "+a.Name)
	var ce *clierr.Error
	if errors.As(err, &ce) && ce.Code == "step_up_required" {
		hint := "run the command again and open the link in a browser, on any device"
		if slices.ContainsFunc(inv.cmd.spec.Flags, func(f argv.Flag) bool { return f.Name == "lent" }) {
			hint += "; or add --lent, which needs no confirmation and ends with your own sign-in"
		}
		return nil, nil, clierr.New(ce.Code, ce.Exit, "nobody confirmed the agent's login in time", hint)
	}
	if err != nil {
		return nil, nil, err
	}
	r, err := s.api().CreateAgentLoginWithResponse(ctx, a.Id, &api.CreateAgentLoginParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		return nil, nil, err
	}
	if body.May != nil && r.JSON201.May == nil {
		return nil, nil, clierr.New("unsupported", clierr.ExitOther, "this gateway doesn't know limits for single connections, and made a login without them",
			"update the gateway, or give --read-only")
	}
	return r.JSON201, tokensOf(r.JSON201), nil
}

// tokensOf are the refresh tokens of a login as the CLI stores them.
func tokensOf(l *api.AgentLogin) *kelso.Tokens {
	toks := &kelso.Tokens{Session: deref(l.Session)}
	for _, res := range []string{kelso.ResourceAPI, kelso.ResourceMCP} {
		switch rt := l.RefreshTokens[res]; {
		case rt == "":
		case toks.Refresh == "":
			toks.Refresh = rt
		default:
			toks.Exchanged = map[string]string{res: rt}
		}
	}
	return toks
}

// lendAgent gives the agent a part of this CLI's own login (05 Delegation), and returns what to print. An error means that the agent
// has none.
func (inv *invocation) lendAgent(ctx context.Context, n newAgent, scopes []string, cons json.RawMessage, ttl time.Duration) (map[string]any, error) {
	s, resources := n.s, agentResources(inv)
	scope := agentScope
	if len(scopes) > 0 {
		scope = strings.Join(scopes, " ")
	}
	start := inv.env.Now()
	// The agent's families work in one new work session (05 Work sessions: only a user or device starts one). The
	// device creates it, so both families (one per resource) are in its lineage and may join it. Without a session
	// the agent's reads raise no taint, and reading a subscription's events is refused (insufficient_scope session).
	// The agent gets a session of its own, never the device's (a device login has none to share anyway).
	sttl := ttl.String()
	sr, err := s.api().CreateSessionWithResponse(ctx, &api.CreateSessionParams{}, api.CreateSessionJSONRequestBody{Ttl: &sttl})
	if err := check(sr, err, http.StatusCreated); err != nil {
		return nil, err
	}
	session, sessionEnd := sr.JSON201.Id, sr.JSON201.ExpiresAt
	// From here a failure also closes the new session, so nothing is left open for a family that never came.
	fail := func(e error) error {
		ctx, cancel := cleanup(ctx)
		defer cancel()
		cr, cerr := s.api().CloseSessionWithResponse(ctx, session)
		if cerr = check(cr, cerr, http.StatusNoContent); cerr != nil {
			inv.note("The agent's work session %s is still open; it ends by itself at %s (%v).", session,
				sessionEnd.UTC().Format(time.RFC3339), cerr)
		}
		return e
	}
	toks := &kelso.Tokens{Access: map[string]kelso.AccessToken{}}
	for i, res := range resources {
		t, err := s.client.ExchangeForAgent(ctx, kelso.AgentExchange{Agent: n.Id, AgentKey: n.key, Resource: res, Scope: scope,
			Constraints: cons, Session: session})
		if err != nil {
			return nil, fail(clierr.New("exchange_failed", clierr.ExitOther, "the token exchange for the agent failed: "+output.Clean(err.Error()),
				"check --connections, --bundle, --read-only, --ops, --scope and --ttl against your own login"))
		}
		toks.Access[res] = t.Access[res]
		if i == 0 {
			toks.Refresh, toks.Session = t.Refresh, t.Session
		} else {
			// The second family is kept as an exchanged one; the SDK refreshes it on its own (05 Resource exchange).
			toks.Exchanged = map[string]string{res: t.Refresh}
		}
	}
	if err := n.save(); err != nil {
		return nil, fail(err)
	}
	if err := n.saveTokens(ctx, toks); err != nil {
		return nil, fail(err)
	}

	// The family's ceiling: the gateway ends it ttl after the exchange (or earlier, with the parent login), and the
	// tokens stop working when the work session ends, whichever comes first.
	expires := start.Add(ttl)
	if sessionEnd.Before(expires) {
		expires = sessionEnd
	}
	expires = expires.UTC().Truncate(time.Second)
	dir := output.Clean(n.out.Dir)
	inv.note("Agent %s (%s) can sign in from %s; its tokens are bound to its own key (%s).", n.Id, output.Clean(n.Name), dir, n.ks.Name())
	inv.note("It works with a part of your own sign-in, and stops when that ends, at %s at the latest, or after 24h without use (its work session's idle limit, the gateway's default). Run it with KELSO_CONFIG_DIR=%s, e.g. `kelso mcp` or `kelso call …`; remove it with `kelso agent remove %s`.",
		expires.Format(time.RFC3339), dir, n.Id)
	inv.agentMCPClients(n.out.Dir, resources)
	return map[string]any{"agent": n.Agent, "config_dir": n.out.Dir, "scope": scope, "constraints": cons,
		"resources": resources, "expires_at": expires, "session": session, "lent": true}, nil
}

// Each launcher gets the agent's saved directory, including when a shell must quote its path.
func (inv *invocation) agentMCPClients(dir string, resources []string) {
	if !slices.Contains(resources, kelso.ResourceMCP) {
		return
	}
	inv.note("With kelso on PATH, add this agent's MCP server to your client:")
	inv.note("%s", shellJoin([]string{"claude", "mcp", "add", "kelso", "--env", "KELSO_CONFIG_DIR=" + dir, "--transport", "stdio", "--", "kelso", "mcp"}))
	inv.note("%s", shellJoin([]string{"codex", "mcp", "add", "kelso", "--env", "KELSO_CONFIG_DIR=" + dir, "--", "kelso", "mcp"}))
}

// agentsNamed lists the agents registered under the caller for idByName.
func agentsNamed(s *session) named[api.Agent] {
	return named[api.Agent]{what: "agent", prefix: "agt_", list: "kelso agent list",
		page: func(ctx context.Context, cursor *string) ([]api.Agent, *string, bool, error) {
			r, err := s.api().ListAgentsWithResponse(ctx, &api.ListAgentsParams{Cursor: cursor})
			if err := check(r, err, http.StatusOK); err != nil {
				return nil, nil, false, err
			}
			return r.JSON200.Items, r.JSON200.Next, r.JSON200.Complete, nil
		},
		ref: func(a api.Agent) (string, string) { return a.Id, a.Name },
	}
}

// limitsByID are conns and may with each connection by its id: a change of an agent's limits takes no names.
func limitsByID(ctx context.Context, inv *invocation, s *session, flag string, conns []string, may api.ConnectionRights) ([]string, api.ConnectionRights, error) {
	if conns == nil {
		return nil, may, nil
	}
	out, limits := make([]string, 0, len(conns)), api.ConnectionRights{}
	for _, ref := range conns {
		id, err := inv.connectionID(ctx, s, ref)
		if err != nil {
			return nil, nil, err
		}
		limit, limited := may[ref]
		if _, before := limits[id]; slices.Contains(out, id) && (limited || before) {
			return nil, nil, clierr.Usage(flag + " names " + output.Clean(ref) + " twice, with a limit")
		}
		if limited {
			limits[id] = limit
		}
		out = append(out, id)
	}
	return out, limits, nil
}

// runAgentLimits shows an agent's limits, or changes what the flags name of them and sends the rest back as it was. Whether that is more
// than the agent may do now, and needs a confirmation, is the gateway's to say.
func runAgentLimits(ctx context.Context, inv *invocation) error {
	if inv.flag("read_only") && inv.flag("read_write") {
		return clierr.Usage("give one of --read-only and --read-write")
	}
	edit, err := limitsEditOf(inv)
	if err != nil {
		return err
	}
	if inv.flag("read_only") {
		if err := onlyReads(edit.may); err != nil {
			return err
		}
	}
	var conns []string
	var may api.ConnectionRights
	listed := inv.res.Set["connections"]
	if listed {
		if conns, may, err = agentConnections(inv, nil); err != nil {
			return err
		}
		if inv.flag("read_only") {
			if err := onlyReads(may); err != nil {
				return err
			}
		}
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	if conns, may, err = limitsByID(ctx, inv, s, "--connections", conns, may); err != nil {
		return err
	}
	ref := inv.str("agent")
	id, err := idByName(ctx, ref, agentsNamed(s))
	if err != nil {
		return err
	}
	cur, err := s.admin().GetAgentLimitsWithResponse(ctx, id)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	now := *cur.JSON200
	rights := inv.flag("read_only") || inv.flag("read_write")
	if !listed && edit.empty() && !rights {
		if now.Differ {
			inv.note("Its logins have different limits; this is what they may do together.")
		}
		if now.Following {
			inv.note("It follows access bundles, and reaches what is in them now. Here you can take connections from it; those from a bundle stay away from it. More comes from the bundle or a new login.")
		}
		return inv.print(now, nil)
	}
	if !edit.empty() {
		if conns, may, err = edit.apply(ctx, inv, s, now); err != nil {
			return err
		}
		if !rights && !changes(now, conns, may) {
			inv.note("The agent has that already; nothing changes.")
			return inv.print(now, nil)
		}
		listed = true
	}
	switch {
	case now.Following && now.Differ && inv.flag("read_write") && !now.ReadOnly: // each login keeps its own right
		inv.note("--read-write changes nothing: one of the agent's logins may change things already, and a login that only reads stays that way. " +
			"Give the agent a new login if that one should change things too.")
		if !listed {
			return inv.print(now, nil)
		}
	case !now.Following && now.Differ && listed != rights:
		// What isn't named would be what the logins may do together: more for one of them than it has, whatever was asked for.
		return clierr.Usage("the agent's logins have different limits, and a change gives all of them the same: name both, --connections and " +
			"one of --read-only and --read-write")
	}
	body := api.AgentLimits{PersonalOnly: now.PersonalOnly, Connections: now.Connections, May: now.May, ReadOnly: now.ReadOnly && !inv.flag("read_write") || inv.flag("read_only")}
	if listed {
		body.PersonalOnly = nil
		body.Connections, body.May = nil, nil
		if conns != nil {
			body.Connections = &conns
		}
		if len(may) > 0 {
			body.May = &may
		}
	}
	etag := cur.HTTPResponse.Header.Get("ETag")
	err = inv.stepUpIfAsked(ctx, s, http.MethodPut, "/v1/agents/{agent}/limits", map[string]string{"agent": id}, body, etag,
		"Let the agent "+ref+" do more", func(hdr *string) error {
			r, err := s.admin().PutAgentLimitsWithResponse(ctx, id, &api.PutAgentLimitsParams{IfMatch: &etag, KelsoStepUp: hdr}, body)
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			now = *r.JSON200
			return nil
		})
	if err != nil {
		return err
	}
	inv.note("Changed what %s may do, with the same key and login. What you took away is gone from its next request; what you added can take up to 10 minutes.", output.Clean(ref))
	return inv.print(now, nil)
}

func runAgentList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	n := agentsNamed(s)
	all := []api.Agent{}
	var cursor *string
	for {
		items, next, complete, err := n.page(ctx, cursor)
		if err != nil {
			return err
		}
		all = append(all, items...)
		if complete || next == nil || len(all) > 10000 {
			break
		}
		cursor = next
	}
	return inv.print(all, agentColumns)
}

// agentLoginFormat is the login file the web admin hands out for an agent (web/apps/admin/src/lib/agent-login.ts).
const agentLoginFormat = "kelso-agent-login/1"

// maxLoginFile bounds the login file read.
const maxLoginFile = 64 << 10

// agentLoginFile is the web admin's agent login: the agent's key and its refresh tokens, once.
type agentLoginFile struct {
	Format          string                    `json:"format"`
	Gateway         string                    `json:"gateway"`
	GatewayIdentity string                    `json:"gateway_identity"`
	Agent           struct{ ID, Name string } `json:"agent"`
	Key             string                    `json:"key"`
	RefreshTokens   map[string]string         `json:"refresh_tokens"`
	Session         string                    `json:"session"`
	Scopes          []string                  `json:"scopes"`
	Connections     []string                  `json:"connections"`
	May             api.ConnectionRights      `json:"may"`
	ExpiresAt       time.Time                 `json:"expires_at"`
}

func init() {
	register(&command{
		name:    "agent import",
		summary: "Set up an agent's config directory from a login file made in the web admin (Connect a CLI or agent)",
		examples: []string{
			"kelso agent import kelso-agent-triage.json --out ~/.config/kelso-agent-triage",
			"KELSO_CONFIG_DIR=~/.config/kelso-agent-triage kelso mcp",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "file", Required: true}}, Flags: []argv.Flag{
			{Name: "out", Kind: argv.String, Required: true, Help: "the agent's new config directory (created 0700; must not hold a login)"},
			{Name: "gateway-identity", Kind: argv.String, Help: "the gateway identity (kelso-gw:…) to pin, when the file names none or to confirm it"},
			{Name: "tls-binding-only", Kind: argv.Bool, Help: "trust a self-signed or private-CA gateway through its pinned identity, as in kelso login"},
		}},
		run: runAgentImport,
	})
}

func runAgentImport(ctx context.Context, inv *invocation) error {
	b, err := readFileLimit(inv.str("file"), maxLoginFile)
	if err != nil {
		return err
	}
	var f agentLoginFile
	if err := json.Unmarshal(b, &f); err != nil || f.Format != agentLoginFormat {
		return clierr.Usage("not a kelso agent login file (" + agentLoginFormat + ")")
	}
	// A browser saves the file with the user's default mode, so this warns rather than refuses.
	if st, err := os.Stat(inv.str("file")); err == nil && runtime.GOOS != "windows" && st.Mode().Perm()&0o077 != 0 {
		inv.note("Warning: other users of this host may be able to read %s, which holds the agent's key and tokens. "+
			"If one could have, revoke the agent and make a new login.", output.Clean(inv.str("file")))
	}
	gw := trimBase(f.Gateway)
	if gw == "" || validGatewayURL(gw) != nil {
		return clierr.Usage("the login file names an invalid gateway")
	}
	gw = canonicalGateway(gw)
	der, err := base64.RawURLEncoding.DecodeString(f.Key)
	if err != nil {
		return clierr.Usage("the login file's key is malformed")
	}
	key, err := dpop.ParsePKCS8(der)
	if err != nil {
		return clierr.Usage("the login file's key is not a P-256 key")
	}
	toks, err := loginTokens(f.RefreshTokens, f.Session)
	if err != nil {
		return clierr.Usage("the login file holds no refresh token")
	}
	if !f.ExpiresAt.IsZero() && !inv.env.Now().Before(f.ExpiresAt) {
		return clierr.New("expired", clierr.ExitOther, "this agent login ended at "+f.ExpiresAt.UTC().Format(time.RFC3339), "make a new one in the web admin")
	}

	// The identity to pin: the flag, else this CLI's own pin for the same gateway, else the file's. Two that
	// disagree stop the import: one of them is not this gateway.
	var ids []string
	if v := inv.str("gateway_identity"); v != "" {
		ids = append(ids, v)
	}
	// An agent's machine often has no sign-in of its own, and the login file is enough without one.
	own, ownDir := &config.Config{}, ""
	if _, err := inv.resolverFor(false).Resolve(ctx, inv.resolveInputs()); !errors.Is(err, profile.ErrNoProfile) {
		st, err := inv.configStore()
		if err != nil {
			return err
		}
		if own, err = st.Load(); err != nil {
			return configError(err)
		}
		ownDir = st.Dir
	}
	same := own.Gateway != "" && canonicalGateway(own.Gateway) == gw
	if same && own.GatewayIdentity != "" {
		ids = append(ids, own.GatewayIdentity)
	}
	if f.GatewayIdentity != "" {
		ids = append(ids, f.GatewayIdentity)
	}
	var gid []byte
	for _, v := range ids {
		g, err := gatewayid.ParseFingerprint(v)
		if err != nil {
			return clierr.Usage("invalid gateway identity " + output.Clean(v))
		}
		if gid != nil && !gatewayid.EqualGID(gid, g) {
			return clierr.New("gateway_mismatch", clierr.ExitDenied, "the login file's gateway identity differs from the one you pinned or gave",
				"don't use this file; make a new login in the web admin of your gateway")
		}
		gid = g
	}
	if inv.flag("tls_binding_only") && !isHTTPS(gw) {
		return clierr.Usage("--tls-binding-only needs an https gateway")
	}
	if gid == nil && isHTTPS(gw) {
		return clierr.Usage("the login file names no gateway identity; pass --gateway-identity kelso-gw:… from the gateway operator")
	}

	dir, err := filepath.Abs(inv.str("out"))
	if err != nil {
		return clierr.Usage("--out: " + err.Error())
	}
	if same, _ := filepath.Abs(ownDir); ownDir != "" && same == dir {
		return clierr.Usage("--out is this CLI's own config directory; give the agent a directory of its own")
	}
	if err := inv.outsideUserConfig(dir); err != nil {
		return err
	}
	out := config.Store{Dir: dir}
	unlock, err := lockLogin(ctx, out)
	if err != nil {
		return err
	}
	defer unlock()
	if _, err := out.Tokens().Load(ctx); !errors.Is(err, kelso.ErrSignedOut) {
		if err == nil {
			return clierr.New("conflict", clierr.ExitOther, output.Clean(dir)+" already holds a login",
				"choose another --out, or remove the agent's old directory first")
		}
		return configError(err)
	}
	cfg := &config.Config{Gateway: gw}
	if gid != nil {
		cfg.GatewayIdentity = gatewayid.Fingerprint(gid)
	}
	if same {
		cfg.ClientID, cfg.TLSBindingOnly, cfg.Pins, cfg.AuditOrigin, cfg.AuditKeys = own.ClientID, own.TLSBindingOnly, own.Pins, own.AuditOrigin, own.AuditKeys
	}
	cfg.TLSBindingOnly = cfg.TLSBindingOnly || inv.flag("tls_binding_only")
	if err := out.Save(cfg); err != nil {
		return configError(err)
	}
	ks := config.ChooseKeystore(out, inv.env.Getenv)
	if err := ks.Save(key); err != nil {
		return clierr.New("config", clierr.ExitOther, "cannot store the agent's key: "+output.Clean(err.Error()), "")
	}
	if err := out.Tokens().Update(ctx, func(*kelso.Tokens) (*kelso.Tokens, error) { return toks, nil }); err != nil {
		return configError(err)
	}
	inv.note("Agent %s (%s) can sign in from %s; its key is in %s.", output.Clean(f.Agent.ID), output.Clean(f.Agent.Name), output.Clean(dir), ks.Name())
	if !f.ExpiresAt.IsZero() {
		inv.note("Its login ends at %s.", f.ExpiresAt.UTC().Format(time.RFC3339))
	}
	inv.note("Delete %s now: it holds the same key and tokens.", output.Clean(inv.str("file")))
	inv.note("Run it with KELSO_CONFIG_DIR=%s, e.g. `kelso mcp`; check it with `KELSO_CONFIG_DIR=%s kelso whoami`.", output.Clean(dir), output.Clean(dir))
	res := map[string]any{"agent": map[string]string{"id": f.Agent.ID, "name": f.Agent.Name}, "config_dir": dir,
		"scopes": f.Scopes, "connections": f.Connections, "gateway": gw, "gateway_identity": cfg.GatewayIdentity}
	if len(f.May) > 0 {
		res["may"] = f.May
	}
	if !f.ExpiresAt.IsZero() {
		res["expires_at"] = f.ExpiresAt
	}
	return inv.print(res, nil)
}
