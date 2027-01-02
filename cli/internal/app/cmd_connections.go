package app

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/gwtrust"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
	"viakelso.com/kelso/sdk/go/seal"
)

var connectionColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "LABEL", Path: "label"}, {Header: "CONNECTOR", Path: "connector"}, {Header: "STATUS", Path: "status"}, {Header: "HEALTH", Path: "health"},
	{Header: "ORIGIN", Path: "origin"}, {Header: "ACCOUNT", Path: "account_label"}, {Header: "SERVER", Path: "account_host"},
}

// maxSecret bounds a credential read from stdin.
const maxSecret = 64 << 10

// shortcutNames are the permission shortcuts (30 Shortcuts), from the strictest to the loosest.
var shortcutNames = []string{"read-only", "approve-writes", "reviewer-assisted", "trusted-writes", "full-access"}

func init() {
	register(&command{
		name:     "connections list",
		summary:  "List the connections you can see",
		examples: []string{"kelso connections list", "kelso connections list --status pending"},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "status", Kind: argv.String, Values: []string{"pending", "active", "disabled", "removed"}, Help: "only this status"},
		}},
		run: runConnectionsList,
	})
	register(&command{
		name:     "connections show",
		summary:  "Show one connection by id or label",
		examples: []string{"kelso connections show github-org", "kelso connections show con_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}},
		run: func(ctx context.Context, inv *invocation) error {
			s, err := inv.open()
			if err != nil {
				return err
			}
			r, err := s.api().GetConnectionWithResponse(ctx, inv.str("connection"))
			if err := check(r, err, http.StatusOK); err != nil {
				return err
			}
			if err := inv.print(r.JSON200, nil); err != nil {
				return err
			}
			inv.noteConnections(*r.JSON200)
			inv.noteHistory(*r.JSON200)
			return nil
		},
	})
	register(&command{
		name:    "connections check",
		summary: "Check a connection's stored credential now: the broker probes the account with it; nothing is stored",
		examples: []string{
			"kelso connections check github-org",
			"kelso connections check con_… --slot default --json",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "slot", Kind: argv.String, Help: `credential slot to probe (default "default")`},
		}},
		run: runCheck,
	})
	register(&command{
		name: "connections create",
		summary: "Create a connection on a broker of a group (passkey step-up); a self-hosted service's host is confirmed in the web admin " +
			"or created on the broker host",
		examples: []string{
			"kelso connections create --group home --connector github --label work-github --shortcut approve-writes",
			"kelso connections create --group home --connector atlassian --config host=acme.atlassian.net --label work-jira",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "group", Kind: argv.String, Required: true, Help: "broker group, by its name or id"},
			{Name: "connector", Kind: argv.String, Required: true, Help: "connector id, e.g. github or jira"},
			{Name: "major", Kind: argv.Int, Help: "connector major (default: the newest the gateway knows)"},
			{Name: "label", Kind: argv.String, Required: true, Help: "label agents use (a-z, 0-9, -)"},
			{Name: "config", Kind: argv.Each, Help: "the connector's config, key=value (e.g. host=acme.atlassian.net): it decides where the credential is sent"},
			{Name: "scope", Kind: argv.String, Values: []string{"shared", "personal"}, Help: "who can use it (default: personal while you are the workspace's only member, else shared)"},
			{Name: "shortcut", Kind: argv.String, Values: shortcutNames, Help: "permission shortcut for this connection (default: the workspace's permission settings)"},
			{Name: "owner", Kind: argv.String, Help: "owner of a personal connection (default: you)"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runCreate,
	})
	register(&command{
		name:    "connections adopt",
		summary: "Adopt a connection a broker's local operator created (passkey step-up); its ceiling and fence stay as stored",
		examples: []string{
			"kelso connections adopt con_… --label github-org --scope shared --shortcut approve-writes",
			"kelso connections adopt con_… --label my-gmail --scope personal --shortcut read-only --owner usr_…",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "label", Kind: argv.String, Required: true, Help: "label agents use (a-z, 0-9, -)"},
			{Name: "scope", Kind: argv.String, Required: true, Values: []string{"shared", "personal"}, Help: "who can use it"},
			{Name: "shortcut", Kind: argv.String, Values: shortcutNames, Help: "permission shortcut for this connection (default: the workspace's permission settings)"},
			{Name: "owner", Kind: argv.String, Help: "owner of a personal connection"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runAdopt,
	})
	register(&command{
		name:    "connections rename",
		summary: "Rename a connection (passkey step-up); the policy moves to the new label, the old one stays reserved",
		examples: []string{
			"kelso connections rename work --label work-github",
			"kelso connections rename con_… --label team-slack --no-browser",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "label", Kind: argv.String, Required: true, Help: "the new label (a-z, 0-9, -); tokens and agent configs naming the old one stop matching"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runRename,
	})
	register(&command{
		name:    "connections credential",
		summary: "Seal a credential to the connection's broker and store it there; the gateway never sees it",
		examples: []string{
			"kelso connections credential github-org --sas E01G6-7JDGP-NMGWF-B3K2C < token.txt",
			"kelso connections credential github-org --rotate",
			"kelso connections credential github-org --slot app --client-id Iv1.0123456789abcdef < client-secret.txt",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "connection", Required: true}}, Flags: []argv.Flag{
			{Name: "slot", Kind: argv.String, Help: `credential slot (default "default"; "app" for the OAuth app's client secret, with --client-id; "mcp_app" for that of the MCP servers' own sign-in)`},
			{Name: "client-id", Kind: argv.String, Help: `the OAuth app's client id (slots app and mcp_app); setting the app on the broker host is stricter: the secret never passes through the gateway`},
			{Name: "rotate", Kind: argv.Bool, Help: "replace the current credential"},
			{Name: "sas", Kind: argv.String, Help: "the short authentication string `kelso-broker join` printed for this broker"},
			{Name: "pin-tools", Kind: argv.Bool, Help: "when the connector has a vendor MCP server, pin all the tools it lists now (one passkey step-up)"},
			{Name: "no-browser", Kind: argv.Bool, Help: "don't open a browser for the passkey step"},
		}},
		run: runCredentialPut,
	})
}

func runConnectionsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	params := &api.ListConnectionsParams{}
	if st := inv.str("status"); st != "" {
		cs := api.ConnectionStatus(st)
		params.Status = &cs
	}
	var all []api.Connection
	for {
		r, err := s.api().ListConnectionsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > 10000 {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	if all == nil {
		all = []api.Connection{}
	}
	if err := inv.print(all, connectionColumns); err != nil {
		return err
	}
	inv.noteConnections(all...)
	return nil
}

// noteConnections warns, on stderr, about what the gateway marks on a connection (14 Shared and personal
// connections): a shared connection holding a person's token that the workspace doesn't allow (person_token_shared:
// its calls are refused), and a token that belongs to the service's administrator (a Mattermost system admin: it
// reads and can change everything on the server; a warning only).
func (inv *invocation) noteConnections(conns ...api.Connection) {
	for _, c := range conns {
		if c.NoAccess != nil && *c.NoAccess {
			inv.note("%s: you see this connection by your role, but can't use it: it is another person's, or shared with members who don't include you.", c.Label)
		}
		if c.PersonTokenShared != nil && *c.PersonTokenShared {
			inv.note("refused: %s: this shared connection holds a person's token, which the workspace doesn't allow; its calls and events are refused (person_token_shared). Connect the account as the person's own (scope personal), use a bot's token, or allow it: kelso workspace set --shared-person-accounts true",
				c.Label)
		}
		if c.AccountAdmin == nil || !*c.AccountAdmin {
			continue
		}
		who := ""
		if c.AccountLabel != nil && *c.AccountLabel != "" {
			who = " (" + *c.AccountLabel + ")"
		}
		inv.note("warning: %s: the token's account%s is a %s administrator; it can read and change everything on the server. Prefer an account that isn't an admin.",
			c.Label, who, c.Connector)
	}
}

// noteHistory says, before somebody tries, why histories or Socket Mode events are unavailable on c.
func (inv *invocation) noteHistory(c api.Connection) {
	if c.Abilities != nil && c.Abilities.SocketModeEvents != nil && c.Abilities.SocketModeEvents.Detail != nil {
		inv.note("%s: %s", c.Label, *c.Abilities.SocketModeEvents.Detail)
	}
	inv.noteAgents(c)
	if c.Abilities == nil || c.Abilities.History == nil {
		return
	}
	h := c.Abilities.History
	if h.Possible && h.Permitted || h.Detail == nil {
		return
	}
	inv.note("%s: whole histories can't be read here: %s.", c.Label, *h.Detail)
}

// noteAgents says what a rule of the service's provider about AI agents means on c: what agents lose and what is still to do.
func (inv *invocation) noteAgents(c api.Connection) {
	if c.Abilities == nil || c.Abilities.Agents == nil {
		return
	}
	a := c.Abilities.Agents
	inv.note("%s: %s", c.Label, a.Detail)
	if lost := agentsLose(a); lost != "" {
		inv.note("%s: %s", c.Label, lost)
	}
	if a.NextStep != nil {
		inv.note("%s: the sign-in for agents is missing. %s", c.Label, *a.NextStep)
	}
}

func agentsLose(a *api.ConnectionAgents) string {
	var what []string
	for _, o := range a.ApiOnly {
		what = append(what, o.Op)
	}
	for _, w := range a.Watches {
		what = append(what, "the watch "+w)
	}
	if a.RawRequests {
		what = append(what, "raw requests")
	}
	if len(what) == 0 {
		return ""
	}
	when := "From then on agents"
	if a.InForce {
		when = "Agents"
	}
	return when + " can't use here what kelso has only by the API: " + strings.Join(what, ", ") + "."
}

func runAdopt(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.ConnectionAdopt{
		Label: inv.str("label"),
		Scope: api.ConnectionAdoptScope(inv.str("scope")),
	}
	shortcut := "the workspace's permissions"
	if sc := inv.str("shortcut"); sc != "" {
		v := api.Shortcut(sc)
		body.Shortcut, shortcut = &v, sc
	}
	if o := inv.str("owner"); o != "" {
		body.Owner = &o
	}
	if body.Scope == api.ConnectionAdoptScopePersonal && body.Owner == nil {
		return clierr.Usage("--owner is required for a personal connection")
	}
	conn, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	// The adoption names the broker record it adopts, the one the gateway shows now: the step-up shows that
	// record's fence, and a record the broker host replaces before the adoption applies is refused.
	cur, err := s.api().GetConnectionWithResponse(ctx, conn)
	if err := check(cur, err, http.StatusOK); err != nil {
		return err
	}
	if cur.JSON200.RecordDigest == nil {
		return clierr.New("conflict", clierr.ExitDenied, "the broker hasn't reported this connection's record yet", "retry once it has")
	}
	body.Record = *cur.JSON200.RecordDigest
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/adopt",
		map[string]string{"connection": conn}, body,
		fmt.Sprintf("Adopt connection %s as %q (%s, %s)", conn, body.Label, body.Scope, shortcut))
	if err != nil {
		return err
	}
	r, err := s.admin().AdoptConnectionWithResponse(ctx, conn, &api.AdoptConnectionParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}

// selfHostedHint is what to do when the gateway can't hand an owner confirmation to the browser (an older gateway):
// an owner confirms it in the web admin, or the broker host creates it.
const selfHostedHint = "an owner confirms this connection with a passkey in the web admin " +
	"(Connections, New connection), or the broker host creates it: kelso-broker connection add"

// selfHosted reports whether the connector list says the config names a host that isn't well-known: the gateway
// would refuse it without an owner confirmation (26), so the CLI asks for one before the step-up. When the list
// doesn't say (nil: it couldn't be read), the gateway decides.
func selfHosted(list *api.ConnectorList, body api.ConnectionCreate) bool {
	if body.Config == nil || list == nil {
		return false
	}
	for _, it := range list.Items {
		if it.BrokerGroup != body.BrokerGroup || it.Connector != body.Connector || it.Config == nil || it.Fence == nil {
			continue
		}
		for _, f := range *it.Config {
			if !slices.ContainsFunc(*it.Fence, func(t string) bool { return strings.Contains(t, "{config."+f.Name+"}") }) {
				continue
			}
			v := (*body.Config)[f.Name]
			if f.WellKnown == nil || !slices.ContainsFunc(*f.WellKnown, func(p string) bool { return manifest.MatchWellKnown(p, v) }) {
				return true
			}
		}
	}
	return false
}

func runCreate(ctx context.Context, inv *invocation) error {
	body := api.ConnectionCreate{BrokerGroup: inv.str("group"), Connector: inv.str("connector"), Label: inv.str("label")}
	if m, ok := inv.intFlag("major"); ok {
		body.Major = &m
	}
	if pairs, _ := inv.res.Values["config"].([]string); len(pairs) > 0 {
		cfg := map[string]string{}
		for _, p := range pairs {
			k, v, ok := strings.Cut(p, "=")
			if !ok || k == "" || v == "" {
				return clierr.Usage("--config takes key=value, e.g. --config host=acme.atlassian.net")
			}
			cfg[k] = v
		}
		body.Config = &cfg
	}
	if sc := inv.str("scope"); sc != "" {
		v := api.ConnectionCreateScope(sc)
		body.Scope = &v
	}
	if sc := inv.str("shortcut"); sc != "" {
		v := api.Shortcut(sc)
		body.Shortcut = &v
	}
	if o := inv.str("owner"); o != "" {
		body.Owner = &o
	}
	s, err := inv.open()
	if err != nil {
		return err
	}
	var list *api.ConnectorList
	byName := !strings.HasPrefix(body.BrokerGroup, "bgr_")
	if body.Config != nil || body.Scope == nil || byName {
		r, err := s.api().ListConnectorsWithResponse(ctx)
		if err := check(r, err, http.StatusOK); err == nil {
			list = r.JSON200
		} else if body.Scope == nil || byName {
			return err
		}
	}
	if byName { // a change names the group by its id; a member who may not list the groups learns them here
		id := ""
		for _, g := range list.BrokerGroups {
			if g.Name == body.BrokerGroup {
				id = g.Id
			}
		}
		if id == "" {
			return clierr.Usage("no broker group is named " + output.Clean(body.BrokerGroup) + "; `kelso brokers groups` shows their names and ids")
		}
		body.BrokerGroup = id
	}
	// The default is named in the request: were it left to the gateway, somebody joining before the create would turn a
	// personal connection into a shared one. An owner without a scope is the gateway's to refuse.
	if body.Scope == nil && body.Owner == nil {
		v := api.ConnectionCreateScope(list.DefaultScope)
		if v == "" { // an older gateway doesn't name its default, which is shared
			v = api.ConnectionCreateScopeShared
		}
		if !v.Valid() {
			return fmt.Errorf("the gateway's default scope %q isn't one this CLI knows: name one with --scope", v)
		}
		body.Scope = &v
		inv.note("scope: %s", v)
	}
	if selfHosted(list, body) {
		return inv.createConfirmed(ctx, s, body)
	}
	summary := fmt.Sprintf("Create connection %q (%s) in group %s", body.Label, body.Connector, inv.str("group"))
	if body.Config != nil {
		keys := slices.Sorted(maps.Keys(*body.Config))
		for _, k := range keys {
			summary += fmt.Sprintf(", %s %s", k, (*body.Config)[k])
		}
	}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections", nil, body, summary)
	if err != nil {
		return err
	}
	key := newIdempotencyKey()
	r, err := s.admin().CreateConnectionWithResponse(ctx, &api.CreateConnectionParams{IdempotencyKey: &key, KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusCreated); err != nil {
		// A host the list didn't flag, or a confirmed broker (27): the gateway asks for an owner confirmation.
		var p *kelso.Problem
		if errors.As(err, &p) && (p.Refusal == brokerlocal.CodeFenceRequiresLocal || p.Refusal == brokerlocal.CodeConfirmationRequired) {
			return inv.createConfirmed(ctx, s, body)
		}
		return approversProblem(err)
	}
	return inv.print(r.JSON201, connectionColumns)
}

// checkColumns is a check's outcome: the health and when, the failure code, and the account the probe saw.
var checkColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "LABEL", Path: "label"}, {Header: "HEALTH", Path: "health"},
	{Header: "CHECKED", Path: "health_checked_at"}, {Header: "CODE", Path: "health_code"}, {Header: "ACCOUNT", Path: "account_label"},
	{Header: "SERVER", Path: "account_host"},
}

func runCheck(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	body := api.ConnectionCheck{}
	if sl := inv.str("slot"); sl != "" {
		body.Slot = &sl
	}
	conn, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	r, err := s.admin().CheckConnectionWithResponse(ctx, conn, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	if err := inv.print(r.JSON200, checkColumns); err != nil {
		return err
	}
	if sc := r.JSON200.SlotCheck; sc != nil {
		code := ""
		if sc.Code != nil {
			code = " (" + *sc.Code + ")"
		}
		switch sc.State {
		case api.ConnectionSlotCheckStateStored:
			inv.note("slot %s: a credential is stored and was entered for the server the connection uses. Whether the service accepts it isn't known from this check; the health above is that of the connection's own credential.", sc.Slot)
		case api.ConnectionSlotCheckStateAccepted:
			inv.note("slot %s: the service accepted the credential; the health above is that of the connection's own credential.", sc.Slot)
		case api.ConnectionSlotCheckStateOffline:
			inv.note("slot %s: the broker could not be reached%s; the health above is that of the connection's own credential.", sc.Slot, code)
		default:
			inv.note("slot %s: the credential can't be used%s; the health above is that of the connection's own credential.", sc.Slot, code)
		}
	}
	inv.noteConnections(*r.JSON200)
	return nil
}

func runRename(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	conn, err := inv.connectionID(ctx, s, inv.str("connection"))
	if err != nil {
		return err
	}
	body := api.ConnectionRename{Label: inv.str("label")}
	hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/rename",
		map[string]string{"connection": conn}, body, fmt.Sprintf("Rename connection %s to %q", inv.str("connection"), body.Label))
	if err != nil {
		return err
	}
	r, err := s.admin().RenameConnectionWithResponse(ctx, conn, &api.RenameConnectionParams{KelsoStepUp: &hdr}, body)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(r.JSON200, nil)
}

// runCredentialPut is "Token pasted in the CLI" (06 Putting a credential in): the CLI verifies the broker's keys
// itself, seals the secret to the broker's X25519 key bound to workspace, broker, connection and slot, and sends only
// the sealed blob.
func runCredentialPut(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	conn := inv.str("connection")
	slot := inv.str("slot")
	if slot == "" {
		slot = "default"
	}
	clientID := inv.str("client_id")
	switch {
	case brokerlocal.IsAppSlot(slot) && !brokerlocal.ValidClientID(clientID):
		return clierr.Usage(`slot ` + slot + ` takes the OAuth app's --client-id (printable, no spaces) and its client secret on standard input`)
	case !brokerlocal.IsAppSlot(slot) && clientID != "":
		return clierr.Usage(`--client-id goes with --slot app or mcp_app`)
	}
	if s.trust == nil || s.cfg.GatewayIdentity == "" {
		return clierr.New("no_gateway_pin", clierr.ExitDenied, "no pinned gateway identity to check the broker against", "sign in again with `kelso login` over https")
	}
	// The seal target must be for the connection the user named. A label is resolved to its id first, and the id is
	// shown, so a gateway can't send the credential to another connection on the same broker.
	connID, err := inv.connectionID(ctx, s, conn)
	if err != nil {
		return err
	}
	fetch := func() (api.SealTarget, error) {
		r, err := s.admin().GetSealTargetWithResponse(ctx, connID, &api.GetSealTargetParams{Slot: &slot})
		if err := check(r, err, http.StatusOK); err != nil {
			return api.SealTarget{}, err
		}
		return *r.JSON200, nil
	}
	target, err := fetch()
	if err != nil {
		return err
	}
	if target.Connection != connID {
		return clierr.New("broker_mismatch", clierr.ExitDenied, "the gateway returned a seal target for another connection",
			"do not put credentials through this gateway until it is checked")
	}
	// The gateway identity as this client verified it on its own connection (never from the seal target): the
	// broker's join_gid must be it or an ancestor of it on the verified chain.
	last := s.trust.Last()
	if last == nil {
		return clierr.New(gwtrust.CodeBindingMissing, clierr.ExitDenied, "the gateway connection was not verified", "")
	}
	gwID := seal.Gateway{Pinned: last.Checked.GID, IdentityPub: last.Checked.IdentityPub, Chain: last.Discovery.IdentityChain}
	var pin *seal.Pin
	if p, ok := s.cfg.Pins[target.Broker]; ok {
		pin = &p
	}
	wantSAS := inv.str("sas")
	if wantSAS == "" && pin == nil {
		if !inv.env.StdinTTY {
			return clierr.New("broker_unpinned", clierr.ExitDenied, "this broker isn't pinned yet",
				"pass --sas with the string `kelso-broker join` printed on the broker host")
		}
	}
	verified, err := seal.Default.Verify(target, gwID, connID, wantSAS, pin)
	again := errors.Is(err, seal.ErrJoinedAgain)
	if again && !inv.env.StdinTTY {
		return clierr.New("broker_unpinned", clierr.ExitDenied, "this broker joined again since it was pinned",
			"pass --sas with the string `kelso-broker join` printed on the broker host the last time")
	}
	if err != nil && wantSAS == "" && (pin == nil || again) {
		// Interactive first use, or the first since it joined again: the operator types the string the broker printed.
		verified, err = inv.confirmSAS(ctx, target, gwID, connID, pin)
	}
	if err != nil {
		return clierr.New("broker_mismatch", clierr.ExitDenied, err.Error(), "do not put credentials through this gateway until the broker is checked")
	}
	// Shown before the secret is typed: the blob is sealed for these servers, and the broker refuses it for any other.
	to := strings.Join(verified.Servers(slot), " and ")
	if files := verified.FileServers(slot); len(files) > 0 {
		to += ", and also sends it to " + strings.Join(files, " and ") + " for files"
	}
	inv.note("Connection %s sends this credential only to %s.", conn, to)
	secret, err := inv.readSecret(ctx, "credential", "Credential (input hidden): ")
	if err != nil {
		return err
	}
	defer clear(secret)
	op := "put"
	if inv.flag("rotate") {
		op = "rotate"
	}
	// put seals for a target fetched after the typing, because the broker's number in it is good for a few minutes only. The
	// confirmation is for exactly these sealed bytes. The last time, nothing needs the secret once it is sealed, and the person
	// may take long to confirm.
	put := func(last bool) (*api.PutConnectionCredentialResponse, error) {
		fresh, err := fetch()
		if err != nil {
			return nil, err
		}
		if verified, err = seal.Default.Again(verified, fresh, gwID); err != nil {
			return nil, clierr.New("broker_mismatch", clierr.ExitDenied, err.Error(), "check the connection, then run the command again")
		}
		var blob []byte
		if brokerlocal.IsAppSlot(slot) {
			// The client id is sealed with the secret, so the gateway can't pair the secret with another app.
			blob, err = seal.Default.SealApp(verified, slot, clientID, secret)
		} else {
			blob, err = seal.Default.Seal(verified, slot, secret)
		}
		if last {
			clear(secret)
		}
		if err != nil {
			return nil, err
		}
		body := api.PutConnectionCredentialJSONRequestBody{Broker: verified.Broker, Slot: slot, Op: api.PutConnectionCredentialJSONBodyOp(op),
			Sealed: base64.RawURLEncoding.EncodeToString(blob), Number: base64.RawURLEncoding.EncodeToString(verified.Number)}
		hdr, err := inv.stepUp(ctx, s, http.MethodPost, "/v1/admin/connections/{connection}/credentials",
			map[string]string{"connection": connID}, body,
			fmt.Sprintf("Store a credential (%s, slot %s) for connection %s (%s) on broker %s", op, slot, conn, verified.Connection, verified.Broker))
		if err != nil {
			return nil, err
		}
		pr, err := s.admin().PutConnectionCredentialWithResponse(ctx, connID, &api.PutConnectionCredentialParams{KelsoStepUp: &hdr}, body)
		return pr, check(pr, err, http.StatusOK)
	}
	pr, err := put(false)
	if p, ok := errors.AsType[*kelso.Problem](err); ok && p.Refusal == grant.RefusalEntryEnded {
		inv.note("The credential was not stored: it took too long, or something changed at the connection meanwhile. Confirm once more to store it now.")
		pr, err = put(true)
	}
	clear(secret) // the questions below can wait for long
	if err != nil {
		return err
	}
	if s.cfg.Pins == nil {
		s.cfg.Pins = map[string]seal.Pin{}
	}
	// A new pin is saved, also for a broker that joined again. A pin made before ADR-0025 gains the join_gid and join token
	// id the target just verified with, so later uses check them too.
	if np := verified.Pin(); s.cfg.Pins[verified.Broker] != np {
		s.cfg.Pins[verified.Broker] = np
		if err := s.store.Save(s.cfg); err != nil {
			inv.note("warning: could not save the broker pin: %v", err)
		}
	}
	if err := inv.print(pr.JSON200, nil); err != nil {
		return err
	}
	if brokerlocal.IsAppSlot(slot) {
		return nil
	}
	// The add-connection flow's last step (design 31 Custom MCP servers): the tools, pinned in the same confirmation.
	return inv.offerMCPPins(ctx, s, connID)
}

// confirmSAS asks the operator, on a terminal, for the string `kelso-broker join` printed and compares it with the
// one recomputed here. The CLI doesn't show its own string first, so the operator can't just echo it back.
// pin is the broker's pin when it joined again since; its keys must be the pinned ones all the same.
func (inv *invocation) confirmSAS(ctx context.Context, target api.SealTarget, gw seal.Gateway, connID string, pin *seal.Pin) (*seal.Target, error) {
	if pin == nil {
		inv.note("Broker %s (for connection %s) is not pinned yet.", target.Broker, connID)
	} else {
		inv.note("Broker %s (for connection %s) joined again since it was pinned.", target.Broker, connID)
	}
	inv.note("Type the short authentication string `kelso-broker join` printed on the broker host the last time:")
	line, err := readLineContext(ctx, inv.env.Stdin)
	if err != nil {
		return nil, err
	}
	line = strings.TrimSpace(line)
	if line == "" {
		return nil, errors.New("no short authentication string entered")
	}
	return seal.Default.Verify(target, gw, connID, line, pin)
}

// readLineContext reads one line of at most 256 bytes; it returns when ctx is cancelled (Ctrl-C) even while the read
// blocks.
func readLineContext(ctx context.Context, r io.Reader) (string, error) {
	type res struct {
		line string
		err  error
	}
	ch := make(chan res, 1)
	go func() {
		line, err := bufio.NewReader(io.LimitReader(r, 256)).ReadString('\n')
		if errors.Is(err, io.EOF) {
			err = nil
		}
		ch <- res{line, err}
	}()
	select {
	case v := <-ch:
		return v.line, v.err
	case <-ctx.Done():
		return "", ctx.Err()
	}
}

// connectionID resolves a connection id or label to the id.
func (inv *invocation) connectionID(ctx context.Context, s *session, conn string) (string, error) {
	if strings.HasPrefix(conn, "con_") {
		return conn, nil
	}
	r, err := s.api().GetConnectionWithResponse(ctx, conn)
	if err := check(r, err, http.StatusOK); err != nil {
		return "", err
	}
	if r.JSON200.Label != conn || !strings.HasPrefix(r.JSON200.Id, "con_") {
		return "", clierr.New("broker_mismatch", clierr.ExitDenied, "the gateway resolved the label to another connection", "")
	}
	inv.note("connection %s is %s", output.Clean(conn), r.JSON200.Id)
	return r.JSON200.Id, nil
}

// readSecret reads a secret, what names it in messages: from the terminal without echo, after prompt, or the whole of
// stdin. It is never a flag, because command lines are visible to other users of the machine. Every secret the CLI
// reads goes through here, so --propose refuses before anything is read: a change set is shown to its reviewers and
// kept, and a secret, even sealed, is never recorded in one.
func (inv *invocation) readSecret(ctx context.Context, what, prompt string) ([]byte, error) {
	if inv.proposing() {
		return nil, clierr.New("change_set_not_allowed", clierr.ExitDenied,
			"--propose can't record the "+what+": the draft and the change set would keep it", "run the command without --propose")
	}
	var b []byte
	if inv.env.StdinTTY && inv.env.ReadSecret != nil {
		var err error
		if b, err = inv.env.ReadSecret(ctx, prompt); err != nil {
			return nil, clierr.Usage("cannot read the " + what + " from the terminal")
		}
	} else {
		// Through the command's one reader of standard input, so a secret and a `key@=-` argument can't both claim it.
		var err error
		if b, err = inv.stdin.Read("the " + what); err != nil {
			return nil, err
		}
	}
	if len(b) > maxSecret {
		clear(b)
		return nil, clierr.Usage("the " + what + " is larger than 64 KiB")
	}
	b = bytes.TrimRight(b, "\r\n")
	if len(b) == 0 {
		return nil, clierr.Usage("no " + what + " on standard input")
	}
	return b, nil
}

// stepUp gets a passkey assertion bound to the exact request (05 Step-up) through the browser hand-off and returns
// the Kelso-Step-Up header value.
func (inv *invocation) stepUp(ctx context.Context, s *session, method, route string, params map[string]string, body any, summary string) (string, error) {
	return inv.stepUpIfMatch(ctx, s, method, route, params, body, "", summary)
}

// stepUpIfMatch is stepUp for a request sent with If-Match ifMatch, which the step-up binds as expected_version.
func (inv *invocation) stepUpIfMatch(ctx context.Context, s *session, method, route string, params map[string]string, body any, ifMatch, summary string) (string, error) {
	if inv.proposing() {
		return "", nil // recorded for a change set, whose one touch covers it (cmd_changesets.go)
	}
	// Every step-up the CLI asks for guards an admin request, which only the top level may make: don't ask for a
	// passkey the gateway would then refuse to use.
	if !s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
		// In a setup mode that covers this agent, the touch that opened the mode is the step-up of every change on
		// the allowlist (30 Agent-driven setup): send it without one and let the gateway decide what the mode covers.
		if inv.inSetupMode(ctx, s) {
			return "", nil
		}
		return "", clierr.New("insufficient_scope", clierr.ExitDenied, "this change needs the top level",
			"run `kelso login --admin` (a passkey in the browser, 15 minutes), then run the command again")
	}
	return inv.confirmAs(ctx, s, asTop(s), method, route, params, body, ifMatch, summary)
}

// confirmer is the login that asks for a confirmation and then makes the request: a confirmation holds for that one alone.
type confirmer struct {
	api    *api.ClientWithResponses
	status func(ctx context.Context, id string) (*kelso.StepUpStatus, error)
	ended  func(ctx context.Context) error // why the confirmation isn't found any more, nil if not because of the login
}

func asTop(s *session) confirmer {
	return confirmer{api: s.admin(), status: s.client.StepUpStatus, ended: func(ctx context.Context) error {
		if s.client.HasTopLevel(ctx, kelso.ResourceAPI) {
			return nil
		}
		return clierr.New("step_up_required", clierr.ExitDenied, "the top-level sign-in expired before the step-up finished",
			"run kelso login --admin again, then retry")
	}}
}

// asSelf confirms with the CLI's own login, for what needs no top level.
func asSelf(s *session) confirmer {
	return confirmer{api: s.api(), status: s.client.OwnStepUpStatus, ended: func(context.Context) error { return nil }}
}

// confirmationRanOut is a confirmation that nobody gave in time. Nothing was denied, so a command may ask for a new one.
type confirmationRanOut struct{ error }

func (e confirmationRanOut) Unwrap() error { return e.error }

func ranOut(what string) error {
	return confirmationRanOut{clierr.New("step_up_required", clierr.ExitDenied, what, "run the command again")}
}

func (inv *invocation) confirmAs(ctx context.Context, s *session, by confirmer, method, route string, params map[string]string, body any,
	ifMatch, summary string) (string, error) {
	generic, err := output.Normalize(body)
	if err != nil {
		return "", err
	}
	// The hash binds the workspace the request is for: the session's, as GET /v1/me names it.
	me, err := by.api.GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return "", err
	}
	wsp := me.JSON200.Workspace
	hash, err := kelso.StepUpRequestHash(kelso.StepUpRequest{Workspace: wsp, Method: method, Route: route, Params: params, Body: generic, ExpectedVersion: ifMatch})
	if err != nil {
		return "", err
	}
	// Printed in full (shown): the person sees everything they confirm. The options request carries at most 500
	// characters (maxLength counts characters); the gateway derives its own summary anyway.
	shown := summary
	if r := []rune(summary); len(r) > 500 {
		summary = string(r[:500])
	}
	// The gateway recomputes request_hash from request and derives the summary itself; summary is still required by
	// the schema but ignored.
	sreq := api.StepUpRequest{Workspace: wsp, Method: api.StepUpRequestMethod(method), Route: route, Body: generic}
	if ifMatch != "" {
		sreq.ExpectedVersion = &ifMatch
	}
	if len(params) > 0 {
		p := maps.Clone(params)
		sreq.Params = &p
	}
	r, err := by.api.StepUpOptionsWithResponse(ctx, nil, api.StepUpOptionsJSONRequestBody{RequestHash: hash, Request: sreq, Summary: summary})
	if err := check(r, err, http.StatusOK); err != nil {
		// A workspace that confirms through its identity provider refuses a passkey step-up (ADR-0027 §1): the
		// step-up is then a confirmation challenge confirmed at the provider (§2.6).
		var p *kelso.Problem
		if errors.As(err, &p) && p.Code == "confirmation_method_mismatch" {
			return inv.stepUpUpstream(ctx, s, by, hash, sreq, shown)
		}
		return "", err
	}
	cid := r.JSON200.ChallengeId
	link := s.client.BaseURL() + "/step-up/" + url.PathEscape(cid)
	inv.note("Confirm with your passkey: %s\n  %s", output.Clean(shown), link)
	if inv.env.StdoutTTY || inv.env.StdinTTY {
		inv.qr(link)
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(link)
	}
	// The gateway says when the confirmation has expired; this only ends the wait for one that never does.
	deadline := inv.env.Now().Add(15 * time.Minute)
	for {
		if err := inv.env.Sleep(ctx, 2*time.Second); err != nil {
			return "", err
		}
		st, err := by.status(ctx, cid)
		var p *kelso.Problem
		if errors.As(err, &p) && p.Code == "step_up_denied" {
			return "", clierr.New("step_up_denied", clierr.ExitDenied, "the passkey step was denied in the browser; nothing was changed",
				"if you didn't run this command, sign out the device that did (kelso devices list, kelso devices revoke) and tell your administrator")
		}
		if errors.As(err, &p) && p.Code == "not_found" {
			// The hand-off is bound to the login that asked, which may have ended (expired or revoked) while waiting.
			if err := by.ended(ctx); err != nil {
				return "", err
			}
			return "", clierr.New("step_up_required", clierr.ExitDenied, "this gateway has no passkey hand-off for the CLI",
				"make this change in the web admin")
		}
		if err != nil {
			return "", err
		}
		switch st.Status {
		case kelso.StepUpCompleted:
			a, err := json.Marshal(st.Assertion)
			if err != nil {
				return "", err
			}
			return base64.RawURLEncoding.EncodeToString(a), nil
		case kelso.StepUpExpired:
			return "", ranOut("the passkey step expired")
		case kelso.StepUpConsumed:
			return "", clierr.New("step_up_required", clierr.ExitDenied, "the passkey step "+st.Status, "run the command again")
		}
		if !inv.env.Now().Before(deadline) {
			return "", ranOut("the passkey step was not completed")
		}
	}
}
