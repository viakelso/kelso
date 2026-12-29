package mcpserver

import (
	"context"
	"encoding/json"
	"slices"
	"sort"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/manifest"
)

// This file is the accounts part of the MCP shape (24 Accounts in MCP): the account argument of a tool whose service
// has several usable accounts, the choice of a call's account by the gateway's rules (routing.Accounts), and the
// account every result names.

// accountArg is the argument that names the account when several are usable; kelso_account when the op's input already
// has a property of that name.
const accountArg = "account"

// AccountChooser chooses a call's account by the rules of 24 Choosing the account for a call and describes the
// account of a call whose connection is known. *routing.Accounts implements it.
type AccountChooser interface {
	Choose(ctx context.Context, p core.Principal, req routing.AccountRequest) (routing.Account, error)
	Describe(ctx context.Context, p core.Principal, ref core.ConnectionRef, by routing.ChosenBy) (routing.Account, error)
}

// acct is one account (connection) an op version is visible on.
type acct struct {
	ref      string // <service>@<label>, or <service>@<id> without a label
	id       core.ConnectionID
	label    string
	identity string // the account at the service, cleaned; "" when unknown
	kind     string // "person", "bot", or "" when unknown
}

// serviceAccounts are a session's accounts of one service, sorted by reference, with the default that applies.
type serviceAccounts struct {
	Service     string   `json:"service"`
	Accounts    []acctJS `json:"accounts"`
	Default     string   `json:"default,omitempty"`      // the reference of the view's default, when usable here
	DefaultFrom string   `json:"default_from,omitempty"` // env, folder or profile
	// DefaultUnusable is the view's default for the service when no visible op can run on it: a call that names
	// no account is refused (never a fallback).
	DefaultUnusable string `json:"default_unusable,omitempty"`
}

type acctJS struct {
	Ref      string `json:"ref"`
	ID       string `json:"id"`
	Label    string `json:"label,omitempty"`
	Identity string `json:"identity,omitempty"`
	Kind     string `json:"kind,omitempty"`
}

// accountJSON is the account of a result: CallAccount of the REST API ({ref, id, label?, identity?, chosen_by}).
// chosen_by is left out only on the result of an approved call delivered by kelso_approval_wait, whose choice was
// reported when the call was held.
func accountJSON(a routing.Account) map[string]any {
	m := map[string]any{"ref": a.Ref, "id": string(a.Connection.ID)}
	if a.Connection.Label != "" {
		m["label"] = a.Connection.Label
	}
	if id := cleanIdentity(a.Identity); id != "" {
		m["identity"] = id
	}
	if a.Kind != "" {
		m["kind"] = a.Kind
	}
	if a.ChosenBy != "" {
		m["chosen_by"] = string(a.ChosenBy)
	}
	return m
}

// identities reads the accounts at the services (the broker's identity probe), by connection id; nil without a
// source. A failure only leaves identities out: they are display text.
func (sess *session) identities(ctx context.Context) map[core.ConnectionID]string {
	if sess.s.cfg.Identities == nil {
		return nil
	}
	ids, err := sess.s.cfg.Identities(ctx, sess.p.Workspace)
	if err != nil {
		sess.s.cfg.Log.WarnContext(ctx, "mcp account identities", "err", err)
		return nil
	}
	return ids
}

func refOf(c core.ConnectionRef) string { return routing.Ref(c) }

// connectionFor maps what an agent passed as the account (a reference from the enum, a label or an id, optionally
// service@-prefixed) to the connection to name in the account request. Anything else goes through as it is, and
// the gateway's rule 1 refuses it with the choices.
func (g *opGroup) connectionFor(named string) string {
	for _, a := range g.accts {
		if named == a.ref || named == string(a.id) || (a.label != "" && named == a.label) {
			return string(a.id)
		}
	}
	if rest, ok := strings.CutPrefix(named, g.service+"@"); ok && rest != "" {
		return rest
	}
	return named
}

// takeAccount takes the account argument arg out of args: "" when absent. With no argument (one account), args
// are the op's input, untouched: an op may have an account property of its own.
func takeAccount(args map[string]json.RawMessage, arg string) (string, bool) {
	if arg == "" {
		return "", true
	}
	raw, ok := args[arg]
	if !ok {
		return "", true
	}
	delete(args, arg)
	var s string
	if json.Unmarshal(raw, &s) != nil || s == "" {
		return "", false
	}
	return s, true
}

// account chooses the account of a call of g: the one named, else the view's default, else the only one
// (routing.Accounts.Choose). A refusal carries the choices.
func (sess *session) account(ctx context.Context, g *opGroup, named string) (routing.Account, error) {
	req := routing.AccountRequest{Op: g.def.Op.ID, Version: g.def.Op.Version, View: sess.view}
	if named != "" {
		req.Connection = g.connectionFor(named)
	}
	return sess.s.cfg.Accounts.Choose(ctx, sess.p, req)
}

// accountArgSchema is the account argument's schema: an enum of references whose description lists the accounts
// with their identities and the default that applies here (24 Accounts in MCP).
func accountArgSchema(g *opGroup) map[string]any {
	enum := make([]any, len(g.accts))
	for i, a := range g.accts {
		enum[i] = a.ref
	}
	var b strings.Builder
	b.WriteString(g.service)
	b.WriteString(" account.")
	if g.dflt != "" {
		b.WriteString(" Default here: " + g.dflt + " (" + g.dfltFrom + ").")
	} else {
		b.WriteString(" Required: no default applies here.")
	}
	var named []string
	for _, a := range g.accts {
		if a.identity != "" {
			named = append(named, a.ref+" = "+a.identity)
		}
	}
	if len(named) > 0 {
		b.WriteString(" " + strings.Join(named, ", ") + ".")
	}
	// The reserved references (24 How an account is named): service@me when one account is a person, service@bot when
	// one is a bot. A call names them and the gateway's rule 1 resolves them by kind.
	for _, r := range []struct{ ref, kind string }{{routing.RefMe, manifest.ActorPerson}, {routing.RefBot, manifest.ActorBot}} {
		ref := g.service + "@" + r.ref
		var only *acct
		n := 0
		for i, a := range g.accts {
			if a.kind == r.kind {
				only, n = &g.accts[i], n+1
			}
		}
		if n != 1 || slices.ContainsFunc(g.accts, func(a acct) bool { return a.ref == ref }) {
			continue
		}
		enum = append(enum, ref)
		who := only.ref
		if only.identity != "" {
			who += ", " + only.identity
		}
		if r.kind == manifest.ActorPerson {
			b.WriteString(" " + ref + ": you (" + who + "); messages are sent as you.")
		} else {
			b.WriteString(" " + ref + ": the bot (" + who + ").")
		}
	}
	return map[string]any{"type": "string", "enum": enum, "description": b.String()}
}

// accountsByService lists the session's accounts per service, with the default the view sets.
func (set *toolSet) accountsByService(v *view.View) []serviceAccounts {
	seen := map[string]map[string]acct{}
	for _, g := range set.groups {
		m := seen[g.service]
		if m == nil {
			m = map[string]acct{}
			seen[g.service] = m
		}
		for _, a := range g.accts {
			m[a.ref] = a
		}
	}
	services := make([]string, 0, len(seen))
	for s := range seen {
		services = append(services, s)
	}
	sort.Strings(services)
	out := make([]serviceAccounts, 0, len(services))
	for _, s := range services {
		sa := serviceAccounts{Service: s, Accounts: []acctJS{}}
		refs := make([]string, 0, len(seen[s]))
		for r := range seen[s] {
			refs = append(refs, r)
		}
		sort.Strings(refs)
		for _, r := range refs {
			a := seen[s][r]
			sa.Accounts = append(sa.Accounts, acctJS{Ref: a.ref, ID: string(a.id), Label: a.label, Identity: a.identity,
				Kind: a.kind})
		}
		if v != nil {
			if id, from, ok := v.Default(s); ok {
				sa.DefaultUnusable = id
				for _, a := range seen[s] {
					if string(a.id) == id {
						sa.Default, sa.DefaultFrom, sa.DefaultUnusable = a.ref, string(from), ""
					}
				}
				if sa.DefaultUnusable != "" {
					sa.DefaultFrom = string(from)
				}
			}
		}
		out = append(out, sa)
	}
	return out
}
