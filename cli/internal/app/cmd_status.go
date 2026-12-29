package app

import (
	"context"
	"sort"

	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/resolve"
)

// `kelso status` (24 Choosing the profile): which profile this command would run as and which rule chose it, the
// folder entry and its note, the accounts per service with the default that applies here and why, and folder
// entries whose directory doesn't exist. Agents run it first.

func init() {
	register(&command{
		name:    "status",
		summary: "Show the profile in use here, the rule that chose it, the folder entry and the accounts",
		examples: []string{
			"kelso status",
			"kelso status --folder ~/work/acme",
			"kelso status --profile acme --json",
		},
		run: runStatus,
	})
}

// accountRow is one account of the profile as `kelso status` and `kelso account list` show it.
type accountRow struct {
	Service     string `json:"service"`
	Ref         string `json:"ref"`
	ID          string `json:"id"`
	Label       string `json:"label,omitempty"`
	Alias       string `json:"alias,omitempty"`
	Identity    string `json:"identity,omitempty"`
	Kind        string `json:"kind,omitempty"` // person, bot, or empty when unknown
	Scope       string `json:"scope,omitempty"`
	Status      string `json:"status,omitempty"`
	Default     bool   `json:"default,omitempty"`
	DefaultFrom string `json:"default_from,omitempty"` // env, folder or profile
	InFocus     bool   `json:"in_focus"`
}

var accountColumns = []output.Column{
	{Header: "SERVICE", Path: "service"}, {Header: "ACCOUNT", Path: "ref"}, {Header: "ID", Path: "id"},
	{Header: "IDENTITY", Path: "identity"}, {Header: "KIND", Path: "kind"}, {Header: "SCOPE", Path: "scope"}, {Header: "STATUS", Path: "status"},
	{Header: "DEFAULT", Path: "default_from"},
}

// accountRows lists the profile's visible connections with the view's defaults and focus.
func accountRows(r resolve.Resolved, conns []resolve.Connection) []accountRow {
	out := make([]accountRow, 0, len(conns))
	for _, c := range conns {
		row := accountRow{Service: c.Service, Ref: r.Accounts.Ref(c), ID: c.ID, Label: c.Label, Identity: c.Identity, Kind: c.Kind,
			Scope: c.Scope, Status: c.Status, InFocus: r.View.AllowsService(c.Service) && r.View.AllowsAccount(c.ID)}
		for al, id := range r.Accounts.Aliases[c.Service] {
			if id == c.ID {
				row.Alias = al
			}
		}
		if id, from, ok := r.View.Default(c.Service); ok && id == c.ID {
			row.Default, row.DefaultFrom = true, string(from)
		}
		out = append(out, row)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Service != out[j].Service {
			return out[i].Service < out[j].Service
		}
		return out[i].Ref < out[j].Ref
	})
	return out
}

func runStatus(ctx context.Context, inv *invocation) error {
	res, err := inv.resolution(ctx)
	if err != nil {
		return err
	}
	r := *res
	out := map[string]any{
		"profile":  orNone(r.Profile.Name),
		"kind":     string(r.Profile.Kind),
		"rule":     string(r.Rule),
		"gateway":  r.Profile.Gateway,
		"dir":      r.Client.Dir,
		"work_dir": r.WorkDir,
	}
	if r.Profile.Parent != "" {
		out["parent"] = r.Profile.Parent
	}
	if r.OverridesDefault != "" {
		out["overrides_default"] = r.OverridesDefault
	}
	if f := r.Folder; f != nil {
		folder := map[string]any{"path": f.Path, "dir": f.Dir, "profiles": f.Profiles}
		if f.Default != "" {
			folder["default"] = f.Default
		}
		if f.Note != "" {
			folder["note"] = f.Note
		}
		out["folder"] = folder
	} else {
		out["folder"] = nil
	}
	if r.Rule != resolve.RuleConfigDir {
		if cfg, _, err := inv.userConfig(ctx); err == nil {
			var inactive []string
			for _, e := range cfg.Entries {
				if !e.Active() {
					inactive = append(inactive, e.Folder.Path)
				}
			}
			if len(inactive) > 0 {
				out["inactive_folders"] = inactive
			}
		}
	}
	s, err := inv.openResolved(r)
	signedIn := err == nil
	if signedIn {
		if _, terr := s.tokens.Load(ctx); terr != nil && r.Profile.Kind != resolve.KindChild {
			signedIn = false
		}
	}
	out["signed_in"] = signedIn
	if signedIn {
		conns, err := r.Accounts.Source.Connections(ctx)
		if err != nil {
			return err
		}
		out["accounts"] = accountRows(r, conns)
	}
	if r.View.Defaults != nil {
		out["defaults"] = r.View.Defaults
	}
	return inv.print(out, nil)
}
