package app

import (
	"context"
	"errors"
	"net/http"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/cli/internal/profile"
	"viakelso.com/kelso/cli/internal/resolve"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Profiles (24 Profiles): every command runs as one profile, chosen by cli/internal/profile from
// KELSO_CONFIG_DIR, --profile, KELSO_PROFILE, the folder entry and config.toml. The profile's directory holds
// the state files of one login, so the rest of the CLI reads it as a single config directory.

// getenvLookup turns the program's Getenv into a lookup (an empty value reads as unset).
func (inv *invocation) lookupEnv(k string) (string, bool) {
	v := inv.env.Getenv(k)
	return v, v != ""
}

// interactive reports whether a person is at a terminal: only then may the CLI start a work session, sign in, or
// remove or edit settings (24 Work sessions).
func (inv *invocation) interactive() bool { return inv.env.StdinTTY }

// resolveInputs are the inputs of resolution: --profile and --folder as the command line gives them (before or
// after the command's own spec parsed them), the environment, the working directory and the terminal.
func (inv *invocation) resolveInputs() resolve.Inputs {
	cwd, _ := inv.getwd()
	return resolve.Inputs{Args: resolve.Args{Profile: inv.preGlobal("--profile"), Folder: inv.preGlobal("--folder"),
		Services: inv.services}, Env: inv.lookupEnv, Cwd: cwd, Interactive: inv.interactive()}
}

// resolverFor is the resolver of this run (Env.Resolver; nil: profiles in the user config). A profile resolver is
// given this run's notices and, withView, the connection listing that account references in the config and the
// environment need; without the view it needs no network. Another resolver (tests) is used as it is.
func (inv *invocation) resolverFor(withView bool) resolve.Resolver {
	pr, ok := inv.env.Resolver.(*profile.Resolver)
	if inv.env.Resolver != nil && !ok {
		return inv.env.Resolver
	}
	r := &profile.Resolver{Environ: inv.env.Environ}
	if ok {
		c := *pr
		r = &c
	}
	if r.Notice == nil {
		r.Notice = func(s string) { inv.note("%s", s) }
	}
	r.NoView = !withView
	if withView && r.Connections == nil {
		r.Connections = func(_ context.Context, res resolve.Resolved) (resolve.ConnectionSource, error) {
			return listedConnections{inv: inv, r: res}, nil
		}
	}
	return r
}

// resolveLocal resolves the profile without the view (no network): for every command that only needs the profile's
// directory. After resolution (with the view) it is that.
func (inv *invocation) resolveLocal() (resolve.Resolved, error) {
	if inv.resolved != nil {
		return *inv.resolved, nil
	}
	if inv.local != nil {
		return *inv.local, nil
	}
	r, err := inv.resolverFor(false).Resolve(inv.runCtx(), inv.resolveInputs())
	if err != nil {
		return resolve.Resolved{}, resolveErr(err)
	}
	inv.local = &r
	return r, nil
}

// resolution returns the profile, folder entry and view of the command, resolving once: account references turned
// into connection ids (which may list the profile's connections), and the catalog of the profile and view as the
// source of the command's own account references.
func (inv *invocation) resolution(ctx context.Context) (*resolve.Resolved, error) {
	if inv.resolved != nil {
		return inv.resolved, nil
	}
	res, err := inv.resolverFor(true).Resolve(ctx, inv.resolveInputs())
	if err != nil {
		return nil, resolveErr(err)
	}
	if res.Accounts.Source == nil {
		res.Accounts.Source = inv.catalogCache(&res)
	}
	inv.resolved = &res
	return inv.resolved, nil
}

// forgetResolution drops what resolution kept (after config.toml changed).
func (inv *invocation) forgetResolution() {
	inv.local, inv.resolved, inv.cache = nil, nil, nil
}

// resolveErr turns a resolution failure into the CLI's error: a resolve.Error with its code's exit status, choices
// and next commands (clierr.From); a config.toml the CLI refuses names `kelso config edit`.
func resolveErr(err error) error {
	var ce *profile.ConfigError
	switch {
	case errors.As(err, &ce):
		return clierr.New("config", clierr.ExitUsage, ce.Error(), "fix it with `kelso config edit`")
	case errors.Is(err, config.ErrPermissions):
		return configError(err)
	}
	var re *resolve.Error
	if errors.As(err, &re) {
		return clierr.From(re)
	}
	return err
}

// shellJoin quotes argv for POSIX sh.
func shellJoin(argv []string) string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if a != "" && strings.IndexFunc(a, func(r rune) bool {
			return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-_./@=:,+%", r)
		}) < 0 {
			out[i] = a
			continue
		}
		out[i] = "'" + strings.ReplaceAll(a, "'", `'\''`) + "'"
	}
	return strings.Join(out, " ")
}

// userConfig loads config.toml (moving a legacy login into profiles/default/ first, once).
func (inv *invocation) userConfig(ctx context.Context) (*profile.Config, profile.Paths, error) {
	p, err := profile.PathsFor(inv.env.Getenv)
	if err != nil {
		return nil, p, err
	}
	cfg, err := profile.Prepare(ctx, p, inv.env.Getenv, func(s string) { inv.note("%s", s) })
	if err != nil {
		return nil, p, resolveErr(err)
	}
	return cfg, p, nil
}

// listedConnections is the resolve.ConnectionSource of a resolved profile over GET /v1/connections.
type listedConnections struct {
	inv *invocation
	r   resolve.Resolved
}

func (l listedConnections) Connections(ctx context.Context) ([]resolve.Connection, error) {
	if conns, ok := l.inv.conns[l.r.Client.Dir]; ok {
		return conns, nil
	}
	s, err := l.inv.openResolved(l.r)
	if err != nil {
		return nil, err
	}
	conns, err := s.listConnections(ctx, false)
	if err != nil {
		return nil, err
	}
	if l.inv.conns == nil {
		l.inv.conns = map[string][]resolve.Connection{}
	}
	l.inv.conns[l.r.Client.Dir] = conns
	return conns, nil
}

// listConnections lists the connections the caller can use or, with removed, all they can see, removed ones included.
func (s *session) listConnections(ctx context.Context, removed bool) ([]resolve.Connection, error) {
	params := &api.ListConnectionsParams{}
	if removed {
		params.IncludeRemoved = &removed
	}
	var out []resolve.Connection
	for range 100 {
		r, err := s.api().ListConnectionsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return nil, err
		}
		for _, c := range r.JSON200.Items {
			if !removed && c.NoAccess != nil && *c.NoAccess {
				continue // seen by an owner's, admin's or auditor's role only: no call or agent can choose it
			}
			conn := resolve.Connection{ID: c.Id, Service: c.Connector, Label: c.Label, Scope: string(c.Scope), Status: string(c.Status)}
			conn.Identity = output.Clean(identityOf(c.AccountLabel, c.AccountContext))
			if c.Owner != nil {
				conn.Owner = *c.Owner
			}
			if c.AccountKind != nil {
				conn.Kind = string(*c.AccountKind)
			}
			out = append(out, conn)
		}
		if r.JSON200.Complete || r.JSON200.Next == nil {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	return out, nil
}

// profileTokens is a profile's token file with what happens when its family has ended: a login profile fails with
// reauth_required naming the login command; a child profile renews from its parent (child.go).
type profileTokens struct {
	*config.TokenFile
	// ended returns the tokens to use instead, or the error to fail with; cur is nil when the profile has none.
	ended func(ctx context.Context, cur *kelso.Tokens) (*kelso.Tokens, error)
}

// Update runs fn; when fn finds the tokens unusable (kelso.ErrSignedOut: none, or the refresh was refused) it asks
// ended for new ones and runs fn on them, under the same lock, so they are saved with fn's result.
func (p *profileTokens) Update(ctx context.Context, fn func(*kelso.Tokens) (*kelso.Tokens, error)) error {
	return p.TokenFile.Update(ctx, func(cur *kelso.Tokens) (*kelso.Tokens, error) {
		next, err := fn(cur)
		if !errors.Is(err, kelso.ErrSignedOut) || p.ended == nil {
			return next, err
		}
		fresh, rerr := p.ended(ctx, cur)
		if rerr != nil {
			return nil, rerr
		}
		if fresh == nil {
			return nil, err
		}
		return fn(fresh)
	})
}

// reauthRequired is the error of a login profile whose family has ended (24 Signing in again).
func reauthRequired(name string) error {
	argv := []string{"kelso", "login"}
	if name != "" {
		argv = append(argv, "--profile", name)
	}
	return resolveErr(&resolve.Error{Code: problem.ReauthRequired,
		Message: "the sign-in of profile " + orNone(name) + " has ended; ask the user to sign in again (it needs a browser and a passkey)",
		Next:    [][]string{argv}})
}
