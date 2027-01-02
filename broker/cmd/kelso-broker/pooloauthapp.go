package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// This file is `kelso-broker pool oauth-app`: the OAuth apps with which people sign in in the workspaces that apps manage
// (docs/design/37, OAuth apps).

// needOAuthApps opens what the OAuth apps need, also for a command while the pool doesn't run.
func (h *poolHost) needOAuthApps() error {
	if h.signIn != nil {
		return nil
	}
	var err error
	if h.kr == nil {
		if h.kr, err = localfile.New(filepath.Join(h.dir, keyringFile)); err != nil {
			return fmt.Errorf("keyring: %w", err)
		}
	}
	if h.ms = h.opts.manifests; h.ms == nil {
		if h.ms, err = state.EmbeddedManifests(); err != nil {
			return err
		}
	}
	h.signIn = h.reg.Apps(h.kr)
	h.signIn.Log = h.log
	return nil
}

// unknownApp is a note for a managing app that has no place in this pool, which may be a typing error. An app can be entered before
// the managing app is allowed, so it is no more than a note. toUse says that the managing app is meant to use something.
func (h *poolHost) unknownApp(app string, toUse bool) (string, error) {
	set, err := h.reg.Settings()
	if err != nil || app == "" || slices.Contains(set.Apps, app) {
		return "", err
	}
	note := ". Note: this pool doesn't know " + app + " (see pool status)"
	if toUse {
		note += ". If the name is right, allow it with pool managing-app allow"
	}
	return note, nil
}

// unmarkedApp is what a host has to know of an app that isn't stated to be marked for AI agents although the service will let agents in
// only with one that is; "" when there is nothing to say. An account connected without the statement needs its person to sign in again.
func unmarkedApp(ms *state.Manifests, a pool.OAuthApp) string {
	if a.ForAgents {
		return ""
	}
	for _, m := range ms.All() {
		r := manifest.MarkedAppRule(m.Manifest)
		if m.Manifest.ID != a.Connector || r == nil {
			continue
		}
		return r.Provider + " lets AI agents in only by its MCP servers from " + r.Since().UTC().Format(time.DateOnly) + " on, with an OAuth app that is " +
			"marked for them (" + r.URL + "). Mark this app at " + r.Provider + " and state it before the first customer connects: kelso-broker pool oauth-app " +
			"for-agents " + a.Connector + " --client-id " + a.ClientID + ". Without it no account can be connected from that day on, and the person of every one " +
			"connected before has to sign in again"
	}
	return ""
}

func (h *poolHost) markNote(in oauthAppArgs) (string, error) {
	a, err := h.signIn.App(in.Connector, in.ClientID)
	if err != nil {
		return "", oauthAppError(err)
	}
	if n := unmarkedApp(h.ms, a); n != "" {
		return ". Note: " + n, nil
	}
	return "", nil
}

type oauthAppArgs struct {
	Connector   string `json:"connector"`
	ClientID    string `json:"client_id"`
	Owner       string `json:"owner,omitempty"`
	ManagingApp string `json:"managing_app,omitempty"`
	Allow       bool   `json:"allow,omitempty"`
	ForAgents   bool   `json:"for_agents,omitempty"`
	Secret      []byte `json:"secret,omitempty"`
}

// oauthAppIn reads the arguments of a command for one app.
func oauthAppIn(h *poolHost, raw json.RawMessage) (in oauthAppArgs, err error) {
	if err := decode(raw, &in); err != nil {
		return in, err
	}
	return in, h.needOAuthApps()
}

// oauthAppError says what a host can do about err.
func oauthAppError(err error) error {
	if errors.Is(err, pool.ErrNoApp) {
		return errors.New("this pool has no such OAuth app (see pool oauth-app list)")
	}
	return err
}

// tokenServers are the servers that an app's secret goes to: those of the connector's sign-ins.
func tokenServers(ms *state.Manifests, connector string) ([]string, error) {
	var out []string
	known := false
	for _, m := range ms.All() {
		if m.Manifest.ID != connector {
			continue
		}
		known = true
		if e := m.Manifest.EndAccess; e != nil && e.SingleToken != nil {
			endpoint := strings.ReplaceAll(e.SingleToken.URL, "{client_id}", "app")
			target, err := netguard.ParseURL(endpoint)
			if err != nil {
				return nil, err
			}
			out = append(out, "https://"+target.Authority())
		}
		for _, v := range m.Manifest.Auth.Variants {
			if v.Kind != manifest.AuthOAuth2 || v.OAuth == nil {
				continue
			}
			t, err := netguard.ParseURL(v.OAuth.TokenURL)
			if err != nil {
				return nil, err
			}
			out = append(out, "https://"+t.Authority())
		}
	}
	switch {
	case !known:
		return nil, fmt.Errorf("unknown connector %q", connector)
	case len(out) == 0:
		return nil, fmt.Errorf("%s has no sign-in with an OAuth app", connector)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

func poolOAuthAppSet(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	in, err := oauthAppIn(h, raw)
	defer clear(in.Secret)
	if err != nil {
		return nil, err
	}
	servers, err := tokenServers(h.ms, in.Connector)
	if err != nil {
		return nil, err
	}
	note, err := h.unknownApp(in.Owner, true)
	if err != nil {
		return nil, err
	}
	created, err := h.signIn.SetSecret(ctx, in.Connector, in.ClientID, in.Owner, servers, in.Secret)
	if err != nil {
		return nil, err
	}
	h.notifyApps()
	more, err := h.markNote(in)
	if err != nil {
		return nil, err
	}
	note += more
	to := ". Its secret goes only to " + strings.Join(servers, " and ")
	switch {
	case !created:
		return "the OAuth app has its new secret, in every store at once. The one before is tried too when the service refuses this one, " +
			"until pool oauth-app forget-previous" + to + note, nil
	case in.Owner != "":
		return "sign-ins at " + in.Connector + " in the workspaces of " + in.Owner + " use this app from now on" + to + note, nil
	}
	return "the host has this OAuth app now. No managing app may use it yet: name those that may with pool oauth-app allow" + to + note, nil
}

func poolOAuthAppAllow(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	in, err := oauthAppIn(h, raw)
	if err != nil {
		return nil, err
	}
	note, err := h.unknownApp(in.ManagingApp, in.Allow)
	if err != nil {
		return nil, err
	}
	if err := h.signIn.Allow(in.Connector, in.ClientID, in.ManagingApp, in.Allow); err != nil {
		return nil, oauthAppError(err)
	}
	h.notifyApps()
	if in.Allow {
		more, err := h.markNote(in)
		if err != nil {
			return nil, err
		}
		note += more
		return "workspaces of " + in.ManagingApp + " may sign in at " + in.Connector + " with this app. If " + in.ManagingApp +
			" has an app of its own there, that one is used" + note, nil
	}
	return "workspaces of " + in.ManagingApp + " can't sign in with this app any more, and sign-ins made with it aren't renewed. " +
		"An access token that they hold works until it expires" + note, nil
}

func poolOAuthAppForAgents(_ context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	in, err := oauthAppIn(h, raw)
	if err != nil {
		return nil, err
	}
	if in.ForAgents && !slices.ContainsFunc(h.ms.All(), func(m *state.Manifest) bool {
		return m.Manifest.ID == in.Connector && manifest.OneClientField(m.Manifest) != ""
	}) {
		return nil, fmt.Errorf("%s has no MCP servers that need an OAuth app marked for AI agents, so there is nothing to state", in.Connector)
	}
	if err := h.signIn.MarkForAgents(in.Connector, in.ClientID, in.ForAgents); err != nil {
		return nil, oauthAppError(err)
	}
	h.notifyApps()
	if in.ForAgents {
		return "accounts connected with this app from now on are used at the MCP servers of " + in.Connector + " too, also for those servers' own tools where an " +
			"account's ceiling allows them. kelso can't check that the app is marked for AI agents there: if it isn't, the service refuses those calls, and " +
			"kelso doesn't use the API instead. An account that is connected already follows when its person signs in again", nil
	}
	return "accounts connected with this app from now on aren't used at the MCP servers of " + in.Connector + ". One that is connected already still is, until " +
		"its person signs in again", nil
}

func poolOAuthAppForget(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	in, err := oauthAppIn(h, raw)
	if err != nil {
		return nil, err
	}
	if err := h.signIn.ForgetPrevious(ctx, in.Connector, in.ClientID); err != nil {
		return nil, oauthAppError(err)
	}
	h.notifyApps()
	return "only the present secret is used", nil
}

func poolOAuthAppRemove(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	in, err := oauthAppIn(h, raw)
	if err != nil {
		return nil, err
	}
	if err := h.signIn.Remove(ctx, in.Connector, in.ClientID); err != nil {
		return nil, oauthAppError(err)
	}
	h.notifyApps()
	return "removed the OAuth app. Sign-ins made with it aren't renewed: people sign in again with another one", nil
}

// oauthAppJSON is an app as the host sees it, without its secret.
type oauthAppJSON struct {
	Connector string   `json:"connector"`
	ClientID  string   `json:"client_id"`
	Owner     string   `json:"owner"`                // "host", or the one managing app whose own it is
	For       []string `json:"managing_apps"`        // those that may use it
	Servers   []string `json:"servers"`              // where its secret may go
	ForAgents bool     `json:"for_agents"`           // the host stated that it is marked for AI agents at the service
	Previous  bool     `json:"previous_secret_kept"` // the secret before is tried, too
	Note      string   `json:"note,omitempty"`       // what the host still has to state of it
	Problem   string   `json:"problem,omitempty"`    // why nobody can sign in with it
}

func poolOAuthAppList(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	if _, err := oauthAppIn(h, raw); err != nil {
		return nil, err
	}
	all, err := h.signIn.All()
	if err != nil {
		return nil, err
	}
	out := make([]oauthAppJSON, 0, len(all))
	for _, a := range all {
		owner, who := "host", a.For
		if a.Owner != "" {
			owner, who = a.Owner, []string{a.Owner}
		}
		x := oauthAppJSON{Connector: a.Connector, ClientID: a.ClientID, Owner: owner, For: who, Servers: a.Servers, ForAgents: a.ForAgents, Note: unmarkedApp(h.ms, a)}
		secrets, err := h.signIn.Open(ctx, a.Connector, a.ClientID)
		if errors.Is(err, pool.ErrNoApp) { // removed meanwhile
			continue
		}
		if err != nil {
			x.Problem = "its secret can't be opened, so nobody can sign in with it: enter it again with pool oauth-app set, or remove the app (" + err.Error() + ")"
		}
		x.Previous = len(secrets) > 1
		for _, c := range secrets {
			c.Secret.Clear()
		}
		out = append(out, x)
	}
	return map[string]any{"oauth_apps": out}, nil
}

// poolOAuthAppCommand reads the flags of `pool oauth-app <name>`.
func poolOAuthAppCommand(name string, rest []string, e *env, fs *flag.FlagSet, call func(string, any) error) error {
	var in oauthAppArgs
	if name == "list" {
		if _, err := parse(fs, rest, false); err != nil {
			return err
		}
		return call("pool.oauth-app.list", in)
	}
	fs.StringVar(&in.ClientID, "client-id", "", "the app's client id at the service")
	switch name {
	case "set":
		fs.StringVar(&in.Owner, "owner", "", "the managing app whose own app it is (default: it is the host's)")
	case "allow", "refuse":
		fs.StringVar(&in.ManagingApp, "managing-app", "", "the managing app whose workspaces may use it")
	}
	connector, err := parse(fs, rest, true)
	if err != nil {
		return err
	}
	in.Connector = connector
	if in.ClientID == "" {
		return usagef("pool oauth-app %s: --client-id is required", name)
	}
	switch name {
	case "set":
		if in.Secret, err = readSecret(e, "Client secret", func() string { return "" }); err != nil {
			return err
		}
		defer clear(in.Secret)
		return call("pool.oauth-app.set", in)
	case "allow", "refuse":
		if in.ManagingApp == "" {
			return usagef("pool oauth-app %s: --managing-app is required", name)
		}
		in.Allow = name == "allow"
		return call("pool.oauth-app.allow", in)
	case "for-agents", "not-for-agents":
		in.ForAgents = name == "for-agents"
		return call("pool.oauth-app.for-agents", in)
	case "forget-previous":
		return call("pool.oauth-app.forget", in)
	}
	return call("pool.oauth-app.remove", in)
}

// notifyApps reports host app changes to every open store, including stores with no credential yet.
func (h *poolHost) notifyApps() {
	h.mu.Lock()
	var apps []*app
	for _, a := range h.apps {
		apps = append(apps, a)
	}
	h.mu.Unlock()
	for _, a := range apps {
		a.notify()
	}
}
