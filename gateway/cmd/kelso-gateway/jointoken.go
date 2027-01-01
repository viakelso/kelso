package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/keys"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/termout"
)

// defaultBrokerGroup is the group init and `admin join-token` enrol the first broker into.
const defaultBrokerGroup = "default"

// hostJoinToken is a join token minted on the host (16 Install, step 4): by init for the first broker, or by
// `admin join-token`. Host access is the root of trust, as for enrol codes; the token is created in the owner's
// name, and its creation is an audit entry.
type hostJoinToken struct {
	tunnelhub.IssuedJoinToken
	Gateway string // the origin the broker dials
	GID     []byte
}

// command is the `kelso-broker join` line for the token.
func (t hostJoinToken) command() string { return t.commandOf("join") }

func (t hostJoinToken) commandOf(name string) string {
	return fmt.Sprintf("kelso-broker %s --gateway %s --token %s --gateway-identity %s --trust-bundle-hash %s",
		name, t.Gateway, t.Token, gatewayid.Fingerprint(t.GID), base64.RawURLEncoding.EncodeToString(t.TrustBundleHash))
}

// print writes the token for the operator: the join command to copy, with the token's group and expiry.
func (t hostJoinToken) print(p *termout.Printer) error {
	p.Section("Join a broker")
	p.Fields("group", defaultBrokerGroup, "valid until", t.ExpiresAt.UTC().Format("15:04 MST")+" (single use)")
	p.Line("")
	p.Copy("Run on the broker's host:", t.command())
	return p.Err()
}

// json is the token for scripts: the installer reads join_command.
func (t hostJoinToken) json() map[string]string {
	return map[string]string{"join_group": defaultBrokerGroup, "join_token": t.Token,
		"join_expires_at": t.ExpiresAt.UTC().Format(time.RFC3339), "join_command": t.command()}
}

// mintJoinToken creates a join token for the default broker group, creating the group when the workspace has none of
// that name. gateway is the origin brokers dial (the tunnel origin when the tunnel has its own listener).
func mintJoinToken(ctx context.Context, db *store.Store, idn *store.Identity, km *keys.Manager, alog *audit.Log, cfg config, gid []byte,
	gateway string, ttl time.Duration) (hostJoinToken, error) {
	hub, err := tunnelhub.New(tunnelhub.Config{Tx: db.WithWorkspace, Locators: idn, Data: km, Grant: km, GID: gid})
	if err != nil {
		return hostJoinToken{}, err
	}
	by := core.PrincipalID(cfg.Owner)
	err = db.WithWorkspace(ctx, cfg.Workspace, func(q *store.Queries) error {
		rows, err := q.BrokerGroupGet(ctx, string(cfg.Workspace), defaultBrokerGroup)
		if err != nil || len(rows) > 0 {
			return err
		}
		g, err := q.BrokerGroupInsert(ctx, store.BrokerGroupInsertParams{WorkspaceID: string(cfg.Workspace),
			ID: ids.New(ids.PrefixBrokerGroup), Name: defaultBrokerGroup, Labels: json.RawMessage(`{}`),
			RequiredAssurance: "none", Now: time.Now()})
		if err != nil {
			return err
		}
		return alog.Append(ctx, q, core.AuditEntry{Workspace: cfg.Workspace, Kind: core.AuditAdmin, Event: "broker_group.created",
			Time: time.Now(), Fields: map[string]any{"actor": string(by), "broker_group": g.ID, "name": g.Name, "via": "host"}})
	})
	if err != nil {
		return hostJoinToken{}, fmt.Errorf("broker group: %w", err)
	}
	tok, err := hub.NewJoinToken(ctx, cfg.Workspace, defaultBrokerGroup, by, ttl, nil)
	if err != nil {
		return hostJoinToken{}, err
	}
	err = db.WithWorkspace(ctx, cfg.Workspace, func(q *store.Queries) error {
		return alog.Append(ctx, q, core.AuditEntry{Workspace: cfg.Workspace, Kind: core.AuditAdmin, Event: "broker.join_token_created",
			Time: time.Now(), Fields: map[string]any{"actor": string(by), "broker_group": tok.Group, "join_token": tok.ID,
				"expires_at": tok.ExpiresAt.UTC().Format(time.RFC3339), "via": "host"}})
	})
	if err != nil {
		return hostJoinToken{}, err
	}
	return hostJoinToken{IssuedJoinToken: tok, Gateway: gateway, GID: gid}, nil
}

// cmdJoinToken prints a join token for the default broker group: the host-side way to enrol a broker when the one
// init printed expired or was used (the admin page makes them too, with a passkey).
func cmdJoinToken(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("admin join-token", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	tunnelOrigin := fs.String("tunnel-origin", env("KELSO_TUNNEL_ORIGIN", ""), "the origin brokers dial when the tunnel has its own listener (serve --tunnel-origin)")
	ttl := fs.Duration("ttl", tunnelhub.MaxJoinTokenTTL, "how long the token is valid (at most 1h)")
	asJSON := fs.Bool("json", false, "print the token and its join command as one line of JSON for scripts")
	if err := fs.Parse(args); err != nil {
		return err
	}
	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	gw, err := joinOrigin(h.cfg.Origin, *tunnelOrigin)
	if err != nil {
		return err
	}
	idn, err := identityFromEnv(ctx, h.db)
	if err != nil {
		return err
	}
	defer idn.Close()
	tok, err := mintJoinToken(ctx, h.db, idn, h.km, h.alog, h.cfg, h.gid, gw, *ttl)
	if err != nil {
		return err
	}
	if *asJSON {
		return printJSON(stdout, tok.json())
	}
	return tok.print(termout.New(stdout))
}

// joinOrigin is the origin a join command names: the tunnel origin when given, else the gateway's.
func joinOrigin(origin, tunnelOrigin string) (string, error) {
	if tunnelOrigin == "" {
		return origin, nil
	}
	o, err := gatewayid.CanonicalOrigin(tunnelOrigin)
	if err != nil || o == origin {
		return "", errors.New("--tunnel-origin must be an https origin other than the gateway's")
	}
	return o, nil
}
