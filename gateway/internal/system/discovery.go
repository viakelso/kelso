package system

import (
	"context"
	"errors"
	"math"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/tlog"
)

// Discovery constants (13 REST resources).
const (
	APIVersion  = "v1"
	MCPRevision = "2026-07-28"
)

// LogKeys is the audit log's side of discovery (audit.Log).
type LogKeys interface {
	// PinnedKeys returns the log keys the gateway pinned, with their windows.
	PinnedKeys(ctx context.Context, wsp core.WorkspaceID) ([]tlog.KeyPin, error)
	// Origin is the workspace log's checkpoint origin.
	Origin(wsp core.WorkspaceID) string
}

// Tx runs fn in a transaction scoped to a workspace (store.Store.WithWorkspace).
type Tx func(ctx context.Context, wsp core.WorkspaceID, fn func(q *store.Queries) error) error

// DiscoveryConfig wires a DiscoverySource.
type DiscoveryConfig struct {
	Identity    *Identity
	Log         LogKeys
	Tx          Tx
	Issuer      string // the gateway's canonical origin
	Version     string // the build version
	BuildDigest string // optional
}

// DiscoverySource implements httpapi.DiscoverySource.
type DiscoverySource struct{ cfg DiscoveryConfig }

var _ httpapi.DiscoverySource = (*DiscoverySource)(nil)

// NewDiscovery returns a DiscoverySource.
func NewDiscovery(cfg DiscoveryConfig) (*DiscoverySource, error) {
	if cfg.Identity == nil || cfg.Log == nil || cfg.Tx == nil || cfg.Issuer == "" {
		return nil, errors.New("system: Identity, Log, Tx and Issuer are required")
	}
	if cfg.Version == "" {
		cfg.Version = "dev"
	}
	return &DiscoverySource{cfg: cfg}, nil
}

// Discovery builds /.well-known/kelso: the gateway identity with its TLS binding and rotation chain, and the
// workspace's pinned audit log keys, each key that joined by rotation with the checkpoint of size `from` that it and a
// key pinned before it co-signed (11 Rotation): a client adds a new log key only through that checkpoint.
func (d *DiscoverySource) Discovery(ctx context.Context, wsp core.WorkspaceID) (gen.Discovery, error) {
	wk := d.cfg.Identity.WellKnown()
	var history string
	if err := d.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		side, err := q.GetManagedSide(ctx, string(wsp))
		history = side.History
		return err
	}); err != nil {
		return gen.Discovery{}, kelso.Wrap(problem.Internal, err, "")
	}
	features := []string{"managed_workspaces", "connect_sessions", "user_assertion_v1"}
	out := gen.Discovery{History: &history, Features: &features, Version: d.cfg.Version, ApiVersions: []string{APIVersion}, McpRevision: MCPRevision,
		AuditOrigin: d.cfg.Log.Origin(wsp), Issuer: &d.cfg.Issuer, GatewayIdentityPub: &wk.IdentityPub}
	if d.cfg.BuildDigest != "" {
		out.BuildDigest = &d.cfg.BuildDigest
	}
	if wk.TLSBinding != "" {
		out.TlsBinding = &wk.TLSBinding
	}
	if len(wk.IdentityChain) > 0 {
		out.IdentityChain = &wk.IdentityChain
	}
	pins, err := d.cfg.Log.PinnedKeys(ctx, wsp)
	if err != nil {
		return gen.Discovery{}, kelso.Wrap(problem.Internal, err, "")
	}
	keys, err := d.logKeys(ctx, wsp, pins)
	if err != nil {
		return gen.Discovery{}, err
	}
	out.PublicKeys = &gen.PublicKeys{AuditLog: &keys}
	if len(pins) > 0 {
		st, err := d.cfg.Identity.AuditKeys(ctx, out.AuditOrigin, pins)
		if err != nil {
			return gen.Discovery{}, kelso.Wrap(problem.Internal, err, "")
		}
		out.AuditKeysStatement = &st
	}
	return out, nil
}

func (d *DiscoverySource) logKeys(ctx context.Context, wsp core.WorkspaceID, pins []tlog.KeyPin) ([]gen.AuditLogKey, error) {
	first := uint64(math.MaxUint64)
	for _, p := range pins {
		first = min(first, p.From)
	}
	out := make([]gen.AuditLogKey, 0, len(pins))
	for _, p := range pins {
		if p.From > math.MaxInt64 || p.Until > math.MaxInt64 {
			return nil, kelso.New(problem.Internal, "")
		}
		k := gen.AuditLogKey{Vkey: p.VKey, From: int(p.From)}
		if p.Until != 0 {
			k.Until = ptr(int(p.Until))
		}
		if p.From != first {
			note, err := d.checkpoint(ctx, wsp, p.From)
			if err != nil {
				return nil, err
			}
			if note != "" {
				k.Checkpoint = &note
			}
		}
		out = append(out, k)
	}
	return out, nil
}

// checkpoint returns the stored signed checkpoint of exactly this size, or "" when there is none.
func (d *DiscoverySource) checkpoint(ctx context.Context, wsp core.WorkspaceID, size uint64) (string, error) {
	var note string
	err := d.cfg.Tx(ctx, wsp, func(q *store.Queries) error {
		c, err := q.GetAuditCheckpointCovering(ctx, string(wsp), int64(size)) //nolint:gosec // checked against MaxInt64
		if store.IsNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		if c.TreeSize == int64(size) { //nolint:gosec // checked against MaxInt64
			note = c.SignedNote
		}
		return nil
	})
	if err != nil {
		return "", kelso.Wrap(problem.Internal, err, "")
	}
	return note, nil
}

func ptr[T any](v T) *T { return &v }
