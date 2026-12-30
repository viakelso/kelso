package keys

import (
	"context"
	"encoding/json"
	"fmt"

	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/envelope"
	"viakelso.com/kelso/pkg/keywrap/rootkey"
)

// Material is the gateway's envelope.Store: each workspace's keys, wrapped by the deployment's root key, in
// workspace_key_material under row-level security (ADR-0046). Each call is one short transaction, of its own or, with
// a joined context (store.Join), inside the caller's.
type Material struct{ st *store.Store }

var _ envelope.Store = Material{}

// NewMaterial returns the envelope store over st.
func NewMaterial(st *store.Store) Material { return Material{st: st} }

// Envelope is the gateway's KeyWrapper: the deployment's keys (identity, root) stay in the keyring kr, every
// workspace key is kept in the database wrapped by the keyring's root key.
func Envelope(kr keywrap.KeyWrapper, st *store.Store, opts ...envelope.Option) envelope.Split {
	return envelope.Split{Deployment: kr, Workspaces: envelope.New(rootkey.FromKeyring(kr), NewMaterial(st), opts...)}
}

func (m Material) tx(ctx context.Context, wsp keywrap.WorkspaceID, fn func(q *store.Queries) error) error {
	return m.st.WithWorkspace(ctx, ids.WorkspaceID(wsp), fn)
}

func rootRef(r rootkey.Ref) (string, error) {
	b, err := json.Marshal(r)
	return string(b), err
}

func fromRow(r store.WorkspaceKeyMaterial) (envelope.Material, error) {
	var root rootkey.Ref
	if err := json.Unmarshal([]byte(r.RootRef), &root); err != nil {
		return envelope.Material{}, fmt.Errorf("keys: stored root reference of %s v%d: %w", r.Purpose, r.Version, err)
	}
	return envelope.Material{Workspace: keywrap.WorkspaceID(r.WorkspaceID), Purpose: keywrap.Purpose(r.Purpose),
		KeyID: r.KeyID, Version: uint32(r.Version), Alg: r.Alg, Wrapped: r.Wrapped, Root: root, //nolint:gosec // version > 0 (CHECK)
		State: envelope.State(r.State), CreatedAt: r.CreatedAt}, nil
}

func version(v uint32) (int32, error) {
	if v == 0 || v > 1<<31-1 {
		return 0, fmt.Errorf("keys: key version %d out of range", v)
	}
	return int32(v), nil
}

func notFound(err error, what string) error {
	if store.IsNotFound(err) {
		return fmt.Errorf("%w: %s", keywrap.ErrNotFound, what)
	}
	return err
}

// Insert implements envelope.Store.
func (m Material) Insert(ctx context.Context, x envelope.Material) error {
	v, err := version(x.Version)
	if err != nil {
		return err
	}
	ref, err := rootRef(x.Root)
	if err != nil {
		return err
	}
	return m.tx(ctx, x.Workspace, func(q *store.Queries) error {
		if err := q.LockKeyMaterial(ctx, string(x.Workspace)); err != nil {
			return err
		}
		shredded, err := q.WorkspaceKeyMaterialShredded(ctx, string(x.Workspace))
		if err != nil {
			return err
		}
		if shredded {
			return fmt.Errorf("%w: workspace %s", keywrap.ErrDisabled, x.Workspace)
		}
		n, err := q.InsertKeyMaterial(ctx, store.InsertKeyMaterialParams{WorkspaceID: string(x.Workspace), Purpose: string(x.Purpose),
			Version: v, KeyID: x.KeyID, Alg: x.Alg, Wrapped: x.Wrapped, RootRef: ref, State: string(x.State), CreatedAt: x.CreatedAt})
		if err == nil && n == 0 {
			return envelope.ErrExists
		}
		return err
	})
}

// Get implements envelope.Store.
func (m Material) Get(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, ver uint32) (envelope.Material, error) {
	v, err := version(ver)
	if err != nil {
		return envelope.Material{}, err
	}
	var out envelope.Material
	err = m.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.GetKeyMaterial(ctx, string(wsp), string(p), v)
		if err != nil {
			return notFound(err, fmt.Sprintf("workspace key %s v%d", p, ver))
		}
		out, err = fromRow(r)
		return err
	})
	return out, err
}

// Latest implements envelope.Store.
func (m Material) Latest(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose) (envelope.Material, error) {
	var out envelope.Material
	err := m.tx(ctx, wsp, func(q *store.Queries) error {
		r, err := q.LatestKeyMaterial(ctx, string(wsp), string(p))
		if err != nil {
			return notFound(err, fmt.Sprintf("workspace key %s", p))
		}
		out, err = fromRow(r)
		return err
	})
	return out, err
}

// List implements envelope.Store.
func (m Material) List(ctx context.Context, wsp keywrap.WorkspaceID) ([]envelope.Material, error) {
	var out []envelope.Material
	err := m.tx(ctx, wsp, func(q *store.Queries) error {
		rows, err := q.ListKeyMaterial(ctx, string(wsp))
		if err != nil {
			return err
		}
		for _, r := range rows {
			x, err := fromRow(r)
			if err != nil {
				return err
			}
			out = append(out, x)
		}
		return nil
	})
	return out, err
}

// Rewrap implements envelope.Store.
func (m Material) Rewrap(ctx context.Context, wsp keywrap.WorkspaceID, p keywrap.Purpose, ver uint32, from rootkey.Ref, wrapped []byte, to rootkey.Ref) (bool, error) {
	v, err := version(ver)
	if err != nil {
		return false, err
	}
	f, err := rootRef(from)
	if err != nil {
		return false, err
	}
	t, err := rootRef(to)
	if err != nil {
		return false, err
	}
	var n int64
	err = m.tx(ctx, wsp, func(q *store.Queries) error {
		n, err = q.RewrapKeyMaterial(ctx, store.RewrapKeyMaterialParams{Wrapped: wrapped, ToRef: t, WorkspaceID: string(wsp),
			Purpose: string(p), Version: v, FromRef: f})
		return err
	})
	return n > 0, err
}

// Disable implements envelope.Store.
func (m Material) Disable(ctx context.Context, wsp keywrap.WorkspaceID) error {
	return m.end(ctx, wsp, false, (*store.Queries).DisableKeyMaterial)
}

// Destroy implements envelope.Store.
func (m Material) Destroy(ctx context.Context, wsp keywrap.WorkspaceID) error {
	return m.end(ctx, wsp, true, (*store.Queries).DestroyKeyMaterial)
}

// end moves the workspace's keys on with update, or, once the workspace is sealed, with the function the database then
// still allows.
func (m Material) end(ctx context.Context, wsp keywrap.WorkspaceID, destroy bool,
	update func(*store.Queries, context.Context, string) (int64, error)) error {
	return m.tx(ctx, wsp, func(q *store.Queries) error {
		if err := q.LockKeyMaterial(ctx, string(wsp)); err != nil {
			return err
		}
		_, err := q.EndKeyMaterial(ctx, destroy, string(wsp))
		if store.IsNotFound(err) {
			_, err = update(q, ctx, string(wsp))
		}
		return err
	})
}
