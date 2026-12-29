package taint

import (
	"context"

	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// CatalogIdentities reads op item identities from the connector registry, for the connection's pinned major.
type CatalogIdentities struct {
	Connections catalog.Connections
	Registry    *catalog.Registry
}

// Identity implements Identities.
func (c CatalogIdentities) Identity(ctx context.Context, wsp core.WorkspaceID, con screen.Connection, op screen.Op) (*manifest.ItemIdentity, error) {
	if c.Connections == nil || c.Registry == nil {
		return nil, nil
	}
	conn, err := c.Connections.Get(ctx, wsp, con.ID)
	if err != nil {
		return nil, err
	}
	e, ok := c.Registry.Op(conn.Ref.Connector, conn.Major, op.ID, op.Version)
	if !ok {
		return nil, nil
	}
	return e.Op.Identity, nil
}
