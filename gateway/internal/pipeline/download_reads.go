package pipeline

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// RefuseFilteredItem screens a download's metadata read or a write's declared read (opruntime.FileItemScreen) as the
// read op's output, with its field map (item map included) and the connection's data rules, and refuses it with
// withheld_by_filter when the filter withholds or drops an item as a whole (an auth_mail message): the attachment of
// such an item is never fetched, and no write changes or sends it on. A field map or filter configuration that fails to
// load fails the read closed.
func (p *Pipeline) RefuseFilteredItem(ctx context.Context, pr core.Principal, con core.ConnectionID, opID string,
	version int, out json.RawMessage) error {
	def, _, err := p.cfg.Catalog.Resolve(ctx, pr, string(con), opID, version)
	if err != nil {
		return err
	}
	fm := manifest.ContentMap{}
	if p.cfg.FieldMaps != nil {
		m, err := p.cfg.FieldMaps.FieldMap(ctx, pr.Workspace, def)
		if err != nil {
			// Without its item map nothing is classed (auth_mail): refuse rather than fetch.
			return kelso.Wrap(problem.WithheldByFilter, err, "the field map did not load")
		}
		if m != nil {
			fm = *m
		}
	}
	fc, err := p.filterConnection(ctx, pr, def)
	if err != nil {
		return err
	}
	op := screen.Op{ID: def.Op.ID, Version: def.Op.Version, PrincipalKind: string(pr.Kind), Roles: pr.Roles, App: pr.App, Of: pr.Of()}
	_, sc := p.cfg.Filter.FilterResponse(core.WithScreening(ctx, pr.Workspace), fc, op, fm, out)
	for _, f := range sc.Fields {
		if f.Item == "" {
			continue
		}
		switch f.Action {
		case screen.ActionWithhold, screen.ActionDrop:
			return kelso.New(problem.WithheldByFilter, "item class "+f.Item)
		}
	}
	return nil
}
