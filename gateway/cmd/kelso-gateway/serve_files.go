package main

import (
	"context"

	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/files"
	"viakelso.com/kelso/gateway/internal/opruntime"
	"viakelso.com/kelso/gateway/internal/pipeline"
	"viakelso.com/kelso/gateway/internal/policy"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/taint"
)

// wireFileFetch builds the handle fetch (25 Handles, Content): the content gate after the sniff, the deliverer that
// screens text-like files with the call pipeline and commits the taint before the first byte, and the Fetcher behind
// GET /v1/files/{handle}.
func wireFileFetch(g *gateway, st *store.Store, cat *catalog.Catalog, rt *opruntime.Runtime, tg taint.Hooks,
	engine *policy.Engine, pl *pipeline.Pipeline, alog *audit.Log, clock core.Clock) (*files.Fetcher, error) {
	d, err := files.NewDeliverer(files.DelivererConfig{Screen: pl, Taints: g.taint, Budget: g.files.Budget,
		Tx: st.WithWorkspace, Withheld: g.content, Rules: engine, Issuer: g.cfg.Origin}) // the withheld store keeps the withheld file values
	if err != nil {
		return nil, err
	}
	return files.NewFetcher(files.FetchConfig{Handles: g.files.Handles, Catalog: cat, Runtime: rt,
		Policy: tg.Policy(engine), Approvals: files.Approvals{Tx: st.WithWorkspace, Clock: clock}, Holds: g.approve, Taints: g.taint,
		Deliverer: d, Sniffer: files.Sniffer{}, Namer: alog, Clock: clock,
		Content: &files.Content{Rules: engine, Trust: tg.Settings},
		Audit: func(ctx context.Context, wsp core.WorkspaceID, end func(q *store.Queries) (core.AuditEntry, error)) error {
			return st.WithWorkspace(ctx, wsp, func(q *store.Queries) error {
				e, err := end(q)
				if err != nil {
					return err
				}
				return alog.Append(ctx, q, e)
			})
		}})
}
