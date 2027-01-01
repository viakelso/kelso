package httpapi

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// Access bundles: a person's saved selections of connections (05 Access bundles; core.Bundles).

func (s *Server) bundles(ctx context.Context) (core.Bundles, core.Principal, error) {
	if s.cfg.Bundles == nil {
		return nil, core.Principal{}, unavailable("access bundles")
	}
	p, err := principal(ctx)
	return s.cfg.Bundles, p, err
}

func namedRefs(in []core.Named) []gen.NamedRef {
	out := make([]gen.NamedRef, 0, len(in))
	for _, n := range in {
		out = append(out, gen.NamedRef{Id: n.ID, Name: displayLine(n.Name)})
	}
	return out
}

func connectionStrings(in []core.ConnectionID) []string {
	out := make([]string, len(in))
	for i, id := range in {
		out[i] = string(id)
	}
	return out
}

func genBundle(b core.Bundle) gen.AccessBundle {
	out := gen.AccessBundle{Id: b.ID, Name: displayLine(b.Name), Description: nonEmpty(displayLine(b.Description)), Version: int32(b.Version), // #nosec G115 -- an int32 in the database
		Entries: make([]gen.AccessBundleEntry, 0, len(b.Entries)), Agents: namedRefs(b.Agents), Followers: make([]gen.BundleFollower, 0, len(b.Followers)), CreatedAt: b.CreatedAt, UpdatedAt: b.UpdatedAt}
	for _, f := range b.Followers {
		out.Followers = append(out.Followers, gen.BundleFollower{Id: f.ID, Name: displayLine(f.Name), OnlyThis: f.OnlyThis, Loses: connectionStrings(f.Loses)})
	}
	for _, e := range b.Entries {
		out.Entries = append(out.Entries, gen.AccessBundleEntry{Connection: string(e.Connection), Label: nonEmpty(e.Label), State: gen.AccessBundleEntryState(e.State)})
	}
	return out
}

func bundleWrite(name string, description *string, items []gen.AccessBundleItem) core.BundleWrite {
	w := core.BundleWrite{Name: name}
	if description != nil {
		w.Description = *description
	}
	for _, it := range items {
		w.Connections = append(w.Connections, it.Connection)
	}
	return w
}

// ListAccessBundles lists the caller's bundles.
func (s *Server) ListAccessBundles(ctx context.Context, _ gen.ListAccessBundlesRequestObject) (gen.ListAccessBundlesResponseObject, error) {
	bs, p, err := s.bundles(ctx)
	if err != nil {
		return nil, err
	}
	list, err := bs.ListBundles(ctx, p)
	if err != nil {
		return nil, err
	}
	out := gen.AccessBundleList{Items: make([]gen.AccessBundle, 0, len(list))}
	for _, b := range list {
		out.Items = append(out.Items, genBundle(b))
	}
	return gen.ListAccessBundles200JSONResponse(out), nil
}

// GetAccessBundle reads one of the caller's bundles.
func (s *Server) GetAccessBundle(ctx context.Context, req gen.GetAccessBundleRequestObject) (gen.GetAccessBundleResponseObject, error) {
	bs, p, err := s.bundles(ctx)
	if err != nil {
		return nil, err
	}
	b, err := bs.GetBundle(ctx, p, req.Bundle)
	if err != nil {
		return nil, err
	}
	return gen.GetAccessBundle200JSONResponse(genBundle(b)), nil
}

// CreateAccessBundle saves a selection of connections (no step-up: it gives nobody anything).
func (s *Server) CreateAccessBundle(ctx context.Context, req gen.CreateAccessBundleRequestObject) (gen.CreateAccessBundleResponseObject, error) {
	bs, p, err := s.bundles(ctx)
	if err != nil {
		return nil, err
	}
	in, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	b, err := bs.CreateBundle(ctx, p, bundleWrite(in.Name, in.Description, in.Entries))
	if err != nil {
		return nil, err
	}
	return gen.CreateAccessBundle201JSONResponse(genBundle(b)), nil
}

func bundleUpdate(in gen.AccessBundleUpdate) (core.BundleWrite, error) {
	if in.Version < 1 {
		return core.BundleWrite{}, kelso.New(problem.InvalidInput, "version: the one that was read")
	}
	w := bundleWrite(in.Name, in.Description, in.Entries)
	w.Version = int(in.Version)
	return w, nil
}

// BundleUpdateOf decodes the body of a bundle's change, for its step-up.
func BundleUpdateOf(body json.RawMessage) (core.BundleWrite, error) {
	var in gen.AccessBundleUpdate
	if json.Unmarshal(body, &in) != nil {
		return core.BundleWrite{}, kelso.New(problem.InvalidInput, "body")
	}
	return bundleUpdate(in)
}

// UpdateAccessBundle replaces one of the caller's bundles. Adding to one that logins follow takes a step-up.
func (s *Server) UpdateAccessBundle(ctx context.Context, req gen.UpdateAccessBundleRequestObject) (gen.UpdateAccessBundleResponseObject, error) {
	bs, p, err := s.bundles(ctx)
	if err != nil {
		return nil, err
	}
	in, err := required(req.Body)
	if err != nil {
		return nil, err
	}
	w, err := bundleUpdate(*in)
	if err != nil {
		return nil, err
	}
	if ctx, _, err = s.stepUpGiven(ctx, p, req.Params.KelsoStepUp); err != nil {
		return nil, err
	}
	b, err := bs.UpdateBundle(ctx, p, req.Bundle, w)
	if err != nil {
		return nil, err
	}
	return gen.UpdateAccessBundle200JSONResponse(genBundle(b)), nil
}

// DeleteAccessBundle deletes one of the caller's bundles; the agents made from it keep what they have, a login that follows it loses it.
func (s *Server) DeleteAccessBundle(ctx context.Context, req gen.DeleteAccessBundleRequestObject) (gen.DeleteAccessBundleResponseObject, error) {
	bs, p, err := s.bundles(ctx)
	if err != nil {
		return nil, err
	}
	var shown core.ShownFollowers
	if req.Params.Followers != nil {
		shown.All = *req.Params.Followers
	}
	if req.Params.OnlyThis != nil {
		shown.OnlyThis = *req.Params.OnlyThis
	}
	if err := bs.DeleteBundle(ctx, p, req.Bundle, shown); err != nil {
		return nil, err
	}
	return gen.DeleteAccessBundle204Response{}, nil
}
