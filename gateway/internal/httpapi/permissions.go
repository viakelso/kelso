package httpapi

import (
	"context"
	"encoding/json"
	"strings"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// The permission settings (30 API, ADR-0044): what agents may do per action category, read resolved per connection,
// replaced as a new active policy version (a loosening needs a passkey step-up bound to the request), and
// previewed. Optional port: without Config.Permissions the routes answer internal ("not available in this build").

// permissionsPort returns the caller and the connections with their ops, for labels and overrides.
func (s *Server) permissionsPort(ctx context.Context) (core.Principal, []core.PermissionConnection, error) {
	if s.cfg.Permissions == nil {
		return core.Principal{}, nil, unavailable("permission settings")
	}
	p, err := principal(ctx)
	if err != nil {
		return p, nil, err
	}
	defs, err := s.cfg.Catalog.Ops(ctx, p)
	if err != nil {
		return p, nil, err
	}
	return p, permissionConnections(defs), nil
}

// permissionConnections groups the catalog's ops by connection, keeping the newest version of each op (they come in
// id and version order), in the catalog's order.
func permissionConnections(defs []core.OpDef) []core.PermissionConnection {
	var out []core.PermissionConnection
	at := map[core.ConnectionID]int{}
	ops := map[core.ConnectionID]map[string]int{}
	for _, d := range defs {
		con := d.Connection.ID
		i, ok := at[con]
		if !ok {
			i = len(out)
			at[con] = i
			ops[con] = map[string]int{}
			out = append(out, core.PermissionConnection{Connection: d.Connection})
		}
		c := &out[i]
		if j, seen := ops[con][d.Op.ID]; seen {
			c.Ops[j] = d
			continue
		}
		ops[con][d.Op.ID] = len(c.Ops)
		c.Ops = append(c.Ops, d)
	}
	return out
}

// requestLocale is the locale query parameter, else the first language of Accept-Language.
func requestLocale(ctx context.Context, param *gen.LocaleQuery) string {
	if param != nil && *param != "" {
		return *param
	}
	al := info(ctx).r.Header.Get("Accept-Language")
	first, _, _ := strings.Cut(al, ",")
	first, _, _ = strings.Cut(first, ";")
	return strings.TrimSpace(first)
}

// GetPermissions answers the active settings with the active version's ETag.
func (s *Server) GetPermissions(ctx context.Context, req gen.GetPermissionsRequestObject) (gen.GetPermissionsResponseObject, error) {
	p, cons, err := s.permissionsPort(ctx)
	if err != nil {
		return nil, err
	}
	v, err := s.cfg.Permissions.Permissions(ctx, p.Workspace, cons, requestLocale(ctx, req.Params.Locale))
	if err != nil {
		return nil, err
	}
	out, err := into[gen.PermissionsView](v)
	if err != nil {
		return nil, err
	}
	return gen.GetPermissions200JSONResponse{Body: out, Headers: gen.GetPermissions200ResponseHeaders{ETag: nonEmpty(v.ETag)}}, nil
}

// PutPermissions replaces the settings. The body is read as sent (the bytes the step-up is bound to); a step-up,
// when sent, is verified here against this request, and the store refuses a loosening without one.
func (s *Server) PutPermissions(ctx context.Context, req gen.PutPermissionsRequestObject) (gen.PutPermissionsResponseObject, error) {
	p, cons, err := s.permissionsPort(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := required(req.Body); err != nil {
		return nil, err
	}
	ctx, stepped, err := s.stepUpGiven(ctx, p, req.Params.KelsoStepUp)
	if err != nil {
		return nil, err
	}
	v, err := s.cfg.Permissions.PutPermissions(ctx, p.Workspace, p.ID, json.RawMessage(info(ctx).body), cons,
		str(req.Params.IfMatch), stepped, requestLocale(ctx, req.Params.Locale))
	if a, ok := heldApproval(err); ok { // a loosening under the two-person rule
		return gen.PutPermissions202JSONResponse(s.policyApproval(ctx, a)), nil
	}
	if err != nil {
		return nil, s.namedRefusal(ctx, err)
	}
	v.WideningReasons = s.showNames(ctx, v.WideningReasons)
	out, err := into[gen.PermissionsView](v)
	if err != nil {
		return nil, err
	}
	return gen.PutPermissions200JSONResponse{Body: out, Headers: gen.PutPermissions200ResponseHeaders{ETag: nonEmpty(v.ETag)}}, nil
}

// PreviewPermissions says what a draft would do; nothing is stored.
func (s *Server) PreviewPermissions(ctx context.Context, req gen.PreviewPermissionsRequestObject) (gen.PreviewPermissionsResponseObject, error) {
	p, cons, err := s.permissionsPort(ctx)
	if err != nil {
		return nil, err
	}
	if _, err := required(req.Body); err != nil {
		return nil, err
	}
	v, err := s.cfg.Permissions.PreviewPermissions(ctx, p.Workspace, json.RawMessage(info(ctx).body), cons,
		requestLocale(ctx, req.Params.Locale))
	if err != nil {
		return nil, err
	}
	v.WideningReasons = s.showNames(ctx, v.WideningReasons)
	out, err := into[gen.PermissionsPreview](v)
	if err != nil {
		return nil, err
	}
	return gen.PreviewPermissions200JSONResponse(out), nil
}
