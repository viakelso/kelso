package admin

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/manifest"
)

// ConnectionStepUpDetails is what a passkey signs, beyond the summary, for a change that decides where a connection's
// credentials are sent: a create (the fence the connector's manifest derives from the config), an adoption (the fence
// of the record its broker reported) and a refresh (RefreshStepUpDetails), each with who may use the connection. The
// step-up is checked against them again when it is used (authn), so what is applied is what was shown. Any other route
// gets none. The caller must be one who may make the change, as the route itself requires.
func (a *Admin) ConnectionStepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	if req.Method != "POST" {
		return nil, nil
	}
	switch req.Route {
	case refreshRoute:
		return a.RefreshStepUpDetails(ctx, p, req)
	case "/v1/admin/connections":
		return a.createStepUpDetails(ctx, p, req)
	case "/v1/admin/connections/{connection}/adopt":
		return a.adoptStepUpDetails(ctx, p, req)
	}
	return nil, nil
}

// RuleStepUpDetails names, for a create or an adoption the user steps up for themselves, the apps the connection
// joins by a grant rule. A change set's items get none: a connection an agent proposed joins no app.
func (a *Admin) RuleStepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	if a.cfg.Apps == nil || req.Route == refreshRoute {
		return nil, nil
	}
	var b struct {
		Connector string  `json:"connector"`
		Scope     string  `json:"scope"`
		Owner     *string `json:"owner"`
	}
	if json.Unmarshal(req.Body, &b) != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	if b.Scope == "" && b.Owner == nil && req.Params["connection"] == "" { // a create that names no scope
		var err error
		if b.Scope, err = a.defaultScope(ctx, p); err != nil {
			return nil, err
		}
	}
	con := core.ConnectionRef{Connector: b.Connector, Scope: b.Scope}
	if b.Scope == brokerlocal.ScopePersonal {
		con.Owner = core.UserID(p.Root())
		if b.Owner != nil {
			con.Owner = core.UserID(*b.Owner)
		}
	}
	var out []string
	err := a.tx(ctx, func(q *store.Queries) error {
		if id := req.Params["connection"]; id != "" { // an adoption: the connector is the record's
			c, err := a.connection(ctx, q, id, false)
			if err != nil {
				return err
			}
			con.Connector = c.Connector
		}
		apps, err := a.cfg.Apps.RuleApps(ctx, q, p, con)
		for _, x := range apps {
			out = append(out, "App "+strconv.QuoteToGraphic(x.Name)+" may use it too, by your rule for "+con.Connector+".")
		}
		return err
	})
	return out, err
}

func (a *Admin) createStepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	// The bound body holds a write-only value (the sealed credential) as its digest, and the confirmation is the
	// person's own: neither decides the record.
	var raw map[string]json.RawMessage
	if json.Unmarshal(req.Body, &raw) != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	delete(raw, "credential")
	delete(raw, "confirmation")
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, internal(err)
	}
	var body gen.ConnectionCreate
	if json.Unmarshal(b, &body) != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	s, err := a.newSpec(ctx, p, &body, false)
	if err != nil {
		return nil, err
	}
	rec := brokerlocal.ConnectionRecord{Connector: s.m.ID, Major: uint(s.major), Fence: s.fence, Slots: manifest.Slots(*s.m)}
	lines := append([]string{"Connector " + s.m.ID + " " + s.m.Version + ": where each credential will be sent"},
		recordLines(rec)...)
	return append(lines, ConnectionScopeLines(p, s.scope, s.owner)...), nil
}

func (a *Admin) adoptStepUpDetails(ctx context.Context, p core.Principal, req core.StepUpRequest) ([]string, error) {
	_, c, err := a.visibleConnection(core.WithPrincipal(ctx, p), req.Params["connection"])
	if err != nil {
		return nil, err
	}
	var b struct {
		Record string `json:"record"`
		Scope  string `json:"scope"`
		Owner  string `json:"owner"`
	}
	if len(req.Body) > 0 && json.Unmarshal(req.Body, &b) != nil {
		return nil, kelso.New(problem.InvalidInput, "body")
	}
	if b.Record == "" {
		return nil, kelso.New(problem.InvalidInput, "record: the record_digest of the connection shown")
	}
	// The fence below is the record the adoption names, or none: the adoption applies only to that record.
	if err := sameRecord(c, b.Record); err != nil {
		return nil, err
	}
	rec, err := current(a.toChange(c))
	if err != nil {
		return nil, err
	}
	lines := append([]string{"Connector " + rec.Connector + " (major " + strconv.Itoa(int(rec.Major)) +
		"), as its broker host created it: where each credential is sent"}, recordLines(rec)...)
	if accountUnknown(c) {
		lines = append(lines, "The details of the account are not known, nor whether it administers the service: "+
			"check the connection after adopting it; only its owner can check a personal one")
	}
	return append(lines, ConnectionScopeLines(p, b.Scope, b.Owner)...), nil
}

// accountUnknown reports whether c has an account that no probe's answer has described here: the report that did was lost
// (06 Lost outcomes). Its missing administrator mark says nothing then.
func accountUnknown(c store.Connection) bool {
	return c.AccountID != nil && c.AccountLabel == nil && c.AccountKind == nil && !c.AccountAdmin
}

// recordLines names, slot by slot, every URL a record's fence lets each credential be sent to, and each slot whose
// credential has no fence of its own.
func recordLines(rec brokerlocal.ConnectionRecord) []string {
	slots := slices.Clone(rec.Slots)
	for s := range rec.Fence {
		slots = append(slots, s)
	}
	slices.Sort(slots)
	var out []string
	for _, slot := range slices.Compact(slots) {
		urls := fenceURLs(map[string][]brokerlocal.FenceEntry{slot: rec.Fence[slot]})
		if len(urls) == 0 {
			out = append(out, "+ credential slot "+strconv.Quote(slot)+", sent to no URL of its own")
			continue
		}
		for _, u := range urls {
			out = append(out, "+ the credential in slot "+strconv.Quote(slot)+" is sent to "+u)
		}
	}
	return out
}
