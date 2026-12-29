package fakegw

import (
	"context"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
	"viakelso.com/kelso/sdk/go/view"
)

// CallOpAny answers POST /v1/ops/{op} (the gateway chooses the account) the way 24 Choosing the account states
// it, over g.Catalog and g.Connections: the body's connection (by id or label), else the view's default for the
// op's service, else the only connection of the op inside the view, else account_ambiguous with the choices. An
// explicit choice or a default never falls back: a connection that can't run the op is account_unknown, one outside
// the view outside_focus. The chosen call is then answered by g.OpResult, as the connection's own route is, with the
// connection as the request named it (or the chosen id) and the account set on the result.
func (g *Gateway) CallOpAny(_ context.Context, req gen.CallOpAnyRequestObject) (gen.CallOpAnyResponseObject, error) {
	prob := func(code string, status int, title string, choices []gen.Choice) gen.CallOpAnyResponseObject {
		p := Prob(code, status, "")
		if title != "" {
			p.Title = title
		}
		if len(choices) > 0 {
			p.Choices = &choices
		}
		return gen.CallOpAnydefaultApplicationProblemPlusJSONResponse{Body: p, StatusCode: status}
	}
	if req.Body == nil {
		return prob("invalid_input", 400, "", nil), nil
	}
	op := g.catalogOp(req.Op)
	if op == nil {
		return prob("not_found", 404, "", nil), nil
	}
	service, _, _ := strings.Cut(op.Id, ".")
	var v view.View
	hasView := req.Params.KelsoView != nil
	if hasView {
		var err error
		if v, err = view.Decode(*req.Params.KelsoView); err != nil {
			return prob("invalid_input", 400, "Kelso-View", nil), nil
		}
	}
	runs := map[string]bool{} // the connections that can run the op (visibility and token, never policy)
	for _, c := range op.Connections {
		runs[c.Connection] = true
	}
	choices := g.choices(service, op, func(id string) bool { return !hasView || v.AllowsAccount(id) })
	named := ""
	chosenBy := gen.CallAccountChosenBy("explicit")
	id := ""
	switch {
	case req.Body.Connection != nil:
		named = *req.Body.Connection
		id = g.connectionID(service, op, named)
	case hasView:
		if d, from, ok := v.Default(service); ok {
			id, chosenBy = d, gen.CallAccountChosenBy(from)
		}
	}
	if id == "" && (named != "" || chosenBy != "explicit") {
		return prob("account_unknown", 404, "", choices), nil
	}
	if id != "" {
		switch {
		case !runs[id]:
			return prob("account_unknown", 404, "", choices), nil
		case hasView && !v.AllowsAccount(id):
			return prob("outside_focus", 403, "", choices), nil
		}
	} else {
		switch len(choices) {
		case 0:
			return prob("not_found", 404, "", nil), nil
		case 1:
			id, chosenBy = *choices[0].Id, "only"
		default:
			return prob("account_ambiguous", 409, op.Id+" can run on "+strconv.Itoa(len(choices))+" accounts; name one", choices), nil
		}
	}
	if named == "" {
		named = id
	}
	if g.OpResult == nil {
		return prob("not_found", 404, "", nil), nil
	}
	account := g.account(service, id, chosenBy)
	r1 := g.OpResult(gen.CallOpRequestObject{Connection: named, Op: req.Op, Body: &req.Body.Input,
		Params: gen.CallOpParams{IdempotencyKey: req.Params.IdempotencyKey, KelsoDryRun: req.Body.DryRun, KelsoView: req.Params.KelsoView}})
	switch r := r1.(type) {
	case gen.CallOp200JSONResponse:
		if r.Account == nil {
			r.Account = &account
		}
		return gen.CallOpAny200JSONResponse(r), nil
	case gen.CallOp202JSONResponse:
		if r.Account == nil {
			r.Account = &account
		}
		return gen.CallOpAny202JSONResponse(r), nil
	case gen.CallOpdefaultApplicationProblemPlusJSONResponse:
		return gen.CallOpAnydefaultApplicationProblemPlusJSONResponse(r), nil
	}
	return prob("internal", 500, "", nil), nil
}

// catalogOp finds "id" (its latest version) or "id@version" in g.Catalog.
func (g *Gateway) catalogOp(ref string) *gen.CatalogOp {
	id, ver, hasVer := strings.Cut(ref, "@")
	var best *gen.CatalogOp
	for i := range g.Catalog.Ops {
		op := &g.Catalog.Ops[i]
		if op.Id != id || hasVer && strconv.Itoa(op.Version) != ver {
			continue
		}
		if best == nil || op.Version > best.Version {
			best = op
		}
	}
	return best
}

// connectionID finds a connection of the service by id or label (in g.Connections, or as the op's catalog entry
// labels it); "" when none matches.
func (g *Gateway) connectionID(service string, op *gen.CatalogOp, ref string) string {
	for _, c := range g.Connections {
		if c.Connector == service && (c.Id == ref || c.Label == ref) {
			return c.Id
		}
	}
	for _, c := range op.Connections {
		if c.Connection == ref || c.Label != nil && *c.Label == ref {
			return c.Connection
		}
	}
	return ""
}

// choices lists the op's connections that keep(id) allows, as the gateway names them: service@label.
func (g *Gateway) choices(service string, op *gen.CatalogOp, keep func(string) bool) []gen.Choice {
	var out []gen.Choice
	for _, c := range op.Connections {
		if !keep(c.Connection) {
			continue
		}
		a := g.account(service, c.Connection, "")
		if a.Label == nil && c.Label != nil {
			a.Label, a.Ref = c.Label, service+"@"+*c.Label
		}
		out = append(out, gen.Choice{Ref: a.Ref, Id: &a.Id, Label: a.Label, Identity: a.Identity, Kind: (*gen.ChoiceKind)(a.Kind)})
	}
	slices.SortFunc(out, func(a, b gen.Choice) int { return strings.Compare(a.Ref, b.Ref) })
	return out
}

// account describes a connection as call results name it.
func (g *Gateway) account(service, id string, by gen.CallAccountChosenBy) gen.CallAccount {
	a := gen.CallAccount{Id: id, Ref: service + "@" + id, ChosenBy: by}
	for _, c := range g.Connections {
		if c.Id != id {
			continue
		}
		if c.Label != "" {
			label := c.Label
			a.Label, a.Ref = &label, service+"@"+label
		}
		a.Identity, a.Kind = c.AccountLabel, (*gen.CallAccountKind)(c.AccountKind)
	}
	return a
}
