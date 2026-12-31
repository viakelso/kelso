package main

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/pkg/brokerlocal"
)

// hostListJSON is the host's list as the operator writes it (api/cddl/broker-local.cddl names).
type hostListJSON struct {
	Products []productJSON `json:"products"`
}

type productJSON struct {
	ID          string   `json:"id"`
	ManagingApp string   `json:"managing_app,omitempty"`
	Apps        []string `json:"apps,omitempty"`
}

func hostListShow(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	if err := decode(raw, &struct{}{}); err != nil {
		return nil, err
	}
	l, err := a.state.HostList()
	if err != nil {
		return nil, err
	}
	out := hostListJSON{Products: []productJSON{}}
	for _, p := range l.Products {
		out.Products = append(out.Products, productJSON{ID: p.ID, ManagingApp: p.ManagingApp, Apps: p.Apps})
	}
	return out, nil
}

func hostListApply(_ context.Context, a *app, raw json.RawMessage) (any, error) {
	var in hostListJSON
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	if in.Products == nil {
		return nil, usagef(`host-list apply: the input has no "products"; to empty the list, give {"products": []}`)
	}
	var l brokerlocal.HostList
	for _, p := range in.Products {
		l.Products = append(l.Products, brokerlocal.Product{ID: p.ID, ManagingApp: p.ManagingApp, Apps: p.Apps})
	}
	changed, err := a.state.SetHostList(l)
	if err != nil {
		return nil, err
	}
	if !changed {
		return "host list unchanged", nil
	}
	return "host list applied: it counts for sign-ins that begin from now on", nil
}
