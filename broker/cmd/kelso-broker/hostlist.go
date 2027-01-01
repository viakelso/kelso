package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// hostListJSON is the host's list as the operator writes it (api/cddl/broker-local.cddl names).
type hostListJSON struct {
	Hosted        bool                        `json:"hosted"`
	Products      []productJSON               `json:"products"`
	OwnApps       []ownAppJSON                `json:"own_apps,omitempty"`
	SignInServers []brokerlocal.SignInServers `json:"sign_in_servers,omitempty"`
}

type ownAppJSON struct {
	Service string `json:"service"`
	Use     string `json:"use"`
	RestsOn string `json:"rests_on"`
}

type productJSON struct {
	ID          string   `json:"id"`
	Name        string   `json:"name,omitempty"`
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
	return hostListOut(l), nil
}

func hostListOut(l brokerlocal.HostList) hostListJSON {
	out := hostListJSON{Hosted: l.Hosted, Products: []productJSON{}}
	for _, p := range l.Products {
		out.Products = append(out.Products, productJSON{ID: p.ID, Name: p.Name, ManagingApp: p.ManagingApp, Apps: p.Apps})
	}
	for _, o := range l.OwnApps {
		out.OwnApps = append(out.OwnApps, ownAppJSON(o))
	}
	out.SignInServers = l.SignInServers
	return out
}

func hostListIn(raw json.RawMessage) (l brokerlocal.HostList, err error) {
	var in hostListJSON
	if err := decode(raw, &in); err != nil {
		return l, err
	}
	if in.Products == nil {
		return l, usagef(`host-list apply: the input has no "products"; to empty the list, give {"products": []}`)
	}
	l.Hosted = in.Hosted
	l.SignInServers = in.SignInServers
	for _, p := range in.Products {
		l.Products = append(l.Products, brokerlocal.Product{ID: p.ID, Name: p.Name, ManagingApp: p.ManagingApp, Apps: p.Apps})
	}
	for _, o := range in.OwnApps {
		l.OwnApps = append(l.OwnApps, brokerlocal.OwnAppUse(o))
	}
	return l, nil
}

func hostListApply(ctx context.Context, a *app, raw json.RawMessage) (any, error) {
	l, err := hostListIn(raw)
	if err != nil {
		return nil, err
	}
	lost, unread, lostErr := a.state.LostApps(ctx, l) // a list that can't be read is replaced all the same
	changed, err := a.state.SetHostList(l)
	if err != nil {
		return nil, err
	}
	a.notify()
	if !changed {
		return "host list unchanged", nil
	}
	mode, err := a.state.InstallMode()
	if err != nil {
		return nil, err
	}
	return fmt.Sprintf("host list applied: it counts for sign-ins that begin from now on. This broker is %s.", mode) +
		lostText(lost, unread, lostErr), nil
}

// lostText warns of the sign-ins that a change of the list locks out.
func lostText(lost []state.LostApps, unread int, err error) string {
	if err != nil {
		return "\nWARNING: the list before couldn't be read, so it isn't known which sign-ins this concerns"
	}
	var b strings.Builder
	for _, p := range lost {
		if p.Withdrawn > 0 {
			fmt.Fprintf(&b, "\nWARNING: %s belonged to product %s, whose consent is withdrawn for %d credential(s). The withdrawal "+
				"names the product, so it doesn't stand against them under another one. If they belong to another product now, withdraw that one's consent "+
				"too: kelso-broker consent list shows where.", strings.Join(p.Apps, ", "), p.Product, p.Withdrawn)
		}
		if p.SignIns == 0 {
			continue
		}
		fmt.Fprintf(&b, "\nWARNING: %s belonged to product %s, which %d stored sign-in(s) were made for. On those connections "+
			"nobody can sign in again through it. If you meant to rename the product, keep its id and change its name.",
			strings.Join(p.Apps, ", "), p.Product, p.SignIns)
	}
	if unread > 0 {
		fmt.Fprintf(&b, "\nWARNING: %d stored credential(s) don't open, so it isn't known whether this concerns them", unread)
	}
	return b.String()
}
