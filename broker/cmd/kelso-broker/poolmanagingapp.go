package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// This file is `kelso-broker pool managing-app`: which products have stores here, and the creation cap of all their stores
// (docs/design/37, The creation cap of an app).

// managingAppJSON is a managing app that the host allowed, or that has a creation cap from then.
type managingAppJSON struct {
	App         string      `json:"app"`
	NewStores   bool        `json:"new_stores"`   // its workspaces may get stores
	CreationCap ceilingJSON `json:"creation_cap"` // as in a broker's settings, for the connections made from now on in all its stores
	Problem     string      `json:"problem,omitempty"`
}

func managingAppsOut(s pool.Settings) []managingAppJSON {
	out := []managingAppJSON{}
	all := slices.Concat(s.Apps, slices.Collect(maps.Keys(s.Caps)))
	slices.Sort(all)
	for _, app := range slices.Compact(all) {
		limit, ok := s.Caps[app]
		if !ok {
			limit = brokerlocal.DefaultCreationCap()
		}
		m := managingAppJSON{App: app, NewStores: slices.Contains(s.Apps, app), CreationCap: ceilingOut(limit)}
		if slices.Contains(s.BadCaps, app) {
			m.Problem = "its creation cap can't be read, so new accounts are read only: set it again with kelso-broker pool managing-app allow " + app +
				" --allow-changes, or --allow-changes=false"
			if !m.NewStores {
				m.Problem += ", and then refuse it again"
			}
		}
		out = append(out, m)
	}
	return out
}

type managingAppArgs struct {
	App          string `json:"app"`
	Allow        bool   `json:"allow"`
	AllowChanges *bool  `json:"allow_changes,omitempty"` // nil: as it was
}

// changesCap is the creation cap that --allow-changes sets. Downloads keep the size that each connector names, as in a store that
// is read only: a smaller one would take something away with a flag that opens.
func changesCap() brokerlocal.Ceiling {
	c := brokerlocal.DefaultCreationCap()
	brokerlocal.AllowChanges(&c)
	c.Files = brokerlocal.TierAllow
	return c
}

const waitedText = "The pool takes up again the workspaces that it refused before."

func poolManagingApp(ctx context.Context, h *poolHost, raw json.RawMessage) (any, error) {
	var in managingAppArgs
	if err := decode(raw, &in); err != nil {
		return nil, err
	}
	var limit *brokerlocal.Ceiling
	if in.AllowChanges != nil {
		c := brokerlocal.DefaultCreationCap()
		if *in.AllowChanges {
			c = changesCap()
		}
		limit = &c
	}
	was, err := h.reg.SetApp(in.App, in.Allow, limit)
	if err != nil {
		return nil, err
	}
	if !in.Allow {
		return "workspaces of " + in.App + " get no new store in this pool; the stores it has stay", nil
	}
	waited := h.pool != nil && h.pool.Allowed(in.App)
	now := was
	if limit != nil {
		now = *limit
	}
	out := []string{"workspaces of " + in.App + " get a store in this pool from now on"}
	if waited {
		out = append(out, waitedText)
	}
	if now.Access == brokerlocal.AccessRead {
		out = append(out, "Accounts connected there from now on are read only. To let them be changed too, with uploads, requests kelso doesn't recognise and the services' own tools: kelso-broker pool managing-app allow "+in.App+" --allow-changes")
	} else {
		out = append(out, "Accounts connected there from now on may also be changed: upload files, send requests kelso doesn't recognise and use the services' own tools, as far as the app's ceiling at the gateway and the workspace's policy allow. "+
			"To make new ones read only again: kelso-broker pool managing-app allow "+in.App+" --allow-changes=false")
	}
	if limit == nil {
		return strings.Join(out, "\n"), nil
	}
	if within, _ := brokerlocal.CeilingNarrowing(was, now); !within {
		out = append(out, "Not changed: accounts that were connected before keep what they may do, also when they are connected again. To open one: "+
			"kelso-broker --state-dir <pool folder>/"+storesDir+"/WORKSPACE ceiling apply --connection ID --allow-changes")
	} else if within, _ := brokerlocal.CeilingNarrowing(now, was); !within {
		out = append(out, "Not changed: accounts that are connected now keep what they may do until they are disconnected. To narrow one: "+
			"kelso-broker --state-dir <pool folder>/"+storesDir+"/WORKSPACE ceiling apply --connection ID")
	}
	return strings.Join(append(out, h.noteAppCap(ctx, in.App)...), "\n"), nil
}

// noteAppCap has the stores in use write a new cap of their app down, and says which of them don't go by it, or not by it alone.
func (h *poolHost) noteAppCap(ctx context.Context, managing string) (notes []string) {
	all, err := h.reg.All()
	if err != nil {
		return []string{"WARNING: the stores where another creation cap counts can't be named: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, storesAnswer)
	defer cancel()
	type answer struct {
		state.CapStand
		err error
	}
	answers := askStores(ctx, h, func(a *app) answer {
		if a.st.ManagingApp() != managing {
			return answer{}
		}
		_ = h.noteChanges(a) // it logs what fails; the cap counts all the same
		c, err := a.state.CapStand()
		return answer{c, err}
	})
	var own, narrowed []string
	silent := 0
	for _, e := range all {
		if e.App != managing || e.State != pool.Bound {
			continue
		}
		switch a, ok := answers[e.Workspace]; {
		case !ok || a.err != nil:
			silent++
		case a.Own:
			own = append(own, e.Workspace)
		case a.Less:
			narrowed = append(narrowed, e.Workspace)
		}
	}
	follow := "To have one go by the app's alone: kelso-broker --state-dir <pool folder>/" + storesDir + "/WORKSPACE settings apply --follow-app"
	if len(own) > 0 {
		notes = append(notes, "Not changed: the stores of "+someOf(own)+" keep the creation cap that was set for them alone. "+follow)
	}
	if len(narrowed) > 0 {
		notes = append(notes, "Less is allowed in the stores of "+someOf(narrowed)+", because the gateway narrowed their settings. "+follow)
	}
	if silent > 0 {
		notes = append(notes, fmt.Sprintf("%d store(s) aren't in use or don't answer. This counts for them too, unless a creation cap was set for them alone "+
			"or the gateway narrowed it there", silent))
	}
	return notes
}

func someOf(workspaces []string) string {
	const most = 20
	if len(workspaces) <= most {
		return strings.Join(workspaces, ", ")
	}
	return strings.Join(workspaces[:most], ", ") + fmt.Sprintf(" and %d more", len(workspaces)-most)
}
