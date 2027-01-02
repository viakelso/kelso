package main

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"slices"
	"strings"

	"viakelso.com/kelso/broker/internal/pool"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// This file is `kelso-broker pool managing-app`: which products have stores here, and the creation cap of all their stores
// (docs/design/37, The creation cap of an app).

// managingAppJSON is a managing app that the host allowed, or that has a creation cap from then.
type managingAppJSON struct {
	App         string      `json:"app"`
	NewStores   bool        `json:"new_stores"`   // its workspaces may get stores
	CreationCap ceilingJSON `json:"creation_cap"` // as in a broker's settings, for the connections made from now on in all its stores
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
		out = append(out, managingAppJSON{App: app, NewStores: slices.Contains(s.Apps, app), CreationCap: ceilingOut(limit)})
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
	now := was
	if limit != nil {
		now = *limit
	}
	out := []string{"workspaces of " + in.App + " get a store in this pool from now on"}
	if now.Access == brokerlocal.AccessRead {
		out = append(out, "Accounts connected there from now on are read only. To let them be changed too: kelso-broker pool managing-app allow "+in.App+" --allow-changes")
	} else {
		out = append(out, "Accounts connected there from now on may also be changed, as far as the app's ceiling at the gateway and the workspace's policy allow. "+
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

// noteAppCap has the stores in use write a new cap of their app down, and says which of them don't go by it.
func (h *poolHost) noteAppCap(ctx context.Context, managing string) (notes []string) {
	all, err := h.reg.All()
	if err != nil {
		return []string{"WARNING: the stores that have a creation cap of their own can't be named: " + err.Error()}
	}
	ctx, cancel := context.WithTimeout(ctx, storesAnswer)
	defer cancel()
	type answer struct {
		own bool
		err error
	}
	answers := askStores(ctx, h, func(a *app) answer {
		if a.st.ManagingApp() != managing {
			return answer{}
		}
		_ = h.noteChanges(a) // it logs what fails; the cap counts all the same
		own, err := a.state.OwnCap()
		return answer{own, err}
	})
	var own []string
	silent := 0
	for _, e := range all {
		if e.App != managing || e.State != pool.Bound {
			continue
		}
		switch a, ok := answers[e.Workspace]; {
		case !ok || a.err != nil:
			silent++
		case a.own:
			own = append(own, e.Workspace)
		}
	}
	if len(own) > 0 {
		const most = 20
		more := ""
		if len(own) > most {
			more = fmt.Sprintf(" and %d more", len(own)-most)
			own = own[:most]
		}
		notes = append(notes, "Not changed: the stores of "+strings.Join(own, ", ")+more+" keep the creation cap that was set for them alone. "+
			"One goes by the app's again when it is given the same: kelso-broker --state-dir <pool folder>/"+storesDir+"/WORKSPACE settings apply")
	}
	if silent > 0 {
		notes = append(notes, fmt.Sprintf("%d store(s) aren't in use or don't answer. This counts for them too, unless a creation cap was set for them alone", silent))
	}
	return notes
}
