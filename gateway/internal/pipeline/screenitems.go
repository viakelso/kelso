package pipeline

import (
	"context"
	"encoding/json"
	"errors"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
)

// Screened is the result of ScreenItems: what the caller may see, its screening block, and what the filter
// withheld (to be sealed in the caller's transaction, never returned).
type Screened struct {
	Output    json.RawMessage
	Screening screen.Screening
	Withheld  []screen.WithheldValue
	Markers   int
	// Taint is the taint the read carries (TaintTracker.Observe on a call, Classify at intake), or the session's
	// when there is no tracker.
	Taint core.Taint
}

// ScreenOpts are the per-caller options of ScreenItems.
type ScreenOpts struct {
	// Intake marks WatchIntake's screening: the taint is classified (TaintTracker.Classify) and no session is
	// raised (23 Taint: intake records, delivery taints). Calls leave it false.
	Intake bool
	// NoDelimit leaves out the untrusted delimiters (Config.Delimiter): a file delivered as bytes (25 Handles) keeps
	// them out of the file, since they are model hygiene for content shown inline.
	NoDelimit bool
	// Unscreened are output paths whose content the caller knows no screening reads (core.RunResult.Unscreened):
	// they join the screening's unscreened list before the taint is taken.
	Unscreened []string
	// FieldMap replaces the op's field map (Config.FieldMaps): a raw call's (rawFieldMap).
	FieldMap *manifest.ContentMap
}

// ScreenItems screens an op output (steps 9 and 10 of a call) for a principal and its work session: the op's field
// map, the connection's filter configuration (Config.Filters, else Config.FilterConfig, else
// DefaultFilterConnection), the content filter, the session state, then Config.Taints and Config.Delimiter when set.
// Calls and WatchIntake (per watch owner) both use it, so the data rules apply to events exactly as to call results.
// With no hook configured its output is the content filter's, byte for byte. A FilterConfig error other than
// core.ErrNoFilterRules fails the screening: content never goes out under defaults because rules failed to load.
func (p *Pipeline) ScreenItems(ctx context.Context, pr core.Principal, session core.SessionRef, def core.OpDef,
	items json.RawMessage, opts ScreenOpts) (Screened, error) {
	fm := manifest.ContentMap{}
	if opts.FieldMap != nil {
		fm = *opts.FieldMap
	} else if p.cfg.FieldMaps != nil {
		if m, err := p.cfg.FieldMaps.FieldMap(ctx, pr.Workspace, def); err == nil && m != nil {
			fm = *m
		}
	}
	op := screen.Op{ID: def.Op.ID, Version: def.Op.Version, PrincipalKind: string(pr.Kind), Roles: pr.Roles, App: pr.App, Of: pr.Of()}
	con, err := p.filterConnection(ctx, pr, def)
	if err != nil {
		return Screened{}, err
	}
	filtered, sc := p.cfg.Filter.FilterResponse(core.WithScreening(ctx, pr.Workspace), con, op, fm, items)
	if filtered.JSON, err = digestOfShown(def, items, filtered.JSON); err != nil {
		return Screened{}, err
	}
	if session.ID != "" {
		sc.Session = &screen.SessionState{ID: string(session.ID), Taint: string(sessionTaint(session))}
	}
	if sc.Fields == nil {
		sc.Fields = []screen.FieldScreening{}
	}
	if sc.Unscreened == nil {
		sc.Unscreened = []string{}
	}
	for _, u := range opts.Unscreened {
		if !slices.Contains(sc.Unscreened, u) {
			sc.Unscreened = append(sc.Unscreened, u)
		}
	}
	out := Screened{Output: filtered.JSON, Screening: sc, Withheld: filtered.Withheld, Markers: len(filtered.Markers),
		Taint: sessionTaint(session)}
	switch {
	case p.cfg.Taints != nil && opts.Intake:
		t, err := p.cfg.Taints.Classify(ctx, pr.Workspace, &out.Screening)
		if err != nil {
			return Screened{}, err
		}
		out.Taint = t
	case p.cfg.Taints != nil:
		t, err := p.cfg.Taints.Observe(ctx, pr, session.ID, &out.Screening)
		if err != nil {
			return Screened{}, err
		}
		out.Taint = t
	}
	if p.cfg.Delimiter != nil && !opts.NoDelimit {
		d, err := p.cfg.Delimiter.Delimit(ctx, &out.Screening, out.Output)
		if err != nil {
			return Screened{}, err
		}
		out.Output = d
	}
	return out, nil
}

// filterConnection is the content-filter configuration of a call's connection: Config.Filters (which falls back to the
// default on error), else Config.FilterConfig (an error other than ErrNoFilterRules fails closed), else the default.
func (p *Pipeline) filterConnection(ctx context.Context, pr core.Principal, def core.OpDef) (screen.Connection, error) {
	if p.cfg.Filters != nil {
		if c, err := p.cfg.Filters.FilterConnection(ctx, pr, def); err == nil {
			return c, nil
		}
	}
	if p.cfg.FilterConfig != nil {
		c, err := p.cfg.FilterConfig.For(ctx, pr.Workspace, def.Connection)
		switch {
		case err == nil:
			return c, nil
		case !errors.Is(err, core.ErrNoFilterRules):
			return screen.Connection{}, kelso.Wrap(problem.Internal, err, "filter configuration")
		}
	}
	return DefaultFilterConnection(def.Connection, ""), nil
}

func sessionTaint(s core.SessionRef) core.Taint {
	if s.Taint == "" {
		return core.TaintNone
	}
	return s.Taint
}
