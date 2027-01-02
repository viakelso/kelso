package managed

import (
	"context"
	"slices"

	"viakelso.com/kelso/gateway/internal/core"
)

// ConnectorOffer says whether an account can be connected at a connector. With Known false nobody can tell yet.
type ConnectorOffer struct {
	Connector, Name string
	Known           bool
	NotOffered      string // why not; empty when it is offered
	App             string // when offered: product or shared, as in SignInOffer
}

// Connectors lists this gateway's connectors for the calling app. Which OAuth apps there are is known only to the pool of a
// workspace, so without one, or before its pool has reported, only the ceiling and the operator's settings are known.
func (s *ConnectSessions) Connectors(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID) ([]ConnectorOffer, error) {
	reg := s.cfg.Workspaces.r
	var offers []SignInOffer
	known := false
	if wsp != "" {
		err := s.authorized(ctx, by, wsp)
		if err == nil {
			offers, known, err = s.cfg.Port.Offers(ctx, wsp)
		}
		if err != nil {
			return nil, err
		}
	}
	app, err := reg.Get(ctx, by.App)
	if err != nil {
		return nil, err
	}
	settings, err := reg.ConnectSettings(ctx, by.App)
	if err != nil {
		return nil, err
	}
	out := make([]ConnectorOffer, 0, len(reg.cfg.Connectors))
	for _, id := range reg.cfg.Connectors {
		o := ConnectorOffer{Connector: id, Name: s.cfg.Port.Service(id), Known: true}
		switch {
		case !slices.Contains(app.Ceiling.Connectors, id):
			o.NotOffered = "outside_ceiling"
		case !slices.Contains(settings.Connectors, id):
			o.NotOffered = "turned_off"
		case !known:
			o.Known = false
		default:
			if offer := connectOffer(offers, id); offer != nil {
				o.App = offer.App
			} else {
				o.NotOffered = connectNotOffered(offers, id)
			}
		}
		out = append(out, o)
	}
	return out, nil
}

// connectNotOffered turns the pool's reason into one a product can act on; no row at all means the pool has no way for it.
func connectNotOffered(offers []SignInOffer, connector string) string {
	for _, o := range offers {
		if o.Connector != connector {
			continue
		}
		switch o.Reason {
		case "no_oauth_app":
			return o.Reason
		case "app_needs_servers", "destination_not_admitted":
			return "needs_operator"
		}
	}
	return "unsupported"
}
