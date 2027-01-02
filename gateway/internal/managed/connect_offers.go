package managed

import (
	"context"
	"slices"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// ConnectorOffer says whether an account can be connected at a connector. With Known false nobody can tell yet.
type ConnectorOffer struct {
	Connector, Name string
	Known           bool
	NotOffered      string // why not; empty when it is offered
	// AgentRule is the provider's rule by which agents can't use an account that is connected now, from its date on. Before, the
	// account is offered all the same; from then on it is NotOffered.
	AgentRule *manifest.ProviderRule
	App       string      // when offered: product or shared, as in SignInOffer
	Ways      []SignInWay // that the pool offers; all of the connector's while that isn't known
	Default   string      // the way that a session without a choice takes, if it is among Ways
}

// Connectors lists this gateway's connectors for the calling app. Which OAuth apps there are is known only to the pool of a
// workspace, so without one, or before its pool has reported, only the ceiling and the operator's settings are known.
// newAccounts is SignInOffers.NewAccounts.
func (s *ConnectSessions) Connectors(ctx context.Context, by core.ManagingCaller, wsp core.WorkspaceID) (list []ConnectorOffer, newAccounts string, err error) {
	reg := s.cfg.Workspaces.r
	var offers SignInOffers
	if wsp != "" {
		if err = s.authorized(ctx, by, wsp); err == nil {
			offers, err = s.cfg.Port.Offers(ctx, wsp)
		}
		if err != nil {
			return nil, "", err
		}
	}
	app, err := reg.Get(ctx, by.App)
	if err != nil {
		return nil, "", err
	}
	settings, err := reg.ConnectSettings(ctx, by.App)
	if err != nil {
		return nil, "", err
	}
	out := make([]ConnectorOffer, 0, len(reg.cfg.Connectors))
	for _, id := range reg.cfg.Connectors {
		o := ConnectorOffer{Connector: id, Name: s.cfg.Port.Service(id), Known: true}
		switch {
		case !slices.Contains(app.Ceiling.Connectors, id):
			o.NotOffered = "outside_ceiling"
		case !slices.Contains(settings.Connectors, id):
			o.NotOffered = "turned_off"
		case !offers.Known:
			// What a service asks for depends on the way alone, and a new customer has no workspace to ask with.
			o.Known, o.Ways = false, connectWays[id]
			if len(o.Ways) > 0 {
				o.Default = o.Ways[0].ID
			}
		default:
			offer := connectOffer(offers.List, id, "")
			if offer == nil {
				o.NotOffered = connectNotOffered(offers.List, id)
				break
			}
			if o.AgentRule = offer.AgentRule; s.agentsShutOut(offer) != nil {
				o.NotOffered = "app_not_for_agents"
				break
			}
			o.App = offer.App
			var first bool
			if o.Ways, first = offeredWays(offers.List, id); first {
				o.Default = o.Ways[0].ID
			}
		}
		out = append(out, o)
	}
	return out, offers.NewAccounts, nil
}

// agentsShutOut refuses a new sign-in whose account no agent could use: the provider's rule holds, and the host hasn't stated that the
// OAuth app is marked for agents. Every managing app counts as an agent's (05 The use of a caller).
func (s *ConnectSessions) agentsShutOut(o *SignInOffer) error {
	if o.AgentRule == nil || s.now().Before(o.AgentRule.Since()) {
		return nil
	}
	return &kelso.Error{Code: problem.ProviderRule, Detail: o.Connector + ": " + o.AgentRule.Says() + ". Its MCP servers take only an OAuth app that is " +
		"marked for AI agents, and the host of kelso hasn't stated that of this one (kelso-broker pool oauth-app for-agents). Nothing was started"}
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
