package admin_test

import (
	"context"
	"strings"
	"testing"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/appuse"
)

// The list and the connection itself say the same of whole histories, for whoever asks, and nothing on a connection that is off.
func TestConnectionsSayWhatHistoryNeeds(t *testing.T) {
	for _, why := range []appuse.Reason{consents.BrokerStateUnknown, appuse.AppNotVerified, appuse.OwnAppNotEnabled} {
		t.Run(string(why), func(t *testing.T) {
			detail := consents.Withheld(consents.Refusal(why)).Detail
			var asked core.PrincipalID
			w := newWorldWith(t, func(c *admin.Config) {
				c.Histories = func(_ context.Context, p core.Principal, cons ...core.ConnectionID) (map[core.ConnectionID]catalog.Ability, error) {
					asked = p.ID
					out := map[core.ConnectionID]catalog.Ability{}
					for _, id := range cons {
						out[id] = catalog.Ability{Possible: true, Reason: string(why), Detail: detail}
						if why == appuse.OwnAppNotEnabled {
							a := out[id]
							a.App = appuse.OwnApp
							out[id] = a
						}
					}
					return out, nil
				}
			})
			w.create("work", gen.ShortcutReadOnly, nil)
			check := func(from string, c gen.Connection, want bool) {
				t.Helper()
				if (c.Abilities != nil) != want {
					t.Fatalf("%s, %s: %+v", from, c.Status, c.Abilities)
				}
				if !want {
					return
				}
				h := c.Abilities.History
				if h == nil || !h.Possible || h.Permitted || h.Reason == nil || *h.Reason != string(why) || h.Detail == nil || *h.Detail != detail ||
					((h.App != nil) != (why == appuse.OwnAppNotEnabled)) || (h.App != nil && *h.App != gen.ConnectionAbilityAppOwn) || h.Needed != nil || asked != w.owner {
					t.Errorf("%s: %+v, asked for %s", from, h, asked)
				}
			}
			for _, on := range []bool{true, false} {
				if !on {
					if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); err != nil {
						t.Fatal(err)
					}
				}
				check("the connection", w.get("work"), on)
				res, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
				if err != nil {
					t.Fatal(err)
				}
				for _, c := range res.(gen.ListConnections200JSONResponse).Items {
					check("the list", c, on)
				}
			}
		})
	}
}

// Pool stores lack Socket Mode, including ordinary workspaces. The connection and list say so before a watch is tried.
func TestConnectionsSaySocketModeUnavailableInPool(t *testing.T) {
	for _, tc := range []struct {
		name            string
		managed, pooled bool
	}{{"ordinary broker", false, false}, {"managed pool", true, false}, {"ordinary workspace in pool", false, true}} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorldWith(t, func(c *admin.Config) {
				c.Managed = func(context.Context, core.WorkspaceID) (bool, error) { return tc.managed, nil }
				c.Histories = nil
			})
			if tc.pooled {
				w.q(func(q *store.Queries) error {
					return q.StoreStandingAdd(w.ctx, string(w.wsp), string(w.broker.brk), true)
				})
			}
			preset := gen.ShortcutReadOnly
			_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
				BrokerGroup: "default", Connector: "slack", Label: "chat", Shortcut: &preset}})
			if err != nil {
				t.Fatal(err)
			}
			check := func(c gen.Connection) {
				t.Helper()
				if !tc.managed && !tc.pooled {
					if c.Abilities != nil && c.Abilities.SocketModeEvents != nil {
						t.Fatal("ordinary broker's Socket Mode disabled")
					}
					return
				}
				if c.Abilities == nil {
					t.Fatal("missing abilities")
				}
				a := c.Abilities.SocketModeEvents
				if a == nil || a.Possible || a.Permitted || a.Reason == nil || *a.Reason != "socket_mode_unavailable_in_pool" || a.Detail == nil || !strings.Contains(*a.Detail, "polling watches") {
					t.Fatalf("ability: %+v", a)
				}
			}
			check(w.get("chat"))
			res, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
			if err != nil {
				t.Fatal(err)
			}
			for _, c := range res.(gen.ListConnections200JSONResponse).Items {
				check(c)
			}
		})
	}
}
