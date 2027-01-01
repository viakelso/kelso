package admin_test

import (
	"context"
	"testing"

	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/consents"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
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
