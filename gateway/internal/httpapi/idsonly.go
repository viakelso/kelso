package httpapi

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// A request that changes a connection or a broker group names it by its id. A name may lead to another one by the time the
// change is made: after a passkey step, or once somebody confirms a change set.

// takesNames are the routes that act through a connection instead of changing it: an agent calls them with the name it was
// given.
var takesNames = map[string]bool{
	"POST /v1/connections/{connection}/ops/{op}": true,
	"POST /v1/connections/{connection}/http":     true,
	"POST /v1/connections/{connection}/graphql":  true,
	"POST /v1/connections/{connection}/mcp":      true,
}

// bodyGroups are the body fields that name a broker group. A new one also needs its case in groupIn.
var bodyGroups = map[string]string{
	"POST /v1/admin/connections":              "broker_group",
	"POST /v1/admin/connections/confirmation": "broker_group",
	"POST /v1/admin/brokers/{broker}/move":    "group",
}

var errConnectionName = kelso.New(problem.InvalidInput, "connection: a change names the connection by its id (con_…), not by "+
	"its name; GET /v1/connections/{name} shows it")

// heldName is what is wrong with an item that a gateway which still took names kept.
const heldName = "names a connection or a broker group by its name, which can lead to another one by now; propose the set again"

// idsOnly refuses a change on route, as the router writes it, that names a connection or a broker group by anything but its
// id. param and field give a path value and a text of the body, "" when there is none.
func idsOnly(route string, param, field func(string) string) error {
	if strings.HasPrefix(route, http.MethodGet+" ") || takesNames[route] {
		return nil
	}
	if strings.Contains(route, "{connection}") && ids.Check(ids.PrefixConnection, param("connection")) != nil {
		return errConnectionName
	}
	if strings.Contains(route, "{group}") {
		return groupID("group", param("group"))
	}
	if f := bodyGroups[route]; f != "" {
		return groupID(f, field(f))
	}
	return nil
}

// heldIDs is idsOnly for a change that is kept until somebody confirms it. A watch may be created with a name, at once, but
// not proposed with one.
func heldIDs(route string, params map[string]string, body json.RawMessage) error {
	var fields map[string]json.RawMessage
	_ = json.Unmarshal(body, &fields)
	field := func(k string) (v string) { _ = json.Unmarshal(fields[k], &v); return v }
	if route == "POST /v1/watches" && ids.Check(ids.PrefixConnection, field("connection")) != nil {
		return errConnectionName
	}
	return idsOnly(route, func(k string) string { return params[k] }, field)
}

func groupID(field, v string) error {
	if ids.Check(ids.PrefixBrokerGroup, v) != nil {
		return kelso.New(problem.InvalidInput, field+": a change names the broker group by its id (bgr_…), not by its name; "+
			"GET /v1/admin/broker-groups and GET /v1/catalog/connectors list the ids")
	}
	return nil
}

// changesByID is idsOnly for a request that reached its operation, a replayed item of a change set included.
func changesByID(f gen.StrictHandlerFunc) gen.StrictHandlerFunc {
	return func(ctx context.Context, w http.ResponseWriter, r *http.Request, req any) (any, error) {
		if err := idsOnly(r.Pattern, r.PathValue, func(string) string { return groupIn(req) }); err != nil {
			return nil, err
		}
		return f(ctx, w, r, req)
	}
}

// groupIn is the broker group in the body of a request of bodyGroups, as its operation reads it.
func groupIn(req any) string {
	switch r := req.(type) {
	case gen.CreateConnectionRequestObject:
		if r.Body != nil {
			return r.Body.BrokerGroup
		}
	case gen.PrepareConnectionConfirmationRequestObject:
		if r.Body != nil {
			return r.Body.BrokerGroup
		}
	case gen.MoveBrokerRequestObject:
		if r.Body != nil {
			return r.Body.Group
		}
	}
	return ""
}
