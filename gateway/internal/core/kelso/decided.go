package kelso

import (
	"strings"

	"viakelso.com/kelso/api/problem"
)

// Layer is the place whose limit refused a request (13 Errors, decided_by).
type Layer string

// The layers of today's limits.
const (
	LayerKelso         Layer = "kelso"         // a rule in code that no setting changes
	LayerService       Layer = "service"       // the service's own permission
	LayerBroker        Layer = "broker"        // the connection's ceiling at its broker
	LayerOperator      Layer = "operator"      // the gateway's configuration
	LayerAuthorization Layer = "authorization" // what the token was given
	LayerWorkspace     Layer = "workspace"     // the workspace's policy
	LayerConnection    Layer = "connection"    // what the owner of a personal connection set for it
	LayerProtection    Layer = "protection"    // the floor and the protection against steering
)

// refusalCeiling is grant.RefusalCeilingDenied, which this leaf package doesn't import (core.TestDecidedBy compares them).
const refusalCeiling = "ceiling_denied"

// changedBy is who can change a layer's limit.
var changedBy = map[Layer]string{
	LayerKelso:         "nobody",
	LayerService:       "service",
	LayerBroker:        "broker_operator",
	LayerOperator:      "operator",
	LayerAuthorization: "grantor",
	LayerWorkspace:     "workspace_admin",
	LayerConnection:    "connection_owner",
	LayerProtection:    "workspace_admin",
}

// DecidedBy is what a refusal says about the limit that decided it.
type DecidedBy struct {
	Layer     Layer
	Rule      string // the deciding rule's id, "" when the layer has none
	ChangedBy string
	Caller    bool // the caller is the one who can change it
}

// DecidedBy is the limit that refused, nil when e isn't the refusal of a known one. It says nothing the caller isn't told
// anyway: a rule that Detail doesn't name was kept from the caller on purpose, and then nothing is said, its layer included.
func (e *Error) DecidedBy() *DecidedBy {
	l := e.Layer
	if l == "" && e.Code == problem.BrokerRefused && e.Refusal == refusalCeiling {
		l = LayerBroker
	}
	by, ok := changedBy[l]
	if !ok || !strings.HasPrefix(e.Detail, e.Rule) {
		return nil
	}
	return &DecidedBy{Layer: l, Rule: e.Rule, ChangedBy: by, Caller: e.Caller && l == LayerConnection}
}
