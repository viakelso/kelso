package core

import (
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// AppCeiling is what the operator allows the app that manages a workspace, as far as a token and a decision meet it
// (37 The ceiling and the stop). It comes with the live check and is never changed afterwards: a new one is read with the
// next request.
type AppCeiling struct {
	Scopes     []string
	Connectors []string
	Operations []string // an operation's id, or the part of it up to a dot and then "*"
	RawHTTP    bool
	RawGraphQL bool
	MCPTools   bool
	// The loosest permission per category.
	Read, Write, Outward, HighRisk Outcome
	// SteeringOff takes back the protection against steering for derived tokens.
	SteeringOff bool
}

// AllowsScope reports whether a token may carry a scope. The raw doors have scopes of their own, which the doors decide.
func (c *AppCeiling) AllowsScope(scope string) bool {
	switch scope {
	case ScopeHTTPRaw:
		return c.RawHTTP
	case ScopeGraphQLRaw:
		return c.RawGraphQL
	}
	return slices.Contains(c.Scopes, scope)
}

// Outside names what of a call the ceiling leaves out: its connector, its raw door or the operation called, "" for nothing.
// What an operation covers isn't asked: this limit is about what may be called, as a token's operations are.
func (c *AppCeiling) Outside(d Descriptor) string {
	if !slices.Contains(c.Connectors, d.Connection.Connector) {
		return d.Connection.Connector
	}
	switch d.Tier {
	case TierHTTP:
		if !c.RawHTTP {
			return ScopeHTTPRaw
		}
		return ""
	case TierGraphQL:
		if !c.RawGraphQL {
			return ScopeGraphQLRaw
		}
		return ""
	case TierMCP:
		if !c.MCPTools {
			return "mcp_tools"
		}
		return ""
	}
	if d.Op == nil {
		return "operation"
	}
	if !slices.ContainsFunc(c.Operations, func(p string) bool {
		prefix, open := strings.CutSuffix(p, "*")
		return p == d.Op.ID || open && strings.HasPrefix(d.Op.ID, prefix)
	}) {
		return d.Op.ID
	}
	return ""
}

// Including returns the ceiling with op on its list, for a read that belongs to a call on the list: one a write
// makes as part of itself, or the item its answer shows. The connector and the permissions still count. Nil stays nil.
func (c *AppCeiling) Including(op string) *AppCeiling {
	if c == nil {
		return nil
	}
	with := *c
	with.Operations = append(slices.Clone(c.Operations), op)
	return &with
}

// Loosest is the strictest of the ceiling's permissions for the categories, and the category that gives it. A category
// that isn't known is refused.
func (c *AppCeiling) Loosest(categories []string) (Outcome, string) {
	out, by := Outcome(""), ""
	for _, cat := range categories {
		o := OutcomeDeny
		switch cat {
		case manifest.CategoryRead:
			o = c.Read
		case manifest.CategoryWrite:
			o = c.Write
		case manifest.CategoryOutward:
			o = c.Outward
		case manifest.CategoryHighRisk:
			o = c.HighRisk
		}
		if by == "" || o.Restrictiveness() > out.Restrictiveness() {
			out, by = o, cat
		}
	}
	if by == "" {
		return OutcomeDeny, ""
	}
	return out, by
}

// MissingScope refuses a request whose caller lacks a scope. In a managed workspace it says when the ceiling is what leaves
// it out, because then no other token would help. For an agent of the workspace it says so of events, which none of them gets.
func MissingScope(p Principal, scope string) *kelso.Error {
	if p.Ceiling != nil && !p.Ceiling.AllowsScope(scope) {
		return &kelso.Error{Code: problem.CeilingDenied, Detail: scope, Layer: kelso.LayerOperator}
	}
	if p.Of() == OfWorkspace && (scope == ScopeEventsWatch || scope == ScopeEventsRead) {
		return kelso.New(problem.InsufficientScope, scope+NoEventsForWorkspaceAgents)
	}
	return kelso.New(problem.InsufficientScope, scope)
}

// NoEventsForWorkspaceAgents follows the scope in the refusal.
const NoEventsForWorkspaceAgents = ": an agent of the workspace has no watches, subscriptions or events yet, and no other login of it changes that; " +
	"a person's agent can have them"

// RawNeedsWrite refuses a raw request that isn't recognised as a read to a login without ops:write (MissingScope). The
// detail starts with the scope, as every missing scope's does, and says who can give it.
func RawNeedsWrite(p Principal) *kelso.Error {
	e := MissingScope(p, ScopeOpsWrite)
	if e.Code == problem.InsufficientScope {
		e.Detail += ": kelso doesn't recognise this request as a read, so the login needs the right to change things; " +
			"whoever gave the login can give a new one with it"
	}
	return e
}
