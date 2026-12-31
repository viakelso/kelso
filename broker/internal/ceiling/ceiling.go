// Package ceiling enforces a connection's broker-local ceiling on each grant: step 6 of the broker's verification
// order (06 Verification order, 06 Ceiling). Within the ceiling the broker runs what the gateway signs; outside it,
// nothing, whoever signed the grant.
//
// Check is the static part (status, root principal, op patterns, access level and the raw and MCP tiers). Limiter
// is the dynamic part (requests per second with a burst, concurrency per connection, and the broker-wide in-flight
// cap).
package ceiling

import (
	"slices"

	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Pseudo-op ids of the raw tiers (grant http-action op).
const (
	OpRawHTTP    = "http.raw"
	OpRawGraphQL = "graphql.raw"
)

// OpOAuthComplete is the credential op a locally begun flow completes with.
const OpOAuthComplete = "oauth.complete"

// OpDestroy destroys a credential in a broker pool's store (37 Destroying a credential).
const OpDestroy = "destroy"

// DestroyBucket is the Limiter's name for all destructions of one store, by the name of its keys (store.KeySpace), and
// DestroyRate their rate. Stores that share a Limiter don't use up each other's. A connection's own rate may be 0 or used
// up by a slow call, and must not keep its credential from being destroyed. No connection id has this form.
func DestroyBucket(keySpace string) string { return "\x00destroy\x00" + keySpace }

// DestroyRate lets a whole workspace be destroyed quickly, and bounds a flood of orders: each makes a new store key.
var DestroyRate = brokerlocal.Rate{RPS: 10, Burst: 50, Concurrency: 4}

func denied(reason string) error {
	return &grant.Error{Code: grant.RefusalCeilingDenied, Reason: reason}
}

// tierAllows reports whether a raw or MCP tier allows a request of the given kind: deny nothing, read only reads,
// allow everything.
func tierAllows(tier, kind string) bool {
	switch tier {
	case brokerlocal.TierAllow:
		return true
	case brokerlocal.TierRead:
		return kind == manifest.KindRead
	}
	return false
}

// Check checks a verified grant against the connection's ceiling. Errors are *grant.Error with code ceiling_denied;
// the reason names the field, never grant content.
//
//   - A disabled connection runs nothing.
//   - root_principals, when present, must contain the grant's chain root. A personal connection is bound to its
//     owner whatever its ceiling says (14 Shared and personal connections): only chains rooted at the owner run on
//     it. The one exception is localFlow: an oauth.complete whose state is a flow the broker's local operator began
//     (`kelso-broker oauth start`), which the caller checks against the state the broker itself holds. Nothing the
//     gateway signs (the chain root included) can claim it.
//   - http typed ops: the op id must be covered by an ops pattern, and a read connection runs reads only.
//   - http.raw: the raw tier must allow the grant's class (read: reads only).
//   - graphql.raw: the raw tier must allow the grant's class, as for http.raw. A read class holds only for a
//     pinned query (graphql.queries) or a document of queries and fragments only that names no sensitive root
//     (manifest.QueryOnly), which step 8 checks: under a read-only ceiling raw GraphQL never runs a mutation or a
//     subscription (31 The broker classifies too).
//   - mcp: the mcp tier must allow the class and the call's egress.
//   - mail: the op id must be covered by an ops pattern, and a read connection runs reads only; the owner's held
//     mail verbs (mailwire.OwnerOp) are not bound by either.
//   - credential and stream actions have no op or tier; the status and root checks apply.
//   - destroying a credential is bound by nothing here: it only takes access away, and the connection is disabled first.
//
// The grant's class is not trusted here for writes: step 8 checks it is not weaker than the manifest's class.
func Check(rec brokerlocal.ConnectionRecord, g grant.Grant, localFlow bool) error {
	c := rec.Ceiling
	if g.Act.K == grant.ActionCredential && g.Act.Op == OpDestroy {
		return nil
	}
	if rec.Status != brokerlocal.StatusActive {
		return denied("connection disabled")
	}
	local := localFlow && g.Act.K == grant.ActionCredential && g.Act.Op == OpOAuthComplete
	if len(c.RootPrincipals) > 0 && !slices.Contains(c.RootPrincipals, g.Chain.Root) && !local {
		return denied("root principal")
	}
	if rec.Scope == brokerlocal.ScopePersonal && (rec.Owner == "" || g.Chain.Root != rec.Owner) && !local {
		return denied("root principal (personal connection)")
	}
	kind := g.Cls.Kind
	if kind != manifest.KindRead && kind != manifest.KindWrite {
		return denied("class")
	}
	writes := kind == manifest.KindWrite
	switch g.Act.K {
	case grant.ActionHTTP:
		switch g.Act.Op {
		case OpRawHTTP, OpRawGraphQL:
			if !tierAllows(c.Raw, kind) {
				return denied("raw tier")
			}
		default:
			id, _, err := manifest.ParseOpRef(g.Act.Op)
			if err != nil {
				return denied("op reference")
			}
			if !brokerlocal.OpsAllow(c.Ops, id) {
				return denied("ops")
			}
		}
		if writes && c.Access != brokerlocal.AccessReadWrite {
			return denied("access")
		}
	case grant.ActionMail:
		// The owner's held mail view (32 Held mail) is no op of the manifest's: the connection's ops and access
		// don't bound it (its decisions are the broker's, nothing changes on the server). The status and root
		// checks above still apply; step 8 checks the verb and the intake settings.
		if g.Act.Op == mailwire.OwnerOp {
			if !mailwire.IsOwnerVerb(g.Act.Verb) {
				return denied("ops")
			}
			return nil
		}
		// A mail verb is always a typed op's (ADR-0060): there is no raw mail tier.
		id, _, err := manifest.ParseOpRef(g.Act.Op)
		if err != nil {
			return denied("op reference")
		}
		if !brokerlocal.OpsAllow(c.Ops, id) {
			return denied("ops")
		}
		if writes && c.Access != brokerlocal.AccessReadWrite {
			return denied("access")
		}
	case grant.ActionMCP:
		if g.Act.Op != "" { // an op's call, bounded as one: the mcp tier is for the server's tools as such
			id, _, err := manifest.ParseOpRef(g.Act.Op)
			if err != nil {
				return denied("op reference")
			}
			if !brokerlocal.OpsAllow(c.Ops, id) {
				return denied("ops")
			}
		} else if !tierAllows(c.MCP, kind) || !tierAllows(c.MCP, g.Act.Egress) {
			return denied("mcp tier")
		}
		if (writes || g.Act.Egress != manifest.KindRead) && c.Access != brokerlocal.AccessReadWrite {
			return denied("access")
		}
	case grant.ActionCredential, grant.ActionStream:
	default:
		return denied("action")
	}
	return nil
}
