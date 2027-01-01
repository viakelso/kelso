package approvals

import (
	"slices"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
)

// ownerRole is the built-in role an empty approver spec defaults to (08 Solo mode: "the workspace owner").
const ownerRole = store.RoleOwner

// Subject is what eligibility needs of an approval.
type Subject struct {
	Workspace  core.WorkspaceID
	Requester  core.Chain
	Connection core.ConnectionID
	Owner      core.UserID // connection owner (personal connections)
	Op         string      // op@version
	Needs      []string    // the action categories that its caller needs on the connection (core.LimitCategories)
	Spec       core.ApproverSpec
	Floor      bool // the floor set or raised the outcome: never self-approved
	// App is the registered app the requester's chain acts through (ADR-0031), if any. When the requester's leaf
	// is the root user and App is set, the app's own token asked: the app is the requester and the user decides it
	// on kelso's page (08 Who may decide), so it is not the user's own request.
	App core.AppID
	// Joiners are the requester chains of identical calls that joined from another leaf (08 rule 4).
	Joiners []core.Chain
}

// ownRequest reports whether user u is the requester of sub themselves (08 Who may decide): the requester's leaf
// is u, and no app asked for u through its own token. An agent's request (an app's included) has the agent as its
// leaf; a user's direct call (a web session, kelso's own clients) has no app.
func ownRequest(requester core.Chain, app core.AppID, u core.UserID) bool {
	return requester.Leaf() == core.PrincipalID(u) && app == ""
}

// Decider is a principal resolved for deciding: the human behind it.
type Decider struct {
	User      core.UserID
	Principal core.Principal
}

// ResolveDecider returns the human who decides for p (08 Who may decide). In v1 only users decide: through a web
// session, or a token of their own client (device) that holds approvals:decide. Agents, apps and services can't decide
// here (the reviewer level isn't supported; an app's token names the user as its subject, so it is refused by its app:
// ADR-0031 §5), and neither can a chain whose root isn't a user.
func ResolveDecider(p core.Principal) (Decider, error) {
	root := p.Root()
	if root.Kind() != ids.KindUser || p.Chain.Leaf() != p.ID || len(p.Chain.IDs) > 2 || p.App != "" {
		return Decider{}, kelso.New(problem.InsufficientScope, "approvals are decided by users")
	}
	switch p.ID.Kind() {
	case ids.KindUser:
		if p.WebSession == "" && !p.HasScope(core.ScopeApprovalsDecide) {
			return Decider{}, core.MissingScope(p, core.ScopeApprovalsDecide)
		}
	case ids.KindDevice:
		if !p.HasScope(core.ScopeApprovalsDecide) {
			return Decider{}, core.MissingScope(p, core.ScopeApprovalsDecide)
		}
	default:
		return Decider{}, kelso.New(problem.InsufficientScope, "approvals are decided by users")
	}
	return Decider{User: core.UserID(root), Principal: p}, nil
}

// ownClient returns the decider p would be with approvals:decide when p is its user's own client: the user
// (a web session or a user token) or the user's device (the CLI), not acting through an app, not an agent. Such a
// client sees its user's inbox (08 Solo mode: kelso approvals list is an approval surface; ADR-0031: the user sees
// every request their apps made), whether or not its token may decide; deciding still needs ResolveDecider.
func ownClient(p core.Principal) (Decider, bool) {
	root := p.Root()
	if root.Kind() != ids.KindUser || p.Chain.Leaf() != p.ID || len(p.Chain.IDs) > 2 || p.App != "" {
		return Decider{}, false
	}
	switch p.ID.Kind() {
	case ids.KindUser, ids.KindDevice:
		return Decider{User: core.UserID(root), Principal: p}, true
	}
	return Decider{}, false
}

// reaches reports whether the decider's token constraints include the approval's connection, what it does there and its
// op (a decider limited to other connections or ops, or to reading there, neither sees nor decides it). Nor does one that may not
// read there: an approval shows what the connection holds.
func reaches(c core.Constraints, sub Subject) bool {
	if len(c.Connections) > 0 && !slices.Contains(c.Connections, string(sub.Connection)) {
		return false
	}
	if c.LeavesOut(sub.Connection, sub.Needs) != "" || c.LeavesOut(sub.Connection, []string{manifest.CategoryRead}) != "" {
		return false
	}
	if len(c.Ops) > 0 {
		op, _, _ := strings.Cut(sub.Op, "@")
		if !slices.ContainsFunc(c.Ops, func(g string) bool { return opMatches(g, op) }) {
			return false
		}
	}
	return true
}

// opMatches matches an op glob of a token constraint: an op id, a prefix ending in ".*" (whole segments), or "*".
// A glob may carry "@version"; the version is ignored here (the requester's lineage check enforces it).
func opMatches(glob, op string) bool {
	glob, _, _ = strings.Cut(glob, "@")
	switch {
	case glob == "*":
		return true
	case strings.HasSuffix(glob, ".*"):
		return strings.HasPrefix(op, strings.TrimSuffix(glob, "*"))
	default:
		return glob == op
	}
}

// inSpec reports whether user u satisfies the approver spec (08 Who may decide). A spec without roles, users or
// connection_owner is the default: the workspace owner.
func inSpec(spec core.ApproverSpec, u core.UserID, roles []string, owner core.UserID) bool {
	if len(spec.Roles) == 0 && len(spec.Users) == 0 && !spec.ConnectionOwner {
		return slices.Contains(roles, ownerRole)
	}
	if slices.Contains(spec.Users, u) {
		return true
	}
	if spec.ConnectionOwner && owner != "" && owner == u {
		return true
	}
	for _, r := range spec.Roles {
		if slices.Contains(roles, r) {
			return true
		}
	}
	return false
}

// CanDecide reports whether d may decide sub, and why not (08 Who may decide):
//
//   - the decider's token constraints must reach the connection and op, and the user must be in the approver spec;
//     otherwise the approval is invisible to them (not_found);
//   - a user never decides their own request (the requester's leaf is the user), unless the spec sets allow_self
//     and the floor didn't ask (insufficient_scope); a request an app made for the user through its own token is
//     the app's, not the user's own (ownRequest), and the user decides it;
//   - "own chain": when the requester's chain shares a principal other than the deciding user with the decider's
//     chain, only the user deciding with a passkey may decide (so a device an agent runs under can't deny for it
//     with a bare token, but its owner can approve with a passkey).
func CanDecide(d Decider, sub Subject, withPasskey bool) error {
	if d.Principal.Workspace != sub.Workspace || !reaches(d.Principal.Constraints, sub) ||
		!inSpec(sub.Spec, d.User, d.Principal.Roles, sub.Owner) {
		return kelso.New(problem.NotFound, "approval")
	}
	if ownRequest(sub.Requester, sub.App, d.User) && (!sub.Spec.AllowSelf || sub.Floor || sub.Spec.HumanOnly) {
		return kelso.New(problem.InsufficientScope, "own request")
	}
	if !withPasskey {
		for _, x := range d.Principal.Chain.IDs {
			if x != core.PrincipalID(d.User) && sub.Requester.Contains(x) {
				return kelso.New(problem.InsufficientScope, "own chain")
			}
		}
	}
	return nil
}

// visibleAsRequester reports whether p is in the requester's chain (the requester or one of its ancestors) or in a
// chain that joined the approval (08 rule 4). A principal acting through an app (its own token, or an agent it
// minted) sees only that app's requests: never its user's own, nor another app's of the same user (ADR-0031 §5).
func visibleAsRequester(p core.Principal, sub Subject) bool {
	if !inChain(p, sub, sub.Requester) && !slices.ContainsFunc(sub.Joiners, func(c core.Chain) bool { return inChain(p, sub, c) }) {
		return false
	}
	return p.App == "" || core.AppID(p.App) == sub.App
}

// canCancelAsRequester is visibleAsRequester without the joiners: a chain that joined another leaf's approval
// sees and waits on it but doesn't cancel the other leaf's request.
func canCancelAsRequester(p core.Principal, sub Subject) bool {
	return inChain(p, sub, sub.Requester) && (p.App == "" || core.AppID(p.App) == sub.App)
}

// inChain reports whether p is in chain c of sub, or is its user's own client (ownClient: the CLI's device, not an
// app, not an agent) whose user is: such a client acts as its user, who sees and withdraws their own requests,
// whichever of their clients made them (a change held from the web admin is the CLI's user's request too). The
// client's token constraints still bound it to the connections and ops it reaches.
func inChain(p core.Principal, sub Subject, c core.Chain) bool {
	if p.Workspace != sub.Workspace || p.ID == "" {
		return false
	}
	if c.Contains(p.ID) {
		return true
	}
	d, ok := ownClient(p)
	return ok && d.User != "" && c.Contains(core.PrincipalID(d.User)) && reaches(p.Constraints, sub)
}
