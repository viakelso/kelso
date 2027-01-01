package tokens

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/oauthscope"
)

// Delegation is intersection only (05 Act chains, rule 1): a child's effective rights are its own intersected with
// every ancestor's. This file holds that algebra. At mint time a request that asks for more than the parent holds is
// refused (narrow); at use time the effective set is computed again over the whole chain (intersect), because an
// ancestor may have been narrowed since.
//
// A list that is nil means "unrestricted"; a list that is present restricts. Inside this package an intersection
// that leaves nothing is a list holding only emptyMark, since core.Constraints treats an empty list as unrestricted. A
// lineage whose effective set is empty is refused at issuance and at verification (it can do nothing anyway). Only one that
// follows access bundles goes on without a connection, because its bundles may hold one again: its core.Principal carries the
// mark. The helpers below treat the mark as matching nothing.

// emptyMark is the single member of a list that allows nothing.
const emptyMark = core.NoConnection

// empty reports whether some list of c allows nothing.
func (c constraintSet) empty() bool {
	for _, l := range [][]string{c.Connections, c.Ops, c.IPAllow} {
		if l != nil && (len(l) == 0 || slices.Contains(l, emptyMark)) {
			return true
		}
	}
	return false
}

// nothing is empty for a login that can never do anything again. One that follows access bundles may have no connection for now.
func (c constraintSet) nothing(follows bool) bool {
	if follows && slices.Equal(c.Connections, []string{emptyMark}) {
		c.Connections = nil
	}
	return c.empty()
}

// Limits on a kelso_constraints document.
const (
	maxConstraintsLen  = 8 << 10
	maxConstraintItems = 64
	maxConstraintItem  = 200
)

// Errors of constraint requests. They name the field, never a value.
var (
	ErrConstraintsFormat = errors.New("tokens: malformed constraints")
	errWiderConnections  = errors.New("tokens: connections outside the parent's")
	errWiderMay          = errors.New("tokens: more on a connection than the parent may do there")
	errWiderOps          = errors.New("tokens: ops outside the parent's")
	errWiderIPs          = errors.New("tokens: ip_allow outside the parent's")
	errWiderTTL          = errors.New("tokens: ttl beyond the parent's expiry")
	errStoredConnection  = errors.New("tokens: a stored connection can't be read")
)

// limitError is what is wrong with the connections somebody asked for, or with what may be done there (may).
type limitError struct{ field, why string }

func (e limitError) Error() string { return e.field + ": " + e.why }

// Unwrap makes it ErrConstraintsFormat for callers that only tell a good request from a bad one.
func (limitError) Unwrap() error { return ErrConstraintsFormat }

func connectionsError(why string) error { return limitError{"connections", why} }

func mayError(why string) error { return limitError{"may", why} }

// checkConnections checks the size of a list of connections. An empty one is refused, not read as "no limit".
func checkConnections(in []string) error {
	switch n := len(in); {
	case n == 0:
		return connectionsError("name at least one, or leave the list out for every connection")
	case n > maxConstraintItems:
		return connectionsError(fmt.Sprintf("%d named, a login can have at most %d", n, maxConstraintItems))
	}
	return nil
}

// connectionIDs turns the connections of a request, named by id or label, into ids: what is stored and compared is always
// the id, which a rename keeps and which never names another connection. Each has to be one that root can use now and
// that the parent's list (nil: no limit) holds. The two refusals are the same, so that a limited token doesn't learn which
// other names exist. may, what the login may do on some of them (core.Constraints.May), is turned into ids with them.
func connectionIDs(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, root core.PrincipalID, parent, in []string,
	may map[string][]string) ([]string, map[string][]string, error) {
	if in == nil {
		if len(may) > 0 {
			return nil, nil, mayError("name the connections in connections too")
		}
		return nil, nil, nil
	}
	out, idOf, err := connectionsNamed(ctx, q, wsp, root, parent, nil, in)
	if err != nil {
		return nil, nil, err
	}
	limits, err := mayByID(may, idOf)
	return out, limits, err
}

// connectionsNamed is connectionIDs without the limits: the ids of in, sorted and once each, and the id of each name. An id in kept
// stands as it is, also if root can't use that connection at the moment.
func connectionsNamed(ctx context.Context, q *store.Queries, wsp core.WorkspaceID, root core.PrincipalID, parent, kept, in []string) ([]string,
	map[string]string, error) {
	if err := checkConnections(in); err != nil {
		return nil, nil, err
	}
	rows, err := q.ListUsableConnections(ctx, string(wsp), false, in, string(root))
	if err != nil {
		return nil, nil, kelso.Wrap(problem.Internal, err, "")
	}
	out, idOf := make([]string, 0, len(in)), map[string]string{}
	for i, ref := range in {
		if slices.Contains(kept, ref) {
			out, idOf[ref] = append(out, ref), ref
			continue
		}
		var found []string
		for _, r := range rows {
			if (r.ID == ref || r.Label == ref) && (parent == nil || slices.Contains(parent, r.ID)) {
				found = append(found, r.ID)
			}
		}
		if len(found) != 1 {
			return nil, nil, connectionsError(fmt.Sprintf("entry %d names no connection you can use", i+1))
		}
		out = append(out, found[0])
		idOf[ref], idOf[found[0]] = found[0], found[0]
	}
	slices.Sort(out)
	return slices.Compact(out), idOf, nil
}

// mayByID is may with each connection by its id (idOf, of the connections in the list) and its categories checked. An
// error doesn't repeat what was sent.
func mayByID(may map[string][]string, idOf map[string]string) (map[string][]string, error) {
	if len(may) == 0 {
		return nil, nil
	}
	out := make(map[string][]string, len(may))
	for ref, cats := range may {
		id, ok := idOf[ref]
		if !ok {
			return nil, mayError("it names a connection that connections doesn't")
		}
		if _, twice := out[id]; twice {
			return nil, mayError("it names a connection twice")
		}
		if len(cats) == 0 {
			return nil, mayError("name at least one category, or leave the connection out of connections")
		}
		if slices.ContainsFunc(cats, func(c string) bool { return !slices.Contains(manifest.Categories, c) }) {
			return nil, mayError("the categories are " + strings.Join(manifest.Categories, ", "))
		}
		// A write finds its target with reads of the login's own, so without this it would fail with a reason nobody understands.
		if !slices.Contains(cats, manifest.CategoryRead) {
			return nil, mayError("changing things without reading isn't possible today, because most changes read their target first; add read")
		}
		out[id] = inOrder(cats)
	}
	return out, nil
}

// inOrder is the categories in cats once each, in the order of manifest.Categories.
func inOrder(cats []string) []string {
	return slices.DeleteFunc(slices.Clone(manifest.Categories), func(c string) bool { return !slices.Contains(cats, c) })
}

// constraintSet is a family's stored constraints (token_families.constraints). Unlike core.Constraints it keeps
// nil (unrestricted) apart from present lists, and holds an absolute ceiling instead of a TTL. May is as in
// core.Constraints, and only holds connections of the list.
type constraintSet struct {
	Connections []string
	May         map[string][]string
	Ops         []string
	IPAllow     []string
	// Except are connections that were taken from this one login while it follows bundles that hold them.
	Except []string
}

// storedConstraints is how a constraintSet is stored. What a login may do on a connection stands in the connection's entry:
// a gateway that doesn't know it can't read the entry and refuses the login, where it would skip a field beside the list.
type storedConstraints struct {
	Connections []storedConnection `json:"connections"`
	Ops         []string           `json:"ops"`
	IPAllow     []string           `json:"ip_allow"`
	Except      []string           `json:"except,omitempty"`
}

// storedConnection is one entry of the list: "con_a", or {"id":"con_a","may":["read"]} for one with a limit.
type storedConnection struct {
	id      string
	may     []string
	limited bool
}

type limitedConnection struct {
	ID  string   `json:"id"`
	May []string `json:"may"`
}

func (c storedConnection) MarshalJSON() ([]byte, error) {
	if !c.limited {
		return json.Marshal(c.id)
	}
	return json.Marshal(limitedConnection{ID: c.id, May: append([]string{}, c.may...)})
}

func (c *storedConnection) UnmarshalJSON(b []byte) error {
	if err := json.Unmarshal(b, &c.id); err == nil && c.id != "" {
		return nil
	}
	var l limitedConnection
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields() // a limit this gateway doesn't know must not get lost
	if err := dec.Decode(&l); err != nil || l.ID == "" || l.May == nil {
		return errStoredConnection
	}
	*c = storedConnection{id: l.ID, may: l.May, limited: true}
	return nil
}

func (c constraintSet) MarshalJSON() ([]byte, error) {
	out := storedConstraints{Ops: c.Ops, IPAllow: c.IPAllow, Except: c.Except}
	if c.Connections != nil {
		out.Connections = make([]storedConnection, 0, len(c.Connections))
	}
	for _, id := range c.Connections {
		may, limited := c.May[id]
		out.Connections = append(out.Connections, storedConnection{id: id, may: may, limited: limited})
	}
	return json.Marshal(out)
}

func (c *constraintSet) UnmarshalJSON(b []byte) error {
	var in storedConstraints
	if err := json.Unmarshal(b, &in); err != nil {
		return err
	}
	*c = constraintSet{Ops: in.Ops, IPAllow: in.IPAllow, Except: in.Except}
	if in.Connections != nil {
		c.Connections = make([]string, 0, len(in.Connections))
	}
	for _, x := range in.Connections {
		if slices.Contains(c.Connections, x.id) {
			return errStoredConnection
		}
		c.Connections = append(c.Connections, x.id)
		if x.limited {
			if c.May == nil {
				c.May = map[string][]string{}
			}
			c.May[x.id] = x.may
		}
	}
	return nil
}

// errReach is a stored login whose word doesn't fit its list, or that this gateway doesn't know.
var errReach = errors.New("tokens: what the login reaches is unknown")

// reached is what a login reaches by its own row, before its parents' limits: stored is its constraints, reach its word and
// followed the connections in the bundles it follows. Everything that reads a login's list reads it here. What its own list allows on
// a connection holds also when a bundle has that connection: a bundle says which, never what may be done there.
func reached(stored []byte, reach string, followed []string) (constraintSet, error) {
	var c constraintSet
	if err := json.Unmarshal(stored, &c); err != nil {
		return constraintSet{}, err
	}
	switch {
	case reach == core.ReachAll && c.Connections == nil, reach == core.ReachFixed && c.Connections != nil:
	case reach == core.ReachBundles && c.Connections != nil:
		c.Connections = append(slices.Clone(c.Connections), followed...)
		c.Connections = slices.DeleteFunc(c.Connections, func(id string) bool { return slices.Contains(c.Except, id) })
		slices.Sort(c.Connections)
		if c.Connections = slices.Compact(c.Connections); len(c.Connections) == 0 {
			c.Connections = []string{emptyMark}
		}
	default:
		return constraintSet{}, errReach
	}
	c.Except = nil
	return c, nil
}

// ConstraintRequest is a parsed kelso_constraints form value. A nil list inherits the parent's list unchanged; a
// present list must be inside it. Connections and the keys of May are as given, ids or labels, until connectionIDs. TTL
// zero inherits the parent's expiry.
type ConstraintRequest struct {
	Connections []string
	May         map[string][]string // as in core.Constraints; a connection it leaves out keeps what the parent may do there
	Follow      []core.FollowBundle // the login follows these bundles, and Connections come beside them
	Ops         []string
	IPAllow     []string
	TTL         time.Duration
}

// ParseConstraintRequest parses kelso_constraints: {"connections":[…],"may":{"con_…":["read"]},
// "follow":[{"bundle":"bdl_…","version":1}],"ops":[…],"ttl":"1h","ip_allow":[…]}. Unknown members, duplicate members, malformed
// globs and prefixes, empty lists and oversized documents are refused.
func ParseConstraintRequest(s string) (ConstraintRequest, error) {
	var out ConstraintRequest
	if s == "" {
		return out, nil
	}
	if len(s) > maxConstraintsLen || noDuplicateKeys([]byte(s)) != nil {
		return out, ErrConstraintsFormat
	}
	var raw struct {
		Connections *[]string            `json:"connections"`
		May         map[string][]string  `json:"may"`
		Ops         *[]string            `json:"ops"`
		TTL         *string              `json:"ttl"`
		IPAllow     *[]string            `json:"ip_allow"`
		Follow      *[]core.FollowBundle `json:"follow"`
	}
	dec := json.NewDecoder(strings.NewReader(s))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil || dec.More() {
		return out, ErrConstraintsFormat
	}
	var err error
	if raw.Connections != nil {
		if err := checkConnections(*raw.Connections); err != nil {
			return ConstraintRequest{}, err
		}
		if _, err = checkList(*raw.Connections, validLabel); err != nil {
			return ConstraintRequest{}, err
		}
		out.Connections = *raw.Connections // in the order given, which an error names an entry by
	}
	out.May = raw.May // checked with the connections it names (connectionIDs)
	if raw.Follow != nil {
		if err := checkFollow(*raw.Follow); err != nil {
			return ConstraintRequest{}, err
		}
		out.Follow = *raw.Follow
	}
	if raw.Ops != nil {
		if out.Ops, err = checkList(*raw.Ops, validGlob); err != nil {
			return ConstraintRequest{}, err
		}
	}
	if raw.IPAllow != nil {
		list := make([]string, 0, len(*raw.IPAllow))
		for _, p := range *raw.IPAllow {
			pf, err := netip.ParsePrefix(p)
			if err != nil || pf != pf.Masked() {
				return ConstraintRequest{}, ErrConstraintsFormat
			}
			list = append(list, pf.String())
		}
		if out.IPAllow, err = checkList(list, func(string) bool { return true }); err != nil {
			return ConstraintRequest{}, err
		}
	}
	if raw.TTL != nil {
		d, err := time.ParseDuration(*raw.TTL)
		if err != nil || d < time.Minute || d > 366*24*time.Hour {
			return ConstraintRequest{}, ErrConstraintsFormat
		}
		out.TTL = d
	}
	return out, nil
}

func checkList(in []string, valid func(string) bool) ([]string, error) {
	if len(in) == 0 || len(in) > maxConstraintItems {
		return nil, ErrConstraintsFormat
	}
	for _, x := range in {
		if len(x) == 0 || len(x) > maxConstraintItem || !valid(x) {
			return nil, ErrConstraintsFormat
		}
	}
	out := slices.Clone(in)
	slices.Sort(out)
	return slices.Compact(out), nil
}

// validLabel accepts connection labels and ids: lower-case letters, digits, '-', '_' and '.'.
func validLabel(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return false
		}
	}
	return true
}

// validGlob accepts op globs: op id characters, '@' before a version, and '*'.
func validGlob(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '.' && c != '_' && c != '-' && c != '@' && c != '*' {
			return false
		}
	}
	return !strings.Contains(s, "**")
}

// narrow applies a request to the parent's effective set and returns the child's set, or an error when the request
// asks for more than the parent holds.
func narrow(parent constraintSet, req ConstraintRequest) (constraintSet, error) {
	child := parent
	if req.Connections != nil {
		if parent.Connections != nil && !subsetExact(req.Connections, parent.Connections) {
			return constraintSet{}, errWiderConnections
		}
		child.Connections, child.May = req.Connections, nil
		for _, id := range req.Connections {
			may, limited := parent.May[id]
			if asked, ok := req.May[id]; ok {
				if limited && !subsetExact(asked, may) {
					return constraintSet{}, errWiderMay
				}
				may, limited = asked, true
			}
			if limited {
				child.May = withMay(child.May, id, may)
			}
		}
	}
	if req.Ops != nil {
		if parent.Ops != nil && !globsCovered(req.Ops, parent.Ops) {
			return constraintSet{}, errWiderOps
		}
		child.Ops = req.Ops
	}
	if req.IPAllow != nil {
		if parent.IPAllow != nil && !prefixesCovered(req.IPAllow, parent.IPAllow) {
			return constraintSet{}, errWiderIPs
		}
		child.IPAllow = req.IPAllow
	}
	return child, nil
}

// intersect is the effective set of a and b: every member is allowed by both.
func intersect(a, b constraintSet) constraintSet {
	out := constraintSet{
		Connections: intersectLists(a.Connections, b.Connections, func(x string, list []string) bool { return slices.Contains(list, x) }),
		Ops:         intersectLists(a.Ops, b.Ops, func(g string, list []string) bool { return globsCovered([]string{g}, list) }),
		IPAllow:     intersectLists(a.IPAllow, b.IPAllow, func(p string, list []string) bool { return prefixesCovered([]string{p}, list) }),
	}
	for _, id := range out.Connections {
		x, inA := a.May[id]
		y, inB := b.May[id]
		switch {
		case inA && inB: // nothing in common stays as nothing: without its entry the connection would be open
			out.May = withMay(out.May, id, slices.DeleteFunc(slices.Clone(x), func(c string) bool { return !slices.Contains(y, c) }))
		case inA:
			out.May = withMay(out.May, id, x)
		case inB:
			out.May = withMay(out.May, id, y)
		}
	}
	return out
}

func withMay(m map[string][]string, id string, may []string) map[string][]string {
	if m == nil {
		m = map[string][]string{}
	}
	m[id] = append([]string{}, may...)
	return m
}

// intersectLists keeps the members of a ∪ b that the other list allows (covered). Every kept member is inside both
// lists, so the result is sound; for exact strings and for prefixes it is also exact. nil is unrestricted.
func intersectLists(a, b []string, covered func(string, []string) bool) []string {
	switch {
	case a == nil:
		return b
	case b == nil:
		return a
	}
	var out []string
	for _, x := range a {
		if x != emptyMark && covered(x, b) {
			out = append(out, x)
		}
	}
	for _, x := range b {
		if x != emptyMark && covered(x, a) {
			out = append(out, x)
		}
	}
	if len(out) == 0 {
		return []string{emptyMark}
	}
	slices.Sort(out)
	return slices.Compact(out)
}

func subsetExact(child, parent []string) bool {
	for _, c := range child {
		if c == emptyMark || !slices.Contains(parent, c) {
			return false
		}
	}
	return true
}

// globsCovered reports whether every glob of child matches only strings some glob of parent matches.
func globsCovered(child, parent []string) bool {
	for _, g := range child {
		if g == emptyMark {
			return false
		}
		if !slices.ContainsFunc(parent, func(p string) bool { return p != emptyMark && globCovers(p, g) }) {
			return false
		}
	}
	return true
}

// globCovers reports whether every string matched by glob g is matched by glob p ('*' matches any run of
// characters). It matches p against g with each '*' of g treated as a symbol only a '*' of p can consume. That is
// sound: if it holds, L(g) ⊆ L(p). It may refuse some containments that hold, which only refuses a request.
func globCovers(p, g string) bool {
	// dp[j] reports whether p[:i] matches g[:j]; classic wildcard matching where p's literal characters must equal
	// g's characters and never consume g's '*'.
	prev := make([]bool, len(g)+1)
	cur := make([]bool, len(g)+1)
	prev[0] = true
	for i := 1; i <= len(p); i++ {
		pc := p[i-1]
		cur[0] = prev[0] && pc == '*'
		for j := 1; j <= len(g); j++ {
			if pc == '*' {
				cur[j] = prev[j] || cur[j-1]
			} else {
				cur[j] = prev[j-1] && g[j-1] == pc && pc != '*'
			}
		}
		prev, cur = cur, prev
	}
	return prev[len(g)]
}

// globMatch reports whether glob p matches s.
func globMatch(p, s string) bool {
	if strings.IndexByte(s, '*') >= 0 {
		return false
	}
	return globCovers(p, s)
}

func prefixesCovered(child, parent []string) bool {
	for _, c := range child {
		cp, err := netip.ParsePrefix(c)
		if err != nil {
			return false
		}
		ok := slices.ContainsFunc(parent, func(p string) bool {
			pp, err := netip.ParsePrefix(p)
			return err == nil && pp.Addr().Is4() == cp.Addr().Is4() && pp.Bits() <= cp.Bits() && pp.Contains(cp.Addr())
		})
		if !ok {
			return false
		}
	}
	return true
}

// toCore converts an effective set to the port type, with the time left until the ceiling as TTL (zero when there
// is no ceiling).
func (c constraintSet) toCore(now time.Time, notAfter *time.Time) core.Constraints {
	out := core.Constraints{
		Connections: slices.Clone(c.Connections),
		Ops:         slices.Clone(c.Ops),
		IPAllow:     slices.Clone(c.IPAllow),
	}
	for id, may := range c.May {
		out.May = withMay(out.May, id, may)
	}
	if notAfter != nil {
		// A zero TTL would read as "no ceiling": a ceiling already reached becomes the shortest positive one.
		out.TTL = max(notAfter.Sub(now), time.Nanosecond)
	}
	return out
}

// OpAllowed reports whether effective constraints allow an op: every glob is matched against "id" and
// "id@version". An empty list allows every op (core.Constraints), emptyMark allows none.
func OpAllowed(c core.Constraints, opID string, version int) bool {
	if len(c.Ops) == 0 {
		return true
	}
	withVersion := opID + "@" + strconv.Itoa(version)
	for _, g := range c.Ops {
		if g != emptyMark && (globMatch(g, opID) || globMatch(g, withVersion)) {
			return true
		}
	}
	return false
}

// ConnectionAllowed reports whether effective constraints allow a connection. They hold ids only: by its label, a
// connection made later could fall under an older token.
func ConnectionAllowed(c core.Constraints, id core.ConnectionID) bool {
	return len(c.Connections) == 0 || (id != "" && slices.Contains(c.Connections, string(id)))
}

// IPAllowed reports whether effective constraints allow a client address.
func IPAllowed(c core.Constraints, addr netip.Addr) bool {
	if len(c.IPAllow) == 0 {
		return true
	}
	addr = addr.Unmap()
	for _, p := range c.IPAllow {
		if pf, err := netip.ParsePrefix(p); err == nil && pf.Contains(addr) {
			return true
		}
	}
	return false
}

// Scopes (05 Scopes).

// AllScopes is every scope the token service issues.
var AllScopes = []string{
	core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeHTTPRaw, core.ScopeGraphQLRaw, core.ScopeCatalogRead,
	core.ScopeApprovalsWait, core.ScopeApprovalsDecide, core.ScopeContentRelease, core.ScopeEventsRead,
	core.ScopeAuditRead, core.ScopeAdminPolicy, core.ScopeAdminConnections, core.ScopeAdminBrokers,
	core.ScopeAdminUsers, core.ScopeAdminApps, core.ScopeAdminAudit, core.ScopeAdminPersonalConnections,
	core.ScopeEventsWatch, core.ScopeApprovalsRead, core.ScopeAgentsMint, // ADR-0031
	core.ScopeAdminPropose,
	core.ScopeApprovalsReadAll, // 35 Client approvals
}

// DefaultScopes are granted when a request names none: everything an ordinary client needs, no raw doors, no
// admin areas, no deciding.
var DefaultScopes = []string{
	core.ScopeOpsRead, core.ScopeOpsWrite, core.ScopeCatalogRead, core.ScopeApprovalsWait, core.ScopeContentRelease,
	core.ScopeEventsRead,
}

// sessionOnly lists the scopes no standard token family holds: oauthscope.SessionOnly, the rule the CLI applies too
// (kelso login --admin asks for them). Deciding approvals needs the reviewer level or a user session.
func sessionOnly(s string) bool { return oauthscope.SessionOnly(s) }

// agentForbidden lists the scopes no agent holds today.
func agentForbidden(s string) bool { return sessionOnly(s) }

// withoutSessionOnly drops the session-only scopes.
func withoutSessionOnly(scopes []string) []string {
	return slices.DeleteFunc(slices.Clone(scopes), sessionOnly)
}

// parseScope splits a space-separated scope parameter. Unknown or repeated scopes are refused.
func parseScope(s string) ([]string, bool) {
	if s == "" {
		return nil, true
	}
	if len(s) > 1024 {
		return nil, false
	}
	parts := strings.Fields(s)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		if !slices.Contains(AllScopes, p) || slices.Contains(out, p) {
			return nil, false
		}
		out = append(out, p)
	}
	slices.Sort(out)
	return out, true
}

// intersectScopes is the set intersection, sorted.
func intersectScopes(a, b []string) []string {
	out := []string{}
	for _, x := range a {
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	slices.Sort(out)
	return out
}

// missingScopes returns the scopes of child that parent lacks, in child's order.
func missingScopes(child, parent []string) []string {
	var out []string
	for _, c := range child {
		if !slices.Contains(parent, c) {
			out = append(out, c)
		}
	}
	return out
}

func subsetScopes(child, parent []string) bool {
	for _, c := range child {
		if !slices.Contains(parent, c) {
			return false
		}
	}
	return true
}
