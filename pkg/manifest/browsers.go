package manifest

import "strconv"

// The operations of a browser provider (38 The adapter). They are the gateway's own: no listing shows them and no
// principal can call them.
const (
	BrowserAccount = "account" // the provider's account that the connection's key opens
	BrowserStart   = "start"
	BrowserFind    = "find"
	BrowserStatus  = "status"
	BrowserEnd     = "end"
	BrowserAddress = "address"
)

var browserOps = []struct{ role, id, kind string }{
	{BrowserAccount, "profile.get", KindRead},
	{BrowserStart, "session.start", KindWrite},
	{BrowserFind, "session.list", KindRead},
	{BrowserStatus, "session.get", KindRead},
	{BrowserEnd, "session.end", KindWrite},
	{BrowserAddress, "session.address", KindRead},
}

// BrowserOp is the id of a browser provider's operation, "" for an unknown role.
func BrowserOp(connector, role string) string {
	for _, o := range browserOps {
		if o.role == role {
			return connector + "." + o.id
		}
	}
	return ""
}

// BrowserRole is what op does for the gateway, "" unless m is a browser provider's.
func (m *Manifest) BrowserRole(op string) string {
	for _, o := range browserOps {
		if m.Browsers && op == m.ID+"."+o.id {
			return o.role
		}
	}
	return ""
}

// lintBrowsers holds a browser provider to its operations. Anything else would be a way around the gateway's own checks:
// an agent could end other sessions with it, or fetch an address past the queue.
func (l *linter) lintBrowsers() {
	m := l.m
	if !m.Browsers {
		return
	}
	if m.Raw != nil || m.GraphQL != nil || m.MCP != nil || m.Webhooks != nil || len(m.Streams) > 0 || len(m.Watches) > 0 {
		l.add("browsers", "browsers_only", "a browser provider has typed ops only: no raw, graphql, mcp, webhooks, streams or watches")
	}
	have := map[string]int{}
	for i, op := range m.Ops {
		have[op.ID]++
		if l.m.BrowserRole(op.ID) == "" {
			l.add("ops["+strconv.Itoa(i)+"].id", "browsers_op", "%q is none of a browser provider's operations", op.ID)
		}
	}
	for _, o := range browserOps {
		id := m.ID + "." + o.id
		if have[id] != 1 {
			l.add("browsers", "browsers_op", "a browser provider has the op %s, in one version", id)
			continue
		}
		for i, op := range m.Ops {
			if op.ID != id {
				continue
			}
			p := "ops[" + strconv.Itoa(i) + "]"
			if op.Kind != o.kind || len(op.Routes) != 1 || len(op.Reads) > 0 || op.Keep != nil || op.Unkeep != "" || op.CacheTTL != 0 ||
				o.kind == KindWrite && op.Wire != WireSingle {
				l.add(p, "browsers_op_form", "%s is a %s with one route, and a write sends one request; it reads, keeps and caches nothing", id, o.kind)
			}
			if o.role == BrowserStart && op.Idempotency != IdempotencyAtMostOnce {
				l.add(p+".idempotency", "browsers_start_once", "a start is sent at most once")
			}
		}
	}
}
