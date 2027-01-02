package fake

import (
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// ops are the operations the fake runs, each with its category, scope, title and risk. Every other one is not_found.
var ops = map[string]struct {
	category, scope, title string
	risk                   int
}{
	"github.issue.get":       {"read", "ops:read", "Read an issue", 1},
	"github.issue.update":    {"write", "ops:write", "Change an issue", 2},
	"github.issue.create":    {"outward", "ops:write", "Open an issue", 3},
	"github.pull.merge":      {"high_risk", "ops:write", "Merge a pull request", 4},
	"gitlab.project.list":    {"read", "ops:read", "List projects", 1},
	"mail.folder.list":       {"read", "ops:read", "List folders", 1},
	"mail.message.send":      {"outward", "ops:write", "Send a message", 3},
	"mattermost.team.list":   {"read", "ops:read", "List teams", 1},
	"mattermost.post.create": {"outward", "ops:write", "Send a message", 3},
	"telegram.message.send":  {"outward", "ops:write", "Send a message", 3},
	"slack.channel.list":     {"read", "ops:read", "List channels", 1},
	"slack.message.post":     {"outward", "ops:write", "Send a message", 3},
}

// request is what became of a call.
type request struct {
	UserID, User, Key string
	Fingerprint       string
	Connection, Op    string
	State, Status     string // as IdempotencyOutcome
	Call, Approval    string
	Expires           time.Time
}

func (w *workspace) request(userID, key string) *request {
	for _, r := range w.Requests {
		if r.UserID == userID && r.Key == key && key != "" {
			return r
		}
	}
	return nil
}

func (r *request) outcome() map[string]any {
	m := map[string]any{"state": r.State, "call": r.Call}
	if r.State == "done" {
		m["status"] = r.Status
	}
	if r.Approval != "" {
		m["approval"] = r.Approval
	}
	return m
}

func (g *Gateway) userRoutes() map[string]struct {
	scopes []string
	do     handler
} {
	type route = struct {
		scopes []string
		do     handler
	}
	return map[string]route{
		"listConnections":        {[]string{"catalog:read", "ops:read", "audit:read"}, g.userConnections},
		"getConnection":          {[]string{"catalog:read", "ops:read", "audit:read"}, g.userConnection},
		"getMe":                  {nil, g.me},
		"getCatalog":             {[]string{"catalog:read", "ops:read"}, g.catalog},
		"listWatchKinds":         {[]string{"events:watch"}, g.watchKinds},
		"callOp":                 {nil, g.call},
		"getIdempotencyKey":      {[]string{"ops:read", "ops:write", "events:read"}, g.ownOutcome},
		"listSubscriptions":      {[]string{"events:read"}, g.subscriptions},
		"listWatches":            {[]string{"events:watch", "events:read"}, g.watches},
		"createWatch":            {[]string{"events:watch"}, g.createWatch},
		"getWatch":               {[]string{"events:watch", "events:read"}, g.watch},
		"waitApproval":           {[]string{"approvals:wait", "ops:read", "ops:write"}, g.waitApproval},
		"cancelApproval":         {nil, g.cancelApproval},
		"createSubscription":     {[]string{"events:read"}, g.subscribe},
		"getSubscription":        {[]string{"events:read"}, g.subscription},
		"listSubscriptionEvents": {[]string{"events:read"}, g.events},
		"ackSubscription":        {[]string{"events:read"}, g.ack},
	}
}

func (g *Gateway) userConnections(c *call) (int, any, *refusal) {
	items, q := []any{}, c.r.URL.Query()
	status := q.Get("status")
	for _, k := range c.w.Connections {
		if k.UserID != c.u.ID || !slices.Contains(c.a.Ceiling.Connectors, k.Connector) {
			continue
		}
		m := g.connectionView(c, k)
		if status == m["status"] || status == "" && (k.State == "active" || q.Get("include_removed") == "true") {
			items = append(items, m)
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true}, nil
}

func (g *Gateway) connectionView(c *call, k *connection) map[string]any {
	m := map[string]any{"id": k.ID, "label": k.Label, "connector": k.Connector, "connector_major": 1,
		"scope": "personal", "owner": c.u.ID, "status": "active", "health": "ok", "state": "ok", "broker_group": "",
		"origin": "tunnel", "account_id": k.Account, "account_label": k.Label, "created_at": stamp(k.Created)}
	if k.State != "active" {
		m["status"], m["state"] = "removed", "removed"
	}
	g.sayAccount(m, k.Connector, k.Account)
	return m
}

func (g *Gateway) userConnection(c *call) (int, any, *refusal) {
	k := c.w.connection(c.params["connection"])
	if k == nil || k.UserID != c.u.ID || !slices.Contains(c.a.Ceiling.Connectors, k.Connector) {
		return 0, nil, no(problem.NotFound, "")
	}
	return http.StatusOK, g.connectionView(c, k), nil
}

func (g *Gateway) me(c *call) (int, any, *refusal) {
	return http.StatusOK, map[string]any{"principal": c.u.ID, "workspace": c.w.ID, "kind": "user", "level": "standard", "use": "agent", "roles": []any{}, "scopes": c.t.Scopes}, nil
}

// catalog shows the operations the user can call on a connection, each with what policy and ceiling make of it.
func (g *Gateway) catalog(c *call) (int, any, *refusal) {
	items := []any{}
	for _, name := range slices.Sorted(maps.Keys(ops)) {
		op, on := ops[name], []any{}
		outcome := g.permission(c, op.category)
		if !slices.Contains(c.a.Ceiling.Scopes, op.scope) {
			outcome = "deny"
		}
		for _, k := range c.w.Connections {
			connector, _, _ := strings.Cut(name, ".")
			if k.UserID == c.u.ID && k.State == "active" && k.Connector == connector && slices.Contains(c.a.Ceiling.Connectors, connector) {
				can := outcome
				if op.category != "read" && k.ReadOnly { // what the sign-in takes away only the broker knows
					can = "deny"
				}
				on = append(on, map[string]any{"connection": k.ID, "label": k.Label, "outcome": can})
			}
		}
		if len(on) == 0 {
			continue
		}
		kind := "write"
		if op.category == "read" {
			kind = "read"
		}
		items = append(items, map[string]any{"id": name, "version": 1, "hash": managed.Hash(name), "title": op.title, "kind": kind,
			"risk": op.risk, "effects": []any{}, "input_schema": map[string]any{"type": "object"}, "output_schema": map[string]any{"type": "object"},
			"connections": on})
	}
	return http.StatusOK, map[string]any{"ops": items}, nil
}

// watchKinds has one kind, so that a product can read the list. Events come by the order deliver.
func (g *Gateway) watchKinds(c *call) (int, any, *refusal) {
	k := c.w.connection(c.params["connection"])
	if k == nil || k.UserID != c.u.ID || k.State != "active" {
		return 0, nil, no(problem.NotFound, "")
	}
	if k.Connector != "github" {
		return http.StatusOK, map[string]any{"items": []any{}}, nil
	}
	return http.StatusOK, map[string]any{"items": []any{map[string]any{"kind": "github.issue.changed", "op": "github.issue.list@1",
		"events": map[string]any{"issue.updated": map[string]any{"class": "comment", "cap_s": 300}}, "cadence": map[string]any{"min_s": 60, "max_s": 900}}}}, nil
}

func (g *Gateway) permission(c *call, category string) string {
	if !g.has("policy") {
		return "allow"
	}
	return strictest(c.w.Policy[category], c.a.Ceiling.Permissions[category])
}

func (g *Gateway) acting(c *call) map[string]any {
	return map[string]any{"id": c.u.ID, "external_id": c.u.ExternalID, "stated_by": c.a.ClientID}
}

func (g *Gateway) call(c *call) (int, any, *refusal) {
	name, _, _ := strings.Cut(c.params["op"], "@")
	op, known := ops[name]
	k := c.w.connection(c.params["connection"])
	if connector, _, _ := strings.Cut(name, "."); !known || k == nil || k.UserID != c.u.ID || k.State != "active" || k.Connector != connector {
		return 0, nil, no(problem.NotFound, "")
	}
	if !slices.Contains(c.t.Scopes, op.scope) {
		return 0, nil, no(problem.InsufficientScope, op.scope)
	}
	if g.has("ceiling scope") && !slices.Contains(c.a.Ceiling.Scopes, op.scope) {
		return 0, nil, no(problem.CeilingDenied, op.scope)
	}
	if g.has("ceiling connector") && !slices.Contains(c.a.Ceiling.Connectors, k.Connector) {
		return 0, nil, no(problem.CeilingDenied, k.Connector)
	}
	key := c.r.Header.Get("Idempotency-Key")
	input, _ := json.Marshal(c.body) // members in any order are the same request
	print := managed.Hash(k.ID + " " + name + " " + string(input))
	if old := c.w.request(c.u.ID, key); old != nil && g.has("idempotency") {
		if old.Fingerprint != print && g.has("key of another request") {
			return 0, nil, no(problem.Conflict, "Idempotency-Key")
		}
		c.header.Set("Idempotent-Replayed", "true")
		return g.replay(c, old)
	}
	if op.category != "read" {
		if bad := g.mayWrite(k); bad != nil {
			return 0, nil, bad
		}
	}
	r := &request{UserID: c.u.ID, User: c.u.ExternalID, Key: key, Fingerprint: print, Connection: k.ID, Op: name, Call: "call_" + managed.Random(26)}
	switch g.permission(c, op.category) {
	case "deny":
		return 0, nil, no(problem.PolicyDenied, "")
	case "ask":
		r.State, r.Approval, r.Expires = "held", "apr_"+managed.Random(26), g.now().Add(24*time.Hour)
		c.w.Requests = append(c.w.Requests, r)
		return http.StatusAccepted, g.held(r), nil
	}
	r.State, r.Status = "done", "ok"
	c.w.Requests = append(c.w.Requests, r)
	c.e.Ran = name
	m := g.result(c, r)
	switch name {
	case "slack.channel.list", "mattermost.team.list":
		m["data"] = map[string]any{"items": []any{map[string]any{"id": "C0FAKE", "name": "general"}}}
	case "mail.folder.list":
		m["data"] = map[string]any{"items": []any{map[string]any{"name": "INBOX"}}}
	case "mail.message.send":
		m["data"] = map[string]any{"message_id": "<1@example.test>"}
	case "gitlab.project.list":
		m["data"] = map[string]any{"items": []any{map[string]any{"id": 7, "path_with_namespace": "octocat/hello"}}}
	case "mattermost.post.create":
		m["data"] = map[string]any{"id": "fakepost000000000000000001"}
	case "telegram.message.send":
		m["data"] = map[string]any{"message_id": 7}
	case "slack.message.post":
		m["data"] = map[string]any{"channel": "C0FAKE", "ts": "1700000000.000100"}
	default:
		m["data"] = map[string]any{"number": 7, "title": "An issue of the fake", "state": "open"}
	}
	return http.StatusOK, m, nil
}

func (g *Gateway) held(r *request) map[string]any {
	return map[string]any{"status": "approval_required", "call": r.Call, "approval": map[string]any{"id": r.Approval,
		"summary": r.Op, "expires_at": stamp(r.Expires), "wait_url": g.origin + "/v1/approvals/" + r.Approval + "/wait"}}
}

func (g *Gateway) result(c *call, r *request) map[string]any {
	return map[string]any{"call": r.Call, "status": "ok", "decision": map[string]any{"outcome": "allow", "rules": []any{}},
		"acting_user": g.acting(c)}
}

// replay answers a repeated key with the first request's outcome, without its data.
func (g *Gateway) replay(c *call, r *request) (int, any, *refusal) {
	switch {
	case r.State == "held":
		return http.StatusAccepted, g.held(r), nil
	case r.Status == "ok":
		return http.StatusOK, g.result(c, r), nil
	default:
		return 0, nil, no(problem.ApprovalClosed, "")
	}
}

// decide ends an approval as a person would.
func (g *Gateway) decide(approval string, allowed bool) bool {
	for _, w := range g.s.Workspaces {
		for _, r := range w.Requests {
			if r.Approval != approval || r.State != "held" {
				continue
			}
			r.State, r.Status = "done", "denied"
			if allowed {
				r.Status = "ok"
				g.log = append(g.log, managed.Entry{At: g.now(), Operation: "approved", Workspace: w.ID, User: r.User, Ran: r.Op})
			}
			return true
		}
	}
	return false
}

func (g *Gateway) ownOutcome(c *call) (int, any, *refusal) {
	r := c.w.request(c.u.ID, c.r.Header.Get("Idempotency-Key"))
	if r == nil {
		return 0, nil, no(problem.NotFound, "Idempotency-Key")
	}
	return http.StatusOK, r.outcome(), nil
}

// queue is a subscription. Positions start at 1.
type queue struct {
	ID, UserID, User, Name string
	Created                time.Time
	Events                 []json.RawMessage
	First, Delivered       int // the position of Events[0], and the last one handed out
}

func (g *Gateway) viewQueue(c *call, q *queue) map[string]any {
	return map[string]any{"id": q.ID, "name": q.Name, "content": "full", "system_types": []any{}, "ttl_s": 259200,
		"unacked": len(q.Events), "created_at": stamp(q.Created), "owner": q.UserID, "app": c.a.ClientID}
}

func (g *Gateway) subscribe(c *call) (int, any, *refusal) {
	q := &queue{ID: "sub_" + managed.Random(26), UserID: c.u.ID, User: c.u.ExternalID, Name: c.text("name"), Created: g.now(), First: 1}
	c.w.Queues = append(c.w.Queues, q)
	return http.StatusCreated, g.viewQueue(c, q), nil
}

func (c *call) queue() (*queue, *refusal) {
	for _, q := range c.w.Queues {
		if q.ID == c.params["subscription"] && q.UserID == c.u.ID {
			return q, nil
		}
	}
	return nil, no(problem.NotFound, "subscription")
}

func (g *Gateway) subscription(c *call) (int, any, *refusal) {
	q, bad := c.queue()
	if bad != nil {
		return 0, nil, bad
	}
	return http.StatusOK, g.viewQueue(c, q), nil
}

// position reads a cursor of this queue, 0 for one it never gave.
func (q *queue) position(cursor string) int {
	n, ok := strings.CutPrefix(cursor, "cur_"+strings.TrimPrefix(q.ID, "sub_")+"_")
	p, err := strconv.Atoi(n)
	if !ok || err != nil || p > q.Delivered {
		return 0
	}
	return p
}

func (g *Gateway) events(c *call) (int, any, *refusal) {
	q, bad := c.queue()
	if bad != nil {
		return 0, nil, bad
	}
	from := q.First
	if after := c.r.URL.Query().Get("after"); after != "" {
		p := q.position(after)
		if p == 0 {
			return 0, nil, no(problem.CursorInvalid, "")
		}
		from = max(from, p+1)
	}
	limit, _ := strconv.Atoi(c.r.URL.Query().Get("limit"))
	if limit <= 0 {
		limit = 100
	}
	events := q.Events[min(from-q.First, len(q.Events)):]
	more := len(events) > limit
	events = events[:min(limit, len(events))]
	m := map[string]any{"events": append([]json.RawMessage{}, events...), "more": more}
	if len(events) > 0 {
		last := from + len(events) - 1
		q.Delivered = max(q.Delivered, last)
		m["cursor"] = fmt.Sprintf("cur_%s_%d", strings.TrimPrefix(q.ID, "sub_"), last)
	}
	return http.StatusOK, m, nil
}

func (g *Gateway) ack(c *call) (int, any, *refusal) {
	q, bad := c.queue()
	if bad != nil {
		return 0, nil, bad
	}
	p := q.position(c.text("cursor"))
	if p == 0 {
		return 0, nil, no(problem.CursorInvalid, "")
	}
	if n := p - q.First + 1; n > 0 && g.has("ack") {
		q.Events, q.First = q.Events[n:], p+1
	}
	return http.StatusNoContent, nil, nil
}

// deliver puts an event into every queue of a user. The suite or the product's test says what is in it.
func (g *Gateway) deliver(w *workspace, external string, event any) error {
	m, ok := event.(map[string]any)
	if !ok {
		return fmt.Errorf("an event is an object, api/schemas/event.v1.json")
	}
	if m["id"] == nil {
		m["id"] = "evt_" + managed.Random(26)
	}
	if m["time"] == nil {
		m["time"] = stamp(g.now())
	}
	raw, err := json.Marshal(m)
	if err != nil {
		return err
	}
	found := false
	for _, q := range w.Queues {
		if u := w.userByID(q.UserID); q.User == external && u != nil && u.Removed.IsZero() {
			q.Events = append(q.Events, raw)
			found = true
		}
	}
	if !found {
		return fmt.Errorf("the user has no subscription")
	}
	return nil
}
