package fake

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// ops are the operations the fake runs, each with its category and scope. Every other one is not_found.
var ops = map[string]struct{ category, scope string }{
	"github.issue.get":    {"read", "ops:read"},
	"github.issue.update": {"write", "ops:write"},
	"github.issue.create": {"outward", "ops:write"},
	"github.pull.merge":   {"high_risk", "ops:write"},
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
		"listConnections":        {nil, g.userConnections},
		"callOp":                 {nil, g.call},
		"getIdempotencyKey":      {[]string{"ops:read", "ops:write", "events:read"}, g.ownOutcome},
		"createSubscription":     {[]string{"events:read"}, g.subscribe},
		"getSubscription":        {[]string{"events:read"}, g.subscription},
		"listSubscriptionEvents": {[]string{"events:read"}, g.events},
		"ackSubscription":        {[]string{"events:read"}, g.ack},
	}
}

func (g *Gateway) userConnections(c *call) (int, any, *refusal) {
	items := []any{}
	for _, k := range c.w.Connections {
		if k.UserID == c.u.ID && k.State == "active" {
			items = append(items, map[string]any{"id": k.ID, "label": k.Label, "connector": k.Connector, "connector_major": 1,
				"scope": "personal", "owner": c.u.ID, "status": "active", "health": "ok", "state": "ok", "broker_group": "pool",
				"origin": "tunnel", "account_id": k.Account, "account_label": k.Label, "created_at": stamp(k.Created)})
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true}, nil
}

func (g *Gateway) acting(c *call) map[string]any {
	return map[string]any{"id": c.u.ID, "external_id": c.u.ExternalID, "stated_by": c.a.ClientID}
}

func (g *Gateway) call(c *call) (int, any, *refusal) {
	name, _, _ := strings.Cut(c.params["op"], "@")
	op, known := ops[name]
	k := c.w.connection(c.params["connection"])
	if !known || k == nil || k.UserID != c.u.ID || k.State != "active" {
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
	r := &request{UserID: c.u.ID, User: c.u.ExternalID, Key: key, Fingerprint: print, Connection: k.ID, Op: name, Call: "call_" + managed.Random(26)}
	permission := strictest(c.w.Policy[op.category], c.a.Ceiling.Permissions[op.category])
	if !g.has("policy") {
		permission = "allow"
	}
	switch permission {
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
	m["data"] = map[string]any{"number": 7, "title": "An issue of the fake", "state": "open"}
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
