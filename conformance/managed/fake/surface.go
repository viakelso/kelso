package fake

import (
	"net/http"
	"slices"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/managed"
)

// A product sees only its current user's subscriptions, watches and approval requests.
func (g *Gateway) subscriptions(c *call) (int, any, *refusal) {
	items := []any{}
	for _, q := range c.w.Queues {
		if q.UserID == c.u.ID {
			items = append(items, g.viewQueue(c, q))
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true}, nil
}

type watch struct {
	ID, UserID, Connection, Kind, Subscription string
	Args                                       any
	Events                                     any
	Created                                    time.Time
}

func (g *Gateway) viewWatch(c *call, w *watch) map[string]any {
	out := map[string]any{"id": w.ID, "owner": w.UserID, "app": c.a.ClientID, "connection": w.Connection, "kind": w.Kind, "events": w.Events, "subscription": w.Subscription, "status": "active", "use": "agent", "created_at": stamp(w.Created)}
	if w.Args != nil {
		out["args"] = w.Args
	}
	return out
}

func (g *Gateway) watches(c *call) (int, any, *refusal) {
	items := []any{}
	for _, w := range c.w.Watches {
		if w.UserID == c.u.ID && (c.r.URL.Query().Get("subscription") == "" || c.r.URL.Query().Get("subscription") == w.Subscription) {
			items = append(items, g.viewWatch(c, w))
		}
	}
	return http.StatusOK, map[string]any{"items": items, "complete": true}, nil
}

func (g *Gateway) watch(c *call) (int, any, *refusal) {
	for _, w := range c.w.Watches {
		if w.ID == c.params["watch"] && w.UserID == c.u.ID {
			return http.StatusOK, g.viewWatch(c, w), nil
		}
	}
	return 0, nil, no(problem.NotFound, "")
}

func (g *Gateway) createWatch(c *call) (int, any, *refusal) {
	con := c.w.connection(c.text("connection"))
	if con == nil || con.UserID != c.u.ID || con.State != "active" {
		return 0, nil, no(problem.NotFound, "")
	}
	own := slices.ContainsFunc(c.w.Queues, func(q *queue) bool { return q.ID == c.text("subscription") && q.UserID == c.u.ID })
	if !own {
		return 0, nil, no(problem.NotFound, "")
	}
	if !slices.Contains(c.a.Ceiling.Connectors, con.Connector) {
		return 0, nil, no(problem.CeilingDenied, con.Connector)
	}
	if g.permission(c, "read") != "allow" {
		return 0, nil, no(problem.PolicyDenied, "")
	}
	if c.text("kind") != "github.issue.changed" || con.Connector != "github" {
		return 0, nil, no(problem.NotFound, "")
	}
	args, ok := c.body["args"].(map[string]any)
	if !ok || args["owner"] == nil || args["name"] == nil {
		return 0, nil, no(problem.InvalidInput, "args")
	}
	w := &watch{ID: "wat_" + managed.Random(26), UserID: c.u.ID, Connection: con.ID, Kind: c.text("kind"), Subscription: c.text("subscription"), Args: c.body["args"], Events: c.body["events"], Created: g.now()}
	c.w.Watches = append(c.w.Watches, w)
	return http.StatusCreated, g.viewWatch(c, w), nil
}

func (c *call) approvalRequest() *request {
	for _, r := range c.w.Requests {
		if r.Approval == c.params["approval"] && r.Approval != "" && r.UserID == c.u.ID {
			return r
		}
	}
	return nil
}

func (g *Gateway) approvalView(c *call, r *request) map[string]any {
	status := "pending"
	if r.State == "done" {
		status = r.Status
		if status == "ok" {
			status = "executed"
		}
	}
	return map[string]any{"id": r.Approval, "call": r.Call, "requester": map[string]any{"root": r.UserID, "leaf": r.UserID, "chain": []any{r.UserID}, "app": c.a.ClientID}, "connection": r.Connection, "target": r.Connection, "op": r.Op, "tier": "op", "effects": []any{}, "critical": false, "summary": r.Op, "status": status, "created_at": stamp(r.Expires.Add(-24 * time.Hour)), "expires_at": stamp(r.Expires)}
}

func (g *Gateway) waitApproval(c *call) (int, any, *refusal) {
	r := c.approvalRequest()
	if r == nil {
		return 0, nil, no(problem.NotFound, "")
	}
	return http.StatusOK, map[string]any{"approval": g.approvalView(c, r)}, nil
}

func (g *Gateway) cancelApproval(c *call) (int, any, *refusal) {
	r := c.approvalRequest()
	if r == nil {
		return 0, nil, no(problem.NotFound, "")
	}
	if r.State == "held" {
		r.State, r.Status = "done", "cancelled"
	}
	return http.StatusOK, g.approvalView(c, r), nil
}
