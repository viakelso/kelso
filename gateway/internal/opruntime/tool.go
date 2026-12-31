package opruntime

import (
	"encoding/json"
	"errors"
	"strconv"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// Operations through a tool (31 Operations through a tool): op code calls a tool of its routes (kit.CallTool), and the
// runtime sends it as an mcp action that names the op. It is a request of the run like any other: counted, paced, under a
// grant of its own, with its receipt.

var (
	_ kit.ToolCaller = (*runCtx)(nil)
	_ kit.ToolCaller = (*planCtx)(nil)
	_ kit.ToolCaller = (*describeCtx)(nil)
)

// CallTool implements kit.ToolCaller for an executing call.
func (c *runCtx) CallTool(req *kit.ToolRequest) (out json.RawMessage, err error) {
	defer func() { c.noteStop(err) }()
	if err := c.noWrite(); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.upAnswer = nil
	c.sent++
	n := c.sent
	c.mu.Unlock()
	if limit := c.requestCap(); n > limit {
		return nil, errRequestCap(c.op, limit)
	}
	p, err := kit.PrepareTool(c.op, c.m.Limits, req)
	if err != nil {
		return nil, err
	}
	srv, ok := c.m.MCPServer(p.Server)
	if !ok {
		return nil, kit.ErrRouteNotDeclared
	}
	call := &brokerv1.McpCall{Server: c.m.MCPServerName(srv), Tool: p.Tool, Arguments: p.Args, Egress: c.op.Kind}
	execID := string(c.call.Call) + "." + strconv.Itoa(n)
	var waited time.Duration
	for attempt := 0; ; attempt++ {
		id := execID
		if attempt > 0 {
			id += "r" + strconv.Itoa(attempt)
		}
		answer, notSent, err := c.sendMCP(call, p.AH, manifest.OpRef(c.op), id)
		if err == nil {
			return c.toolAnswer(p, answer)
		}
		wait, again := c.pace(err, attempt, notSent, &waited, id)
		if !again {
			return nil, marked(emptySlot(err, c.conn.Ref.Label, slotToFill(c.m, srv)))
		}
		t := time.NewTimer(wait)
		select {
		case <-c.Done():
			t.Stop()
			return nil, err
		case <-t.C:
		}
	}
}

// toolAnswer reads the tool's answer, and notes whether the tool ran: a refusal before that changed nothing.
func (c *runCtx) toolAnswer(p *kit.PreparedTool, answer []byte) (json.RawMessage, error) {
	out, err := kit.ToolAnswer(c.op, answer)
	var se *kit.Error
	ran := !errors.As(err, &se) || se.Class == kit.ErrTransient
	c.mu.Lock()
	defer c.mu.Unlock()
	c.earlier = c.wrote
	c.wrote, c.toolRan = c.wrote || ran, c.toolRan || ran
	c.blank = err == nil && len(p.Route.Tool.Returns) > 0 && isBlank(200, out)
	return out, err
}

// CallTool implements kit.ToolCaller for Plan: it records the call's arguments hash and stops, as DoRaw does. The
// arguments stand as a JSON body, so an approval binds the op's bind fields in them.
func (c *planCtx) CallTool(req *kit.ToolRequest) (json.RawMessage, error) {
	if c.rh != nil || c.err != nil {
		return nil, errPlanned
	}
	p, err := kit.PrepareTool(c.op, c.m.Limits, req)
	if err != nil {
		c.err = ErrorFor(err)
		return nil, c.err
	}
	c.rh = p.AH
	c.reqs = append(c.reqs, kit.Request{Body: p.Args})
	return nil, errPlanned
}

// CallTool implements kit.ToolCaller for Describe and Preview, which send nothing of the op's own.
func (c *describeCtx) CallTool(*kit.ToolRequest) (json.RawMessage, error) {
	return nil, kelso.New(problem.TargetUnresolved, "a lookup before the policy decision")
}
