package opruntime

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

// runMCP sends an allowed (or approved) call of a vendor MCP tool, or a listing of the tools, as one mcp action to
// the broker (tier 2r; 31 Custom MCP servers). The broker is the MCP client: it opens the session, checks the
// tool's definition still hashes to the grant's tdh and calls it. The output is the broker's answer after its leak
// scan: {"result": …} or {"error": …} for a call, {"tools": […]} for a listing.
func (r *Runtime) runMCP(ctx context.Context, call core.RunRequest) (core.RunResult, error) {
	d := call.Descriptor
	switch call.Decision.Outcome {
	case core.OutcomeAllow, core.OutcomeAsk, core.OutcomeAskJudge:
	default:
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "")
	}
	if call.Decision.Outcome != core.OutcomeAllow && call.Approval == "" {
		return core.RunResult{}, kelso.New(problem.PolicyDenied, "not approved")
	}
	mc := call.MCP
	if d.Op == nil || len(d.Principal.Chain.IDs) == 0 || len(mc.TDH) != 32 || len(mc.AH) != 32 {
		return core.RunResult{}, kelso.New(problem.Internal, "tool call without a class")
	}
	conn, m, _, err := r.rawEntry(ctx, d.Workspace, d.Connection.ID)
	if err != nil {
		return core.RunResult{}, err
	}
	srv, ok := m.MCPServerNamed(mc.Server)
	if !ok {
		return core.RunResult{}, kelso.New(problem.NotFound, "the connector has no such MCP server")
	}
	brk := call.Broker
	if brk == "" {
		if brk, err = r.cfg.Router.Pick(ctx, d.Workspace, conn.Ref.ID); err != nil {
			return core.RunResult{}, err
		}
	}
	signer, err := r.cfg.Signer.GrantSigner(ctx, d.Workspace, d.Principal)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "")
	}
	chainIDs := make([]string, len(d.Principal.Chain.IDs))
	for i, id := range d.Principal.Chain.IDs {
		chainIDs[i] = string(id)
	}
	ch, err := grant.ChainHash(chainIDs...)
	if err != nil {
		return core.RunResult{}, kelso.Wrap(problem.Internal, err, "chain")
	}
	rc := &runCtx{
		describeCtx: describeCtx{Context: ctx, conn: kitConnection(conn), now: r.cfg.Clock.Now()},
		rt:          r, call: call, conn: conn, m: m, broker: brk, signer: signer,
		chain: grant.Chain{Root: chainIDs[0], Leaf: chainIDs[len(chainIDs)-1], H: ch},
	}
	// The broker checks egress against the class kind and refuses a read grant for a tool its manifest classes
	// as a write; an unknown tool is a write.
	egress := d.Op.Kind
	out, _, err := rc.sendMCP(&brokerv1.McpCall{Server: mc.Server, Tool: mc.Tool, Arguments: mc.Arguments,
		ToolDefinitionHash: mc.TDH, Egress: egress}, mc.AH, "", string(call.Call)+".1")
	grants, receipts := rc.executions()
	res := core.RunResult{Grants: grants, Receipts: receipts, Broker: brk, Status: rc.status}
	rc.addOpenings(&res)
	if err != nil {
		return res, r.mcpRefused(ctx, d.Workspace, conn, m, srv, ErrorFor(err))
	}
	res.Output = out
	if mc.Tool != manifest.ToolsList {
		res.Output = r.checkMCPBinaries(ctx, d, out)
	}
	return res, nil
}

// serverSlots are the credential slots that the gateway predicts a session with the server can use.
func serverSlots(m *manifest.Manifest, server string, config map[string]string) []string {
	if srv, ok := m.MCPServerNamed(server); ok {
		return m.SlotsOf(srv, config)
	}
	return nil
}

// slotToFill is the slot a person fills for server srv on a connection with config: its own sign-in, where it has one.
func slotToFill(m *manifest.Manifest, srv *manifest.MCP, config map[string]string) string {
	if srv.OneClientFor(config) {
		return srv.SlotFor(config)
	}
	if slot := m.SignInSlot(srv); slot != "" {
		return slot
	}
	return srv.CredentialSlot()
}

// mcpRefused is err, a refusal of a request to server srv, as people are told it. A sign-in of the server's own has no app of a
// broker pool's host (hostsApp).
func (r *Runtime) mcpRefused(ctx context.Context, wsp core.WorkspaceID, conn catalog.Connection, m *manifest.Manifest, srv *manifest.MCP, err error) error {
	if ke, ok := errors.AsType[*kelso.Error](err); ok && ke.Unanswered {
		return err // its detail is the whole account
	}
	slot := slotToFill(m, srv, conn.Config)
	if slot == brokerlocal.SlotDefault {
		err = r.hostsApp(ctx, wsp, conn.Ref.ID, err)
	}
	in, oneApp := r.toolSignIn(ctx, wsp, m, srv, conn), srv.OneClientFor(conn.Config)
	if told := brokenSignIn(err, m.SlotsOf(srv, conn.Config), in); told != nil {
		return told
	}
	if ke, ok := errors.AsType[*kelso.Error](err); ok && ke.Refusal == grant.RefusalCredentialMissing && (in.Hosted || oneApp) {
		said := " that the service's MCP servers take"
		if !oneApp {
			said += ", and its other one is never used there"
		}
		cure := "an admin signs in (" + in.SignInCommand() + ")"
		if in.Hosted {
			cure = in.ConnectAgain(oneApp)
		}
		return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Detail: "connection " + conn.Ref.Label + " has no sign-in yet " + core.InSlot(slot) + said + ": " + cure}
	}
	return emptySlot(err, conn.Ref.Label, slot, ownApp(srv, conn.Config))
}

// toolSignIn is conn's sign-in for srv.
func (r *Runtime) toolSignIn(ctx context.Context, wsp core.WorkspaceID, m *manifest.Manifest, srv *manifest.MCP, conn catalog.Connection) core.ToolSignIn {
	return core.ToolSignIn{Label: conn.Ref.Label, Slot: slotToFill(m, srv, conn.Config), OwnApp: ownApp(srv, conn.Config),
		Rule:   m.WillForbid(grant.UseAgent, manifest.WayAPI),
		Hosted: srv.OneClient != "" && r.cfg.HostsApp != nil && r.cfg.HostsApp(ctx, wsp, conn.Ref.ID)}
}

// signInRefused marks the error of a request that an MCP server answered with a 401 or 403, with the slot of the sign-in as the
// broker named it.
type signInRefused struct{ slot string }

func (signInRefused) Error() string { return "the MCP server doesn't take the sign-in" }

// brokenSignIn is err with what is wrong with the sign-in for a service's MCP servers, nil when it is about something else. That
// the connection's own sign-in can't be renewed is told where that is (health), not here. slots are those that the server's
// session may use: with several, only the broker knows which one it was.
func brokenSignIn(err error, slots []string, in core.ToolSignIn) error {
	ke, ok := errors.AsType[*kelso.Error](err)
	if !ok {
		return nil
	}
	refused, answered := errors.AsType[signInRefused](err)
	switch {
	case answered && slices.Contains(slots, refused.slot):
		in.Slot = refused.slot
	case answered != (ke.Refusal == grant.RefusalUpstreamError), !answered && in.Slot == brokerlocal.SlotDefault, len(slots) != 1:
		return nil
	}
	d := in.Broken(ke.Refusal)
	if d == "" {
		return nil
	}
	told := *ke
	told.Detail = d
	if ke.Code == problem.UnknownOutcome {
		told.Detail += ". The call's outcome is unknown, so do not repeat it"
	}
	return &told
}

// ownApp reports whether the sign-in at srv needs an OAuth app beside the connection's.
func ownApp(srv *manifest.MCP, config map[string]string) bool {
	return srv.Client == manifest.MCPClientOwn && !srv.OneClientFor(config)
}

// emptySlot names what to do about a refusal for an empty credential slot (credential_missing): the connection's MCP
// server takes a credential no one has put in yet, so retrying is pointless and only an admin fills it. ownApp says that the
// sign-in there is made with an OAuth app of its own (manifest.MCPClientOwn), which comes first.
func emptySlot(err error, label, slot string, ownApp bool) error {
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Refusal != grant.RefusalCredentialMissing {
		return err
	}
	if ownApp {
		return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Detail: "connection " + label + " has no sign-in for the service's MCP servers " +
			core.InSlot(slot) + ", and its other sign-in is never used there: an admin sets the OAuth app for these servers (kelso connections" +
			" credential " + label + " --slot " + brokerlocal.SlotMCPApp + " --client-id CLIENT_ID) and signs in with it (kelso connections oauth " +
			label + " --slot " + slot + "), or does both on the connection's page in the admin; a connection that doesn't have these" +
			" slots yet gets them with kelso connections refresh " + label}
	}
	return &kelso.Error{Code: ke.Code, Refusal: ke.Refusal, Detail: "the " + slot + " credential slot of connection " +
		label + " is empty: an admin signs in to the MCP server (kelso connections oauth " + label + " --slot " + slot +
		") or puts its token in (kelso connections credential " + label + " --slot " + slot +
		"), or does either on the connection's page in the admin"}
}

// checkMCPBinaries runs the files tier's binary check on the binaries of a tool's answer (manifest.MCPAnswerEncoded:
// every blob, the data of image and audio content or of a block with a mimeType), as on a raw response's encoded
// fields (checkEncoded): text the check decodes is screened, a binary the files rules refuse is emptied and named in the answer's withheld_fields with the
// problem code, and one they let through is left for the content filter, which withholds it under a never_pass lock
// and otherwise lists it unscreened (the session's taint goes high). With no files policy the filter alone decides.
func (r *Runtime) checkMCPBinaries(ctx context.Context, d core.Descriptor, out []byte) []byte {
	f := r.cfg.Files
	if f == nil || f.Policy == nil {
		return out
	}
	check := func(mt string, b []byte) (string, bool, error) {
		return f.Policy.CheckBinary(ctx, d.Workspace, d.Connection, mt, b)
	}
	checked, withheld := checkEncoded(out, manifest.MCPAnswerEncoded(), check, "")
	if len(withheld) == 0 {
		return checked
	}
	var o map[string]json.RawMessage
	if err := json.Unmarshal(checked, &o); err != nil {
		return checked
	}
	w, err := json.Marshal(withheld)
	if err != nil {
		return checked
	}
	o["withheld_fields"] = w
	next, err := json.Marshal(o)
	if err != nil {
		return checked
	}
	return next
}

// sendMCP signs a grant for one mcp action and sends it as exec id; a refusal or failure becomes the caller's error. op is
// the op the tool carries out, "" for a call of the tool as such. notSent is send's.
func (c *runCtx) sendMCP(a *brokerv1.McpCall, ah []byte, op, id string) (out []byte, notSent bool, err error) {
	identity := struct {
		Server, Tool, Op, Egress string
		TDH, AH                  []byte
	}{a.Server, a.Tool, op, a.Egress, a.ToolDefinitionHash, ah}
	out, notSent, err = journalSend(c, "mcp", identity, func(request core.JournalRequest) ([]byte, bool, error) {
		next := brokerv1.McpCall{Server: a.Server, Tool: a.Tool, Arguments: a.Arguments, ToolDefinitionHash: a.ToolDefinitionHash, Egress: a.Egress,
			CanAsk: core.CanHoldQuestion(c)}
		earlier := false
		if request.Phase != core.JournalFresh {
			reply, err := c.questionReply(request)
			if err != nil {
				return nil, false, err
			}
			next.Reply = reply
			c.mu.Lock()
			earlier = len(c.grants) > 1 // the last is the one the service asked under
			c.mu.Unlock()
		}
		value, notSent, err := c.sendMCPAction(&next, ah, op, id)
		if err != nil && request.Phase != core.JournalFresh {
			var held journalResponse[[]byte]
			_ = json.Unmarshal(request.Held.Data, &held) // questionReply read it already
			err = &serviceResponseError{replyError(request.Phase, held.Value, notSent, earlier, err)}
		}
		return value, notSent, err
	}, func(raw []byte) bool { _, err := mcpwire.ReadPending(raw); return err == nil })
	if err != nil {
		return out, notSent, err
	}
	if pending, parseErr := mcpwire.ReadPending(out); parseErr == nil {
		flow := core.ServiceCallFrom(c)
		c.mu.Lock()
		slot, run := c.mcpSlot, c.mcpRun
		c.mu.Unlock()
		if flow == nil || slot == "" || !slices.Contains(manifest.Slots(*c.m), slot) {
			return nil, false, kelso.New(problem.BrokerRefused, "service_question_unsupported: this call cannot be held")
		}
		if pending.Live && run <= 0 {
			return nil, false, kelso.New(problem.UnknownOutcome, "the live service question has no broker run; no response was sent")
		}
		if !pending.Live {
			run = 0
		}
		flow.Hold(core.ServiceQuestion{Broker: c.broker, Run: run, Slot: slot, Pending: *pending})
		return nil, false, core.ErrJournalWaiting
	}
	return out, notSent, nil
}

func (c *runCtx) questionReply(request core.JournalRequest) ([]byte, error) {
	flow := core.ServiceCallFrom(c)
	if flow == nil || request.Held == nil {
		return nil, core.ErrJournalChanged
	}
	var held journalResponse[[]byte]
	if json.Unmarshal(request.Held.Data, &held) != nil {
		return nil, core.ErrJournalChanged
	}
	if err := c.restoreJournalState(request.Held.Meta); err != nil {
		return nil, err
	}
	return serviceReply(c, request.Phase, held.Value)
}

// replyError is err of the response to the question in raw. notSent says for certain that the service never got it, and earlier
// that the call sent other requests before the service asked.
func replyError(phase core.JournalPhase, raw []byte, notSent, earlier bool, err error) error {
	pending, readErr := mcpwire.ReadPending(raw)
	switch {
	case err == nil || readErr != nil:
		return err
	case !pending.Live:
		if notSent && phase == core.JournalAnswer {
			return core.Unanswered(replyReason(err), earlier)
		}
		return err
	case phase == core.JournalRecover: // an earlier run may have sent the answer
		return &kelso.Error{Code: problem.UnknownOutcome, Err: err}
	}
	return core.UnansweredLive(replyReason(err))
}

// replyReason is err without an ordinary call's advice that doesn't fit a question: no review of the changed tool brings it back,
// and its credential may have been replaced rather than be missing.
func replyReason(err error) error {
	err = ErrorFor(err)
	if ke, ok := errors.AsType[*kelso.Error](err); ok && (ke.Refusal == grant.RefusalCredentialMissing || ke.Detail == pinnedChanged) {
		told := *ke
		told.Detail = ""
		return &told
	}
	return err
}

// replyRefused is the broker's refusal of a grant with a person's response. The broker refuses one only before it sends the
// response, and calls every later failure unknown. A grant that was used before says nothing of its first use.
func replyRefused(r *brokerv1.ExecResult) (notSent bool, err error) {
	if r.GetRefusal() == grant.RefusalGrantReplayed {
		return false, &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal()}
	}
	return true, mcpRefusal(r)
}

func serviceReply(ctx context.Context, phase core.JournalPhase, raw []byte) ([]byte, error) {
	flow := core.ServiceCallFrom(ctx)
	if flow == nil {
		return nil, core.ErrJournalChanged
	}
	pending, err := mcpwire.ReadPending(raw)
	if err != nil {
		return nil, core.ErrJournalChanged
	}
	reply, err := mcpwire.ReadReply(flow.Reply)
	if err != nil || reply.Mode != "answer" || pending.CheckAnswer(reply) != nil {
		return nil, core.ErrJournalChanged
	}
	if phase == core.JournalRecover {
		sum, err := grant.JSONHash(flow.Reply)
		if err != nil {
			return nil, core.ErrJournalChanged
		}
		reply = mcpwire.Reply{V: mcpwire.Protocol, Mode: "result", Continuation: reply.Continuation, QuestionDigest: reply.QuestionDigest, AnswerDigest: hex.EncodeToString(sum[:])}
	}
	return reply.Encode()
}

func (c *runCtx) sendMCPAction(a *brokerv1.McpCall, ah []byte, op, id string) (out []byte, notSent bool, err error) {
	wsp := c.call.Descriptor.Workspace
	budget := c.call.Approval
	if len(a.Reply) > 0 {
		budget = ""
	}

	if len(a.Reply) == 0 {
		if err := c.useGrant(); err != nil {
			return nil, false, err
		}
	} else if err := c.rt.useServiceGrant(c, wsp, a.Reply); err != nil {
		return nil, false, err
	}

	signed, gid, err := c.signAction("", nil, func(act *grant.Action) {
		dh := act.DH
		*act = grant.Action{K: grant.ActionMCP, Srv: a.GetServer(), Tool: a.GetTool(),
			TDH: append([]byte(nil), a.GetToolDefinitionHash()...), AH: append([]byte(nil), ah...), Egress: a.GetEgress()}
		if len(a.Reply) > 0 {
			sum, _ := grant.JSONHash(a.Reply)
			act.Reply = append([]byte(nil), sum[:]...)
		}
		if op != "" {
			act.Op, act.DH = op, dh
		}
	})
	if err != nil {
		return nil, false, err
	}
	now := c.rt.cfg.Clock.Now()
	hold := c.hold()
	ex := &brokerv1.ExecRequest{ExecId: id, Grant: signed,
		HoldMs:         uint32(hold.Milliseconds()), //nolint:gosec // G115: approvedHold
		DeadlineUnixMs: now.Add(c.rt.cfg.Timeout + hold).UnixMilli(), Action: &brokerv1.ExecRequest_Mcp{Mcp: a}}
	if len(a.Reply) > 0 {
		ex.ExecId = id + ".q" + hex.EncodeToString(gid)
	}
	ctx, cancel := context.WithTimeout(c, c.rt.cfg.Timeout+hold)
	defer cancel()
	if err := c.startFor(gid, budget); err != nil {
		return nil, false, err
	}
	res, err := c.rt.cfg.Router.Execute(ctx, core.ExecRequest{Workspace: wsp, Broker: c.broker, Exec: ex,
		Slots: serverSlots(c.m, a.GetServer(), c.conn.Config), ConnectionSlots: manifest.Slots(*c.m)})
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			c.addGrant(gid)
			c.count(a, now, 1) // it may have gone out
			return nil, false, kelso.Wrap(problem.UnknownOutcome, err, "broker timeout")
		}
		c.unexecutedFor(true, nil, gid, nil, budget)
		return nil, true, err
	}
	c.addGrant(gid)
	c.unexecutedFor(false, res.Result, gid, ah, budget)
	c.count(a, now, timesSent(res.Result))
	r := res.Result
	if r != nil {
		c.mu.Lock()
		c.mcpSlot, c.mcpRun = r.GetCredentialSlot(), res.Run
		c.mu.Unlock()
	}
	if r == nil {
		return nil, false, kelso.New(problem.UnknownOutcome, "no result")
	}
	if len(r.GetReceipt()) > 0 {
		c.receipt(r, gid, ah)
	}
	switch r.GetStatus() {
	case brokerv1.ExecResult_OK:
	case brokerv1.ExecResult_REFUSED:
		if len(a.Reply) > 0 {
			notSent, err = replyRefused(r)
			return nil, notSent, err
		}
		return nil, false, mcpRefusal(r)
	case brokerv1.ExecResult_FAILED:
		return nil, false, requestFailed(r)
	default:
		return nil, false, unknownMCP(r)
	}
	m := r.GetMcp()
	if m == nil || len(m.GetResult()) == 0 {
		return nil, false, kelso.New(problem.UnknownOutcome, "no mcp result")
	}
	return m.GetResult(), false, nil
}

// unknownMCP is the error of an MCP action whose outcome the broker doesn't know. Only its fixed codes become text.
func unknownMCP(r *brokerv1.ExecResult) error {
	if r.GetRefusal() == grant.RefusalUpstreamError && r.GetRefusalDetail() == grant.DetailSignInRefused {
		return &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal(), Err: errors.Join(core.ErrOutcomeExplained, signInRefused{r.GetCredentialSlot()})}
	}
	detail := ""
	switch r.GetRefusal() {
	case grant.RefusalServiceQuestionClosed:
		detail = "the original MCP session is no longer available; the action's outcome is unknown, so do not repeat it"
		if r.GetRefusalDetail() == "service_question_no_response" {
			detail = "The service no longer waits for this answer. No response to this question was sent. The call's outcome is unknown; do not repeat it."
		}
	case grant.RefusalServiceQuestionUnsupported:
		detail = "the service asked a question that could not be shown to a person; the call's outcome is unknown, so do not repeat it"
		switch r.GetRefusalDetail() { // the broker's reader: a form with more than one choice, or a page to open
		case "confirmation schema is not supported", "elicitation kind is not supported":
			detail = "the service asked for more than a choice between given answers, which is not supported; the call's outcome is unknown, so do not repeat it"
		}
	case grant.RefusalServiceQuestionLimit:
		switch r.GetRefusalDetail() {
		case "mcp_live_sessions", "mcp_continuations_per_connection", "mcp_continuation_max_bytes", "mcp_question_max_bytes", "mcp_question_max_questions", "mcp_question_max_choices", "mcp_question_max_rounds":
			detail = r.GetRefusalDetail() + ": the broker could not keep the service question; the original call's outcome is unknown, so do not repeat it"
		}
	case grant.RefusalResponseTooLarge:
		detail = "mcp_response_max_bytes: the service response exceeded its bound; the call's outcome is unknown, so do not repeat it"
	case grant.RefusalServiceQuestionResultUnavailable:
		detail = "mcp_continuation_max_bytes: the broker could not retain the response; the interrupted call's outcome is unknown, so do not repeat it"
		if r.GetRefusalDetail() == "mcp_response_max_bytes" {
			detail = "mcp_response_max_bytes: the service already answered, but its retained result cannot be delivered under the current response limit; do not repeat the action"
		}
	}
	if detail == "" {
		return &kelso.Error{Code: problem.UnknownOutcome, Detail: "broker", Refusal: r.GetRefusal()}
	}
	return &kelso.Error{Code: problem.UnknownOutcome, Detail: detail, Refusal: r.GetRefusal(), Err: core.ErrOutcomeExplained}
}

// requestFailed is the error of a request that failed at the service: its limit when the broker says how long to wait, which
// is an MCP server's 429 (an API's reaches op code as an answer).
func requestFailed(r *brokerv1.ExecResult) error {
	if ms := r.GetRetryAfterMs(); ms > 0 {
		return &kelso.Error{Code: problem.RateLimited, Detail: "the service's MCP server takes no more requests for now", Refusal: r.GetRefusal(),
			RetryAfter: time.Duration(ms) * time.Millisecond}
	}
	if r.GetRefusalDetail() == grant.DetailSignInRefused {
		return &kelso.Error{Code: problem.UpstreamError, Detail: "the service's MCP server refused the sign-in", Refusal: r.GetRefusal(), Err: signInRefused{r.GetCredentialSlot()}}
	}
	return &kelso.Error{Code: problem.Transient, Detail: "broker: request failed", Refusal: r.GetRefusal()}
}

// mcpRefusal is refusalOf for a session with an MCP server: a credential_moved can come after its first request, so its text
// doesn't say that nothing was sent (sentNothing).
func mcpRefusal(r *brokerv1.ExecResult) error {
	err := refusalOf(r)
	if ke, ok := errors.AsType[*kelso.Error](err); ok {
		ke.Detail = strings.TrimPrefix(ke.Detail, nothingWasSent)
	}
	return err
}

// MCPManifest returns the connector manifest and connection config, for its MCP server, tool patterns and credential slots.
func (r *Runtime) MCPManifest(ctx context.Context, wsp core.WorkspaceID, con core.ConnectionID) (*manifest.Manifest, map[string]string, error) {
	conn, m, _, err := r.rawEntry(ctx, wsp, con)
	return m, conn.Config, err
}
