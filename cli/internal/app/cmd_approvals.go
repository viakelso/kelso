package app

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/sdk/go/api"
)

var approvalColumns = []output.Column{
	{Header: "ID", Path: "id"}, {Header: "STATUS", Path: "status"}, {Header: "CONNECTION", Path: "connection_label"}, {Header: "OP", Path: "op"},
	{Header: "SUMMARY", Path: "summary"}, {Header: "ASKED BY", Path: "requester.leaf_name", Whole: true}, {Header: "REQUESTER ID", Path: "requester.leaf", Whole: true}, {Header: "FOR", Path: "requester.root_name", Whole: true}, {Header: "FOR ID", Path: "requester.root", Whole: true}, {Header: "THROUGH", Path: "requester.app_name", Whole: true}, {Header: "APP ID", Path: "requester.app", Whole: true}, {Header: "EXPIRES", Path: "expires_at"},
}

// Names are chosen text; the columns beside them retain the independent IDs.
func (inv *invocation) approvalText(a api.Approval) api.Approval {
	if inv.mode == output.JSON {
		return a
	}
	name := func(id string, value *string) *string {
		if value == nil || *value == "" {
			return nil
		}
		kind := "requester"
		switch {
		case strings.HasPrefix(id, "dev_"):
			kind = "device"
		case strings.HasPrefix(id, "agt_"):
			kind = "agent"
		case strings.HasPrefix(id, "app_"):
			kind = "app"
		case strings.HasPrefix(id, "usr_"):
			kind = "person"
		}
		text := output.Clean(*value)
		if inv.mode == output.Table {
			runes := []rune(text)
			if len(runes) > 48 {
				text = string(runes[:47]) + "…"
			}
		}
		text = fmt.Sprintf("%s %q", kind, text)
		return &text
	}
	a.Requester.LeafName = name(a.Requester.Leaf, a.Requester.LeafName)
	a.Requester.RootName = name(a.Requester.Root, a.Requester.RootName)
	if a.Requester.App != nil {
		a.Requester.AppName = name(*a.Requester.App, a.Requester.AppName)
	}
	return a
}

var approvalStatuses = []string{"pending", "approved", "denied", "expired", "cancelled", "executing", "executed", "failed", "unknown"}

func init() {
	register(&command{
		name:    "approvals list",
		summary: "List approvals you requested or can decide (pending by default)",
		examples: []string{
			"kelso approvals list",
			"kelso approvals list --status pending,approved --json",
			"kelso approvals list --status denied,executed --connection github-org --op github.pull.merge --since 7d",
			"kelso approvals list --status executed --requester agt_… --since 2026-12-01 --until 2026-12-07",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "status", Kind: argv.List, Values: approvalStatuses, Help: "statuses to list (default pending; every status with --since, --until, --requester, --op or --connection)"},
			{Name: "connection", Kind: argv.String, Help: "only this connection (its id or label)"},
			{Name: "op", Kind: argv.String, Help: "only this op, with or without its version (github.pull.merge or github.pull.merge@1)"},
			{Name: "requester", Kind: argv.String, Help: "only requests with this user, agent, device or app anywhere in their chain"},
			{Name: "since", Kind: argv.String, Help: "created at or after: a duration back from now (24h, 7d), a day (2026-12-01) or an RFC 3339 time"},
			{Name: "until", Kind: argv.String, Help: "created before: a duration back from now, a day (that day included) or an RFC 3339 time"},
		}},
		run: runApprovalsList,
	})
	register(&command{
		name:     "approvals show",
		summary:  "Show one approval: summary, bound fields, masked preview, decisions",
		examples: []string{"kelso approvals show apr_…", "kelso approvals show apr_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "id", Required: true}}},
		run:      runApprovalsShow,
	})
	register(&command{
		name:    "approvals approve",
		summary: "Approve on the approval page: opens it in a browser and waits for the decision (you confirm there as the workspace asks of you: your passkey, or a sign-in at its identity provider)",
		examples: []string{
			"kelso approvals approve apr_…",
			"kelso approvals approve apr_… --no-browser --timeout 5m",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "id", Required: true}}, Flags: []argv.Flag{
			{Name: "no-browser", Kind: argv.Bool, Help: "print the URL (and a QR code on a terminal) instead of opening a browser"},
			{Name: "no-wait", Kind: argv.Bool, Help: "print the URL and return without waiting"},
			{Name: "timeout", Kind: argv.String, Help: "how long to wait for the confirmation (default 10m)"},
		}},
		run: runApprovalsApprove,
	})
	register(&command{
		name:     "approvals deny",
		summary:  "Deny an approval (no passkey needed to say no)",
		examples: []string{"kelso approvals deny apr_…", `kelso approvals deny apr_… --comment "wrong repo"`},
		spec: argv.Spec{Args: []argv.Arg{{Name: "id", Required: true}}, Flags: []argv.Flag{
			{Name: "comment", Kind: argv.String, Help: "a note for the requester (500 characters at most)"},
		}},
		run: runApprovalsDeny,
	})
	register(&command{
		name:     "approvals wait",
		summary:  "Wait until an approval is executed, denied or expired; prints the call result",
		examples: []string{"kelso approvals wait apr_…", "kelso approvals wait apr_… --timeout 30m --json"},
		spec: argv.Spec{Args: []argv.Arg{{Name: "id", Required: true}}, Flags: []argv.Flag{
			{Name: "timeout", Kind: argv.String, Help: "how long to wait (default 10m); exit 5 when still pending"},
		}},
		run: func(ctx context.Context, inv *invocation) error { return inv.waitApproval(ctx, inv.str("id")) },
	})
	register(&command{
		name: "approvals cancel",
		summary: "Cancel a pending approval you requested. A pending request is never edited: to change it, cancel " +
			"it and send a new request",
		examples: []string{"kelso approvals cancel apr_…", "kelso approvals cancel apr_… --json"},
		spec:     argv.Spec{Args: []argv.Arg{{Name: "id", Required: true}}},
		run:      runApprovalsCancel,
	})
}

// runApprovalsCancel cancels a pending approval: the requester's own chain (an agent its own request) or someone who
// may decide it. What an approval binds is what its approver decides, so it is never edited.
func runApprovalsCancel(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("id")
	r, err := s.api().CancelApprovalWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	inv.note("Cancelled %s. To ask for something else, send a new request.", id)
	return inv.print(inv.approvalText(*r.JSON200), approvalColumns)
}

func runApprovalsList(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	statuses, _ := inv.res.Values["status"].([]string)
	if len(statuses) == 0 {
		// The inbox by default; with a history filter (who asked, which op or connection, when), the history: every
		// status, as the web inbox's history shows it.
		statuses = []string{"pending"}
		if inv.historyFiltered() {
			statuses = approvalStatuses
		}
	}
	st := make([]api.ApprovalStatus, len(statuses))
	for i, v := range statuses {
		st[i] = api.ApprovalStatus(v)
	}
	params := &api.ListApprovalsParams{Status: &st}
	if err := inv.approvalFilters(ctx, s, params); err != nil {
		return err
	}
	var all []api.Approval
	for {
		r, err := s.api().ListApprovalsWithResponse(ctx, params)
		if err := check(r, err, http.StatusOK); err != nil {
			return err
		}
		all = append(all, r.JSON200.Items...)
		if r.JSON200.Complete || r.JSON200.Next == nil || len(all) > 10000 {
			break
		}
		params.Cursor = r.JSON200.Next
	}
	if all == nil {
		all = []api.Approval{}
	}
	for i := range all {
		all[i] = inv.approvalText(all[i])
	}
	cols := approvalColumns
	if inv.mode == output.Table {
		var err error
		cols, err = output.ColumnsWithValues(all, cols)
		if err != nil {
			return err
		}
	}
	return inv.print(all, cols)
}

// approvalFilters adds the list's filters to params, as listApprovals takes them: a connection label resolved to its
// id, times as RFC 3339.
func (inv *invocation) approvalFilters(ctx context.Context, s *session, params *api.ListApprovalsParams) error {
	if v := inv.str("connection"); v != "" {
		id, err := inv.connectionID(ctx, s, v)
		if err != nil {
			return err
		}
		params.Connection = &id
	}
	for _, f := range []struct {
		name string
		dst  **string
	}{{"op", &params.Op}, {"requester", &params.Requester}} {
		v := strings.TrimSpace(inv.str(f.name))
		if v == "" {
			continue
		}
		if len(v) > maxFilterLen || strings.ContainsAny(v, " \t\r\n") {
			return clierr.Usage(fmt.Sprintf("--%s takes one id of at most %d characters", f.name, maxFilterLen))
		}
		*f.dst = &v
	}
	since, until, err := timeRange(inv.str("since"), inv.str("until"), time.Now())
	if err != nil {
		return err
	}
	if !since.IsZero() {
		params.Since = &since
	}
	if !until.IsZero() {
		params.Until = &until
	}
	return nil
}

// historyFiltered reports whether a history filter was given: approvals list then lists every status unless
// --status says which.
func (inv *invocation) historyFiltered() bool {
	for _, f := range []string{"since", "until", "requester", "op", "connection"} {
		if strings.TrimSpace(inv.str(f)) != "" {
			return true
		}
	}
	return false
}

// maxFilterLen is the longest op or requester filter the API takes.
const maxFilterLen = 200

func (inv *invocation) getApproval(ctx context.Context, id string) (*api.Approval, error) {
	s, err := inv.open()
	if err != nil {
		return nil, err
	}
	if !validApprovalID(id) {
		return nil, clierr.Usage("approval ids look like apr_ and 26 letters or digits")
	}
	r, err := s.api().GetApprovalWithResponse(ctx, id)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil, err
	}
	return r.JSON200, nil
}

func validApprovalID(id string) bool {
	if len(id) != 30 || id[:4] != "apr_" {
		return false
	}
	for _, c := range id[4:] {
		if (c < 'a' || c > 'z') && (c < '2' || c > '7') {
			return false
		}
	}
	return true
}

func runApprovalsShow(ctx context.Context, inv *invocation) error {
	a, err := inv.getApproval(ctx, inv.str("id"))
	if err != nil {
		return err
	}
	if inv.mode == output.JSON {
		return inv.print(a, nil)
	}
	cols := []output.Column{
		{Header: "id", Path: "id"}, {Header: "status", Path: "status"}, {Header: "summary", Path: "summary"}, {Header: "connection", Path: "connection_label"}, {Header: "op", Path: "op"},
		{Header: "critical", Path: "critical"}, {Header: "effects", Path: "effects"}, {Header: "asked by", Path: "requester.leaf_name"}, {Header: "via", Path: "requester.leaf", Whole: true},
		{Header: "for", Path: "requester.root_name"}, {Header: "requester", Path: "requester.root", Whole: true},
		{Header: "through", Path: "requester.app_name"}, {Header: "app", Path: "requester.app", Whole: true},
		{Header: "preview", Path: "preview.text"}, {Header: "before", Path: "preview.before"}, {Header: "after", Path: "preview.after"},
		{Header: "taint", Path: "context.taint"}, {Header: "expires", Path: "expires_at"}, {Header: "can decide", Path: "can_decide"},
		{Header: "decide with passkey", Path: "can_decide_with_passkey"},
		{Header: "result", Path: "result_code"}, {Header: "reason", Path: "result_summary"},
	}
	if err := inv.print(inv.approvalText(*a), cols); err != nil {
		return err
	}
	if a.Bind != nil {
		if err := inv.print(*a.Bind, nil); err != nil {
			return err
		}
	}
	return nil
}

// runApprovalsApprove hands the passkey step to the browser (22 The CLI): the approval page on the gateway runs the
// ceremony, and the CLI polls the approval until the gateway reports a decision.
func runApprovalsApprove(ctx context.Context, inv *invocation) error {
	id := inv.str("id")
	a, err := inv.getApproval(ctx, id)
	if err != nil {
		return err
	}
	if a.Status != api.ApprovalStatusPending {
		if err := inv.print(inv.approvalText(*a), approvalColumns); err != nil {
			return err
		}
		return clierr.New("approval_closed", clierr.ExitDenied, "this approval is not pending", "")
	}
	// Approving needs the user's passkey on kelso's approval page, whatever this token may do: the CLI's device login
	// never decides through its token (can_decide is false for it), so what counts is whether its user may decide
	// on the page (can_decide_with_passkey).
	if a.CanDecideWithPasskey == nil || !*a.CanDecideWithPasskey {
		return clierr.New("no_eligible_approver", clierr.ExitDenied, "you can't decide this approval", "an approver listed by the rule must decide it")
	}
	link := inv.sess.client.BaseURL() + "/approve/" + url.PathEscape(id)
	inv.note("Approve %q on its page, in a browser signed in as you:\n  %s", output.Clean(a.Summary), link)
	if inv.env.StdoutTTY || inv.env.StdinTTY {
		inv.qr(link)
	}
	if !inv.flag("no_browser") && inv.env.OpenURL != nil && inv.env.StdoutTTY {
		_ = inv.env.OpenURL(link)
	}
	if inv.flag("no_wait") {
		return inv.print(map[string]any{"approval": id, "url": link, "status": a.Status}, nil)
	}
	// Only a decision by the caller counts as "your approval is recorded".
	me, err := inv.sess.client.API().GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return err
	}
	// The passkey decision is made by the user (the chain root), not by this device.
	who := me.JSON200.Principal
	if c := me.JSON200.Chain; c != nil && len(*c) > 0 {
		who = (*c)[0]
	}
	mine := func(a *api.Approval) int {
		n := 0
		if a.Decisions != nil {
			for _, d := range *a.Decisions {
				if d.By == who {
					n++
				}
			}
		}
		return n
	}
	before := mine(a)
	d, err := inv.timeout(10 * time.Minute)
	if err != nil {
		return err
	}
	deadline := inv.env.Now().Add(d)
	for {
		if err := inv.env.Sleep(ctx, 2*time.Second); err != nil {
			return err
		}
		cur, err := inv.getApproval(ctx, id)
		if err != nil {
			return err
		}
		n := mine(cur)
		switch {
		case cur.Status == api.ApprovalStatusDenied || cur.Status == api.ApprovalStatusExpired || cur.Status == api.ApprovalStatusCancelled:
			if err := inv.print(inv.approvalText(*cur), approvalColumns); err != nil {
				return err
			}
			inv.note("approval %s: %s", id, cur.Status)
			return exitStatus(clierr.ExitDenied)
		case cur.Status != api.ApprovalStatusPending:
			return inv.print(inv.approvalText(*cur), approvalColumns)
		case n > before:
			if err := inv.print(inv.approvalText(*cur), approvalColumns); err != nil {
				return err
			}
			inv.note("your approval is recorded; more approvers are needed")
			return exitStatus(clierr.ExitApprovalPending)
		}
		if !inv.env.Now().Before(deadline) {
			inv.note("no decision yet; the approval stays pending")
			return exitStatus(clierr.ExitApprovalPending)
		}
	}
}

func runApprovalsDeny(ctx context.Context, inv *invocation) error {
	s, err := inv.open()
	if err != nil {
		return err
	}
	id := inv.str("id")
	if !validApprovalID(id) {
		return clierr.Usage("approval ids look like apr_ and 26 letters or digits")
	}
	in := api.ApprovalDecisionInput{Verdict: api.ApprovalDecisionInputVerdictDeny}
	if c := inv.str("comment"); c != "" {
		if len(c) > 500 {
			return clierr.Usage("--comment is longer than 500 characters")
		}
		in.Comment = &c
	}
	r, err := s.admin().DecideApprovalWithResponse(ctx, id, in)
	if err := check(r, err, http.StatusOK); err != nil {
		return err
	}
	return inv.print(inv.approvalText(*r.JSON200), approvalColumns)
}
