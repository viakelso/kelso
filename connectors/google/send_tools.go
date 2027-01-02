package google

import (
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Sending mail and writing drafts through the tools of Google's Gmail MCP server, for callers a provider's rule keeps off the API
// (kit.ByTool). The tools take addresses without names and plain text, and thread a reply themselves.
//
// The write is the first call of the op's own, as its wire: single needs for an approval to bind it; what it needs to know before
// that is read by declared reads.

// The tools, by their addresses in the manifest.
const (
	toolSendMessage = "gmail/send_message"
	toolCreateDraft = "gmail/create_draft"
	toolUpdateDraft = "gmail/update_draft"
)

const quoteNote = "Google puts the text of the message answered, the newest one of the conversation, below the text shown. This preview doesn't show it."

// asTool is the message as the tools send it: they take no display names and set the reply headers themselves.
func (d draft) asTool() draft {
	bare := func(as []address) (out []address) {
		for _, a := range as {
			out = append(out, address{Addr: a.Addr})
		}
		return out
	}
	d.To, d.Cc, d.Bcc, d.InReplyTo, d.References = bare(d.To), bare(d.Cc), bare(d.Bcc), "", nil
	return d
}

// toolArgs are the fields that the tools share.
func (d draft) toolArgs() map[string]any {
	args := map[string]any{"subject": d.Subject, "body": normalizeNewlines(strings.ToValidUTF8(d.Body, "\uFFFD"))}
	for name, as := range map[string][]address{"to": d.To, "cc": d.Cc, "bcc": d.Bcc} {
		if len(as) == 0 {
			continue
		}
		list := make([]string, len(as))
		for i, a := range as {
			list[i] = a.Addr
		}
		args[name] = list
	}
	return args
}

// sendByTool sends d, as a reply in thread unless that is "". The tool doesn't say the labels.
func sendByTool(ctx kit.Ctx, d draft, thread string) (Sent, error) {
	args := d.toolArgs()
	if thread != "" {
		args["replyThreadId"] = thread
	}
	var m struct{ ID, ThreadID string }
	if err := callTool(ctx, toolSendMessage, args, &m); err != nil {
		return Sent{}, err
	}
	if !validID(m.ID) || m.ThreadID != "" && !validID(m.ThreadID) {
		return Sent{}, kit.ErrUpstreamBody
	}
	out := Sent{ID: m.ID, ThreadID: m.ThreadID, Labels: []string{}}
	out.Truncated.CutUnknown("labels")
	return out, nil
}

// savedByTool projects a draft write's answer.
func savedByTool(d *toolDraft) (DraftSaved, error) {
	s, ok := d.summary(draftSizes{})
	if !ok {
		return DraftSaved{}, kit.ErrUpstreamBody
	}
	return DraftSaved{ID: s.ID, Version: s.Version, ThreadID: s.ThreadID}, nil
}

func createDraftByTool(ctx kit.Ctx, in DraftCreateIn) (DraftSaved, error) {
	d, err := toDraft(ctx, in.sendIn())
	if err != nil {
		return DraftSaved{}, err
	}
	args := d.toolArgs()
	if in.ThreadID != "" {
		if args["replyToMessageId"], err = newestOf(ctx, in.ThreadID); err != nil {
			return DraftSaved{}, err
		}
	}
	var got toolDraft
	if err := callTool(ctx, toolCreateDraft, args, &got); err != nil {
		return DraftSaved{}, err
	}
	return savedByTool(&got)
}

// newestOf is the newest message of a conversation, which a reply draft answers. Google copies its text into the draft, where the
// content filter's rules for a received mail no longer hold: one that it withholds whole is never answered (screenMessage).
func newestOf(ctx kit.Ctx, thread string) (string, error) {
	var t Thread
	if err := kit.ReadOp(ctx, ThreadGet.ID, ThreadGetIn{ID: thread, PageInput: kit.PageInput{Limit: 1}}, &t); err != nil {
		return "", err
	}
	if len(t.Items) == 0 {
		return "", &kit.CallError{Code: problem.Conflict, Reason: "the conversation has no message to answer"}
	}
	m, err := screenMessage(ctx, t.Items[len(t.Items)-1].ID)
	return m.ID, err
}

// cantReplaceByTool says why Google's tool can't make cur the draft d in conversation thread, "" when it can. The tool keeps what it
// is given empty, drops attachments and formatting, and leaves a draft in its conversation.
func cantReplaceByTool(cur Draft, d draft, thread string) string {
	switch {
	case len(cur.Attachments) > 0 || cur.Undisplayed || cur.Formatted:
		return "the draft has attachments or content other than plain text, which replacing it would drop; change it in Gmail"
	case thread != cur.answers() && cur.answers() == "":
		return "the draft is no reply, and Google's MCP server can't make it one; save a new draft with thread_id"
	case thread != cur.answers():
		return "the draft is a reply in conversation " + cur.ThreadID + ", and Google's MCP server can't move it; give that thread_id, or save a new draft"
	case strings.TrimSpace(d.Body) == "":
		return "Google's MCP server can't empty a draft's text; give a body"
	}
	for _, l := range []struct {
		name string
		was  []Mailbox
		now  []address
	}{{"to", cur.To, d.To}, {"cc", cur.Cc, d.Cc}, {"bcc", cur.Bcc, d.Bcc}} {
		if len(l.was) > 0 && len(l.now) == 0 {
			return "Google's MCP server can't take the last address out of " + l.name + "; name one there, or save a new draft"
		}
	}
	return ""
}

func updateDraftByTool(ctx kit.Ctx, in DraftUpdateIn) (DraftSaved, error) {
	d, err := toDraft(ctx, in.sendIn())
	if err != nil {
		return DraftSaved{}, err
	}
	cur, err := readRawDraft(ctx, in.ID)
	if err != nil {
		return DraftSaved{}, err
	}
	if why := cantReplaceByTool(cur, d, in.ThreadID); why != "" {
		return DraftSaved{}, &kit.CallError{Code: problem.Conflict, Reason: why}
	}
	args := d.toolArgs()
	args["draftId"] = in.ID
	var got toolDraft
	if err := callTool(ctx, toolUpdateDraft, args, &got); err != nil {
		return DraftSaved{}, err
	}
	return savedByTool(&got)
}

// cantSendByTool says why a draft can't be sent as a mail of its text, "" when it can: the text must be all there is, and whole.
func cantSendByTool(d Draft) string {
	if len(d.Attachments) > 0 || d.Undisplayed {
		return "the draft has content besides its text, which Google's MCP server doesn't let kelso check; send it in Gmail"
	}
	for _, f := range []string{"subject", "body"} {
		if _, cut := d.Truncated[f]; cut {
			return "the draft's " + f + " is longer than kelso shows to who approves it; send it in Gmail"
		}
	}
	return ""
}

// sendDraftByTool sends the draft's text as a mail of its own. The tool could send the draft itself, but as it is by then: a change
// after the check would go out unseen. The draft stays, since no tool deletes one.
func sendDraftByTool(ctx kit.Ctx, in DraftSendIn, want recipientLists, addrs []address) (Sent, error) {
	cur, err := readRawDraft(ctx, in.ID)
	if err != nil {
		return Sent{}, err
	}
	have, readable := readableLists(cur)
	if err := checkSend(cur.Version, in.Version, have, readable, want); err != nil {
		return Sent{}, err
	}
	why := cantSendByTool(cur)
	if why == "" && checkSubject(cur.Subject) != nil {
		why = "the draft's subject can't be sent as it is; change it first"
	}
	if why != "" {
		return Sent{}, &kit.CallError{Code: problem.Conflict, Reason: why}
	}
	out, err := sendByTool(ctx, cur.to(want, addrs).asTool(), cur.answers())
	out.DraftKept = err == nil
	return out, err
}
