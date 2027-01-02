package fakes

import (
	_ "embed"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"time"
)

// The Gmail fake's MCP side: the tools of Google's Gmail MCP server that kelso uses over the same mailbox, by the definitions the
// real one lists (without their descriptions). A search finds conversations and shows up to five messages of each; no answer
// but a raw one has the mail's headers; drafts and spam aren't shown among the mail.

//go:embed gmail_tools.json
var gmailToolDefs []byte

// ListTools returns the tools' definitions.
func (g *Gmail) ListTools(string) []json.RawMessage {
	var defs []json.RawMessage
	if err := json.Unmarshal(gmailToolDefs, &defs); err != nil {
		return nil // no tools: every call by one then fails
	}
	return defs
}

// CallTool answers a call of a tool: {"result": …} as an MCP server does.
func (g *Gmail) CallTool(_, tool string, args json.RawMessage) json.RawMessage {
	var in struct {
		Query, PageToken, ThreadID, MessageID, MessageFormat string
		PageSize                                             int
		IncludeTrash                                         bool
		DraftID, View                                        string
		AddLabelIDs, RemoveLabelIDs                          []string
		toolMail
	}
	if err := json.Unmarshal(args, &in); err != nil {
		return toolError(err.Error())
	}
	switch tool {
	case "search_threads":
		return toolResult(g.searchThreads(in.Query, in.PageToken, in.PageSize, in.IncludeTrash))
	case "get_thread":
		if t := g.toolThread(in.ThreadID, in.MessageFormat, 0); t != nil {
			return toolResult(t)
		}
		return toolError("Requested entity was not found.")
	case "get_message":
		if g.isDraft(in.MessageID) {
			return toolError("I can't use this email message because it's a draft.")
		}
		m, ok := g.message(in.MessageID)
		if !ok {
			return toolError("Requested entity was not found.")
		}
		if in.MessageFormat == "RAW" && (len(m.Attachments) > 0 || len(m.Body) >= 1<<20 || strings.Contains(m.Raw, "multipart/mixed")) {
			return toolError("RAW format is not supported for messages with attachments or non-body parts. Use PLAIN_TEXT or FULL_CONTENT format instead.")
		}
		return toolResult(m.toolWire(in.MessageFormat))
	case "list_labels":
		var ls []map[string]string
		for _, l := range gmailLabels {
			ls = append(ls, map[string]string{"labelId": l["id"], "name": l["name"], "labelType": strings.ToUpper(l["type"])})
		}
		return toolResult(map[string]any{"labels": ls})
	case "list_drafts":
		return toolResult(g.toolDrafts(in.PageToken, in.PageSize, in.View))
	case "get_draft":
		s := g.st()
		s.mu.Lock()
		defer s.mu.Unlock()
		_, d := s.findDraft(in.DraftID)
		if d == nil {
			return toolError("The requested draft could not be found.")
		}
		if in.MessageFormat == "RAW" && strings.Contains(d.Raw, "Content-Disposition: attachment") {
			return toolError("RAW format is not supported for drafts with attachments or non-body parts. Use PLAIN_TEXT or FULL_CONTENT format instead.")
		}
		return toolResult(d.toolWire(in.MessageFormat))
	case "update_message_labels":
		for _, l := range append(slices.Clone(in.AddLabelIDs), in.RemoveLabelIDs...) {
			if l == "TRASH" || l == "SPAM" {
				return toolError("TRASH and SPAM can't be changed with this tool.")
			}
		}
		if _, ok := g.message(in.MessageID); !ok {
			return toolError("Requested entity was not found.")
		}
		g.apply(Change{Kind: ChangeUpdate, ID: in.MessageID, Data: map[string]any{"add": in.AddLabelIDs, "remove": in.RemoveLabelIDs}})
		m, _ := g.message(in.MessageID)
		return toolResult(map[string]any{"messageId": m.ID, "labelIds": m.Labels})
	case "trash_message", "untrash_message":
		if _, ok := g.message(in.MessageID); !ok {
			return toolError("Requested entity was not found.")
		}
		change := map[string]any{"add": []string{"TRASH"}, "remove": []string{"INBOX"}}
		if tool == "untrash_message" {
			change = map[string]any{"remove": []string{"TRASH"}}
		}
		g.apply(Change{Kind: ChangeUpdate, ID: in.MessageID, Data: change})
		return toolResult(map[string]any{})
	case "send_message":
		return g.toolSend(in.DraftID, in.toolMail)
	case "create_draft":
		return g.toolNewDraft(in.toolMail)
	case "update_draft":
		return g.toolChangeDraft(in.DraftID, in.toolMail)
	}
	return toolError("Unknown tool " + tool)
}

func (g *Gmail) searchThreads(q, token string, size int, trash bool) map[string]any {
	query := parseGmailQuery(q, g.now())
	var ids []string
	all := g.messages()
	for i := len(all) - 1; i >= 0; i-- {
		m := all[i]
		if slices.Contains(m.Labels, "SPAM") || slices.Contains(m.Labels, "TRASH") && !trash && !query.spamTrash {
			continue
		}
		if query.match(m) && !slices.Contains(ids, m.ThreadID()) {
			ids = append(ids, m.ThreadID())
		}
	}
	if size <= 0 {
		size = 20
	}
	off, _ := strconv.Atoi(token)
	off = min(max(off, 0), len(ids))
	end := min(off+min(size, 50), len(ids))
	out := map[string]any{}
	var threads []map[string]any
	for _, id := range ids[off:end] {
		threads = append(threads, g.toolThread(id, "MINIMAL", 5))
	}
	if threads != nil {
		out["threads"] = threads
	}
	if end < len(ids) {
		out["nextPageToken"] = strconv.Itoa(end)
	}
	return out
}

// toolThread is a conversation with its newest messages (0: all of them), nil when there is none.
func (g *Gmail) toolThread(id, format string, newest int) map[string]any {
	var msgs []map[string]any
	for _, m := range g.messages() {
		if m.ThreadID() == id {
			msgs = append(msgs, m.toolWire(format))
		}
	}
	if len(msgs) == 0 {
		return nil
	}
	n := len(msgs)
	if newest > 0 && n > newest {
		msgs = msgs[n-newest:]
	}
	return map[string]any{"id": id, "messageCount": n, "messages": msgs}
}

func (m GmailMessage) toolWire(format string) map[string]any {
	if format == "RAW" {
		return map[string]any{"id": m.ID, "threadId": m.ThreadID(), "labelIds": m.Labels, "internalDate": strconv.FormatInt(m.received().UnixMilli(), 10),
			"raw": base64.URLEncoding.EncodeToString(m.RFC822())}
	}
	hs := m.headers()
	var names []map[string]string
	addrs := func(header string) []string {
		out := []string{}
		as, _ := mail.ParseAddressList(gmailHeaderValue(hs, header))
		for _, a := range as {
			out = append(out, a.Address)
			if a.Name != "" {
				names = append(names, map[string]string{"displayName": a.Name, "emailAddress": a.Address})
			}
		}
		return out
	}
	out := map[string]any{"id": m.ID, "threadId": m.ThreadID(), "labelIds": m.Labels, "date": m.received().UTC().Format(time.RFC3339),
		"internalDate": strconv.FormatInt(m.received().UnixMilli(), 10),
		"subject":      gmailHeaderValue(hs, "Subject"), "snippet": m.Snippet(), "viewUrl": fmt.Sprintf("https://mail.example.com/#all/%s", m.ID)}
	if from := addrs("From"); len(from) > 0 {
		out["sender"] = from[0]
	}
	out["toRecipients"], out["ccRecipients"] = addrs("To"), addrs("Cc")
	out["addressDisplayNames"] = names
	if format != "FULL_CONTENT" {
		return out
	}
	var as []map[string]string
	if len(m.Body) < 1<<20 {
		out["plaintextBody"] = m.Body
	} else { // as measured: a long text is named among the attachments, without a name or a part
		as = append(as, map[string]string{"id": "long", "mimeType": "text/plain"})
	}
	for _, a := range m.Attachments {
		as = append(as, map[string]string{"id": gmailAttachmentID(m.ID, a.PartID), "filename": a.Filename, "mimeType": a.MimeType, "partId": a.PartID})
	}
	out["attachments"] = as
	return out
}

// toolDrafts lists the drafts, newest first. As at Google, only the full view has the subject and the text.
func (g *Gmail) toolDrafts(token string, size int, view string) map[string]any {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	if size <= 0 {
		size = 20
	}
	n := len(s.drafts)
	off, _ := strconv.Atoi(token)
	off = min(max(off, 0), n)
	end := min(off+min(size, 50), n)
	format := "METADATA_ONLY"
	if view == "DRAFT_VIEW_FULL" {
		format = "PLAIN_TEXT"
	}
	out := map[string]any{}
	var drafts []map[string]any
	for i := off; i < end; i++ {
		d := s.drafts[n-1-i].toolWire(format)
		delete(d, "snippet")
		drafts = append(drafts, d)
	}
	if drafts != nil {
		out["drafts"] = drafts
	}
	if end < n {
		out["nextPageToken"] = strconv.Itoa(end)
	}
	return out
}

// toolWire is the draft as the tools give it: no display names, no reply headers, and no sign of an attachment.
func (d *gmailDraftRec) toolWire(format string) map[string]any {
	out := map[string]any{"id": d.ID, "messageId": d.MsgID, "threadId": d.ThreadID, "labelIds": []string{"DRAFT"}}
	if format == "RAW" {
		out["raw"] = base64.URLEncoding.EncodeToString([]byte(d.Raw))
		return out
	}
	m, err := mail.ReadMessage(strings.NewReader(d.Raw))
	if err != nil {
		return out
	}
	for header, field := range map[string]string{"To": "toRecipients", "Cc": "ccRecipients", "Bcc": "bccRecipients"} {
		as, _ := mail.ParseAddressList(m.Header.Get(header))
		for _, a := range as {
			list, _ := out[field].([]string)
			out[field] = append(list, a.Address)
		}
	}
	if format == "METADATA_ONLY" {
		return out
	}
	out["subject"] = m.Header.Get("Subject")
	wire, _ := d.wire("full")["message"].(map[string]any)
	out["snippet"] = wire["snippet"]
	if payload, ok := wire["payload"].(map[string]any); ok && format != "MINIMAL" {
		out["plaintextBody"] = gmailText(payload, "text/plain")
	}
	return out
}

// gmailText is the first text of a kind in a part tree.
func gmailText(part map[string]any, kind string) string {
	if body, ok := part["body"].(map[string]any); ok && part["mimeType"] == kind {
		if data, ok := body["data"].(string); ok {
			b, _ := base64.URLEncoding.DecodeString(data)
			return string(b)
		}
	}
	parts, _ := part["parts"].([]map[string]any)
	for _, p := range parts {
		if text := gmailText(p, kind); text != "" {
			return text
		}
	}
	return ""
}

// isDraft reports whether id is the message of a draft, which Google's tools for messages refuse.
func (g *Gmail) isDraft(id string) bool {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.ContainsFunc(s.drafts, func(d *gmailDraftRec) bool { return d.MsgID == id })
}
