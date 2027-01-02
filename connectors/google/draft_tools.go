package google

import (
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
)

// Drafts, labels and the trash through the tools of Google's Gmail MCP server, for callers a provider's rule keeps off the API
// (kit.ByTool). None of a draft's fields there shows an attachment: only Google's refusal of the raw form does.

// The tools, by their addresses in the manifest.
const (
	toolListDrafts   = "gmail/list_drafts"
	toolGetDraft     = "gmail/get_draft"
	toolUpdateLabels = "gmail/update_message_labels"
	toolTrash        = "gmail/trash_message"
	toolUntrash      = "gmail/untrash_message"
)

// toolDraft is a draft as the tools return it.
type toolDraft struct {
	toolMessage
	MessageID string   `json:"messageId"`
	Bcc       []string `json:"bccRecipients"`
}

// summary projects the draft as summarizeDraft does for the API's. ok is false for a draft without a valid id.
func (d *toolDraft) summary(sz draftSizes) (DraftSummary, bool) {
	if !validID(d.ID) {
		return DraftSummary{}, false
	}
	m := d.toolMessage.summary(summarySizes{chars: sz.chars, recipients: sz.recipients})
	s := DraftSummary{ID: d.ID, To: m.To, Cc: m.Cc, Subject: m.Subject, Snippet: ownLinks(m.Snippet), Truncated: m.Truncated}
	for i, a := range d.Bcc {
		if i == sz.recipients {
			s.Truncated.Cut("bcc", len(d.Bcc))
			break
		}
		s.Bcc = append(s.Bcc, d.mailbox(a, sz.chars))
	}
	if validID(d.MessageID) {
		s.Version = d.MessageID
	}
	if validID(d.ThreadID) {
		s.ThreadID = d.ThreadID
	}
	if s.Snippet == "" { // a list has the text instead
		s.Snippet = snippetOf(ownLinks(bodyText(d.payload()).Text))
	}
	return s, true
}

// listDraftsByTool lists a page of drafts in one call.
func listDraftsByTool(ctx kit.Ctx, cursor string, limit int, sz draftSizes) (kit.Page[DraftSummary], error) {
	args := map[string]any{"pageSize": limit, "view": "DRAFT_VIEW_FULL"}
	if cursor != "" {
		args["pageToken"] = cursor
	}
	var found struct {
		Drafts  []toolDraft  `json:"drafts"`
		Next    string       `json:"nextPageToken"`
		Omitted toolOmission `json:"omittedContent"`
	}
	if err := callTool(ctx, toolListDrafts, args, &found); err != nil {
		return kit.Page[DraftSummary]{}, err
	}
	out := kit.Page[DraftSummary]{Items: []DraftSummary{}, Complete: true}
	out.Next = out.Rest(found.Next != "", found.Next)
	if len(found.Omitted.Counts) > 0 {
		out.WithholdUncounted()
	}
	if len(found.Drafts) > limit {
		found.Drafts = found.Drafts[:limit]
		out.Short(kit.IncompleteServiceCap)
	}
	for i := range found.Drafts {
		s, ok := found.Drafts[i].summary(sz)
		if !ok {
			out.Withhold()
			continue
		}
		out.Items = append(out.Items, s)
	}
	return out, nil
}

// draftByTool reads one draft. Its raw form says everything; Google refuses that for a draft with an attachment or other
// parts, whose text is then read alone and the answer says that the rest is unknown.
func draftByTool(ctx kit.Ctx, id string, full bool, sz draftSizes) (Draft, error) {
	format := "MINIMAL"
	if full {
		d, err := rawDraftByTool(ctx, id)
		switch {
		case err == nil:
			return projectDraft(d, sz, true, false)
		case !refusesRaw(err) && !errors.Is(err, errRawUnreadable):
			return Draft{}, err
		}
		format = "FULL_CONTENT"
	}
	d, err := getDraft(ctx, id, format)
	if err != nil {
		return Draft{}, err
	}
	s, ok := d.summary(sz)
	if !ok {
		return Draft{}, kit.ErrUpstreamBody
	}
	out := Draft{DraftSummary: s, DetailsMissing: true}
	if full {
		out.Body = cutText(ownLinks(bodyText(d.payload()).Text), sz.body, "body", &out.Truncated)
		out.Formatted = d.HTML != ""
	}
	return out, nil
}

var errRawUnreadable = errors.New("google: the raw form of the draft can't be read")

// rawDraftByTool reads a draft as it is sent, in the API's shape.
func rawDraftByTool(ctx kit.Ctx, id string) (*gmailDraft, error) {
	d, err := getDraft(ctx, id, "RAW")
	if err != nil {
		return nil, err
	}
	if d.Raw == "" || !validID(d.MessageID) {
		return nil, kit.ErrUpstreamBody
	}
	p := d.rawPayload()
	if p == nil {
		return nil, errRawUnreadable
	}
	return &gmailDraft{ID: d.ID, byTool: true, Message: &gmailMessage{ID: d.MessageID, ThreadID: d.ThreadID, Snippet: snippetOf(ownLinks(bodyText(p).Text)), Payload: p}}, nil
}

// draftAsSentByTool is rawDraftByTool for a caller that needs the whole draft: one that Google doesn't show whole is refused.
func draftAsSentByTool(ctx kit.Ctx, id string) (*gmailDraft, error) {
	d, err := rawDraftByTool(ctx, id)
	if refusesRaw(err) || errors.Is(err, errRawUnreadable) {
		return nil, &kit.CallError{Code: problem.Conflict, Reason: "the draft has an attachment or other content that Google's MCP server " +
			"doesn't show, so kelso can't tell all that would be sent; open it in Gmail"}
	}
	return d, err
}

func getDraft(ctx kit.Ctx, id, format string) (*toolDraft, error) {
	var d toolDraft
	if err := callTool(ctx, toolGetDraft, map[string]any{"draftId": id, "messageFormat": format}, &d); err != nil {
		return nil, err
	}
	if d.ID != id {
		return nil, kit.ErrUpstreamBody
	}
	return &d, nil
}

// relabelByTool changes the labels of message m, which was read for the screening.
func relabelByTool(ctx kit.Ctx, m Message, add, remove []string) (LabelsUpdated, error) {
	args := map[string]any{"messageId": m.ID}
	if len(add) > 0 {
		args["addLabelIds"] = add
	}
	if len(remove) > 0 {
		args["removeLabelIds"] = remove
	}
	var got struct {
		ID     string   `json:"messageId"`
		Labels []string `json:"labelIds"`
	}
	if err := callTool(ctx, toolUpdateLabels, args, &got); err != nil {
		return LabelsUpdated{}, err
	}
	if got.ID != m.ID {
		return LabelsUpdated{}, kit.ErrUpstreamBody
	}
	out := LabelsUpdated{ID: m.ID, ThreadID: m.ThreadID}
	out.Labels = validLabels(got.Labels, &out.Truncated)
	return out, nil
}

// trashByTool moves message m into or out of the trash. The tools answer nothing, so the labels afterwards are unknown.
func trashByTool(ctx kit.Ctx, m Message, tool string) (LabelsUpdated, error) {
	if err := callTool(ctx, tool, map[string]any{"messageId": m.ID}, nil); err != nil {
		return LabelsUpdated{}, err
	}
	out := LabelsUpdated{ID: m.ID, ThreadID: m.ThreadID, Labels: []string{}}
	out.Truncated.CutUnknown("labels")
	return out, nil
}
