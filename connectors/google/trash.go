package google

import (
	"slices"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Gmail routes of the trash ops (google 1.6.0).
const (
	routeTrash   = "/users/me/messages/{id}/trash"
	routeUntrash = "/users/me/messages/{id}/untrash"
)

// MessageTrashIn names the message to move to or out of the trash.
type MessageTrashIn struct {
	ID string `json:"id" kelso:"summary,target" doc:"Gmail message id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
}

// messageID is the target canonicaliser of a message id: checked, kept as it is.
func messageID(_ kit.Ctx, v string) (string, error) {
	if !validID(v) {
		return "", invalidInput("input.id: not a message id")
	}
	return v, nil
}

// trashPreview is the approver's view of a trash or untrash: the message (sender, subject, labels) read as
// google.message.get itself (kit.ReadOp, a declared read), so it is screened as that op's output, label content
// scope included, as google.message.labels.update's preview is.
func trashPreview(ctx kit.Ctx, in MessageTrashIn, trash bool) (kit.Preview, error) {
	if !validID(in.ID) {
		return kit.Preview{}, invalidInput("input.id: not a message id")
	}
	var m Message
	if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: in.ID, View: kit.View{Fields: kit.FieldsMinimal}}, &m); err != nil {
		return kit.Preview{}, err
	}
	before := validLabels(m.Labels, nil)
	var after []string
	if trash {
		after = labelsAfter(before, []string{"TRASH"}, []string{"INBOX"})
	} else {
		after = labelsAfter(before, nil, []string{"TRASH"})
	}
	var b strings.Builder
	b.WriteString("Message: " + in.ID + "\n")
	if from := previewSender(m.From); from != "" {
		b.WriteString("From: " + from + "\n")
	}
	if m.Subject != "" {
		b.WriteString("Subject: " + oneLine(m.Subject) + "\n")
	}
	if m.Date != "" {
		b.WriteString("Received: " + m.Date + "\n")
	}
	var notes []string
	if trash {
		b.WriteString("Change: move to the trash\n")
		notes = []string{"Moves the message to the trash; google.message.untrash brings it back. Gmail deletes mail in the trash for good after 30 days.",
			"Data rules can be scoped to labels: in the trash the message carries TRASH, and rules for its labels may apply to it differently."}
		if slices.Contains(before, "TRASH") {
			notes = append(notes, "The message is in the trash already.")
		}
	} else {
		b.WriteString("Change: move out of the trash\n")
		notes = []string{"Moves the message out of the trash; rules for its other labels apply to it again. It isn't back in the inbox by that: adding the label INBOX puts it there."}
		if !slices.Contains(before, "TRASH") {
			notes = append(notes, "The message is not in the trash.")
		}
	}
	if m.From.NameShowsOtherAddress {
		notes = append(notes, "The sender's display name shows another mail address than the sender's: likely spoofing.")
	}
	return kit.Preview{Before: strings.Join(before, ", "), After: strings.Join(after, ", "), Text: b.String(), RiskNotes: notes}, nil
}

// screenMessage reads the message a write changes, before the write's own request: google.message.get itself as a
// declared read (kit.ReadOp), whole (FieldsFull and screenChars, as a download's metadata read), which the gateway
// screens for items the content filter withholds whole. A sign-in message under a never-pass lock is refused
// withheld_by_filter, so a write never trashes, restores or relabels a message an agent may not read, whether the
// call was asked or allowed.
func screenMessage(ctx kit.Ctx, id string) (Message, error) {
	var m Message
	if err := kit.ReadOp(ctx, MessageGet.ID, screenIn(ctx, id), &m); err != nil {
		return Message{}, err
	}
	if m.ID != id {
		return Message{}, kit.ErrUpstreamBody
	}
	return m, nil
}

// screenIn is the input of a screening read of message id (a write's, or a download's metadata read): the whole
// message, with the body a read may return, the connection's max_body_chars. The screening that decides the call (a
// sign-in code or link in the body under the never-pass lock) then sees the text a read of the message would; the
// read's default cut (defaultBodyChars) could leave a code past it unseen.
func screenIn(ctx kit.Ctx, id string) MessageGetIn {
	n, err := maxBodyChars(ctx)
	if err != nil {
		n = 0 // the read's own default; the read then refuses the bad setting itself
	}
	return MessageGetIn{ID: id, MaxBodyChars: n, View: kit.View{Fields: kit.FieldsFull}}
}

// trashRun sends the trash or untrash request, the call's whole plan, after the message's screened read.
func trashRun(ctx kit.Ctx, in MessageTrashIn, route, tool string) (LabelsUpdated, error) {
	if !validID(in.ID) {
		return LabelsUpdated{}, invalidInput("input.id: not a message id")
	}
	now, err := screenMessage(ctx, in.ID)
	if err != nil {
		return LabelsUpdated{}, err
	}
	if kit.ByTool(ctx) {
		return trashByTool(ctx, now, tool)
	}
	var m gmailMessage
	if err := do(ctx, ctx.Request("POST", route, kit.Path(in.ID)), &m); err != nil {
		return LabelsUpdated{}, err
	}
	if !validID(m.ID) || (m.ThreadID != "" && !validID(m.ThreadID)) {
		return LabelsUpdated{}, kit.ErrUpstreamBody
	}
	out := LabelsUpdated{ID: m.ID, ThreadID: m.ThreadID}
	out.Labels = validLabels(m.LabelIDs, &out.Truncated)
	return out, nil
}

// MessageTrash moves a message to the trash (users.messages.trash), never deletes it: Gmail keeps it there for 30
// days, and google.message.untrash brings it back. Like google.message.labels.update (which refuses the TRASH
// label), it moves a message under other label-scoped data rules, so it is risk 3; the preview reads the message as
// google.message.get (a declared read). Repeating it gives the same labels.
var MessageTrash = kit.Op[MessageTrashIn, LabelsUpdated]{
	ID: "google.message.trash", Version: 1, Title: "Move mail to the trash",
	Summary: "Move mail message {id} in {connection} to the trash",
	Targets: kit.Targets{"id": messageID},
	Preview: func(ctx kit.Ctx, in MessageTrashIn) (kit.Preview, error) { return trashPreview(ctx, in, true) },
	Run: func(ctx kit.Ctx, in MessageTrashIn) (LabelsUpdated, error) {
		return trashRun(ctx, in, routeTrash, toolTrash)
	},
}

// MessageUntrash moves a message out of the trash (users.messages.untrash), as google.message.trash does the other
// way: risk 3, the preview reads the message as google.message.get.
var MessageUntrash = kit.Op[MessageTrashIn, LabelsUpdated]{
	ID: "google.message.untrash", Version: 1, Title: "Move mail out of the trash",
	Summary: "Move mail message {id} in {connection} out of the trash",
	Targets: kit.Targets{"id": messageID},
	Preview: func(ctx kit.Ctx, in MessageTrashIn) (kit.Preview, error) { return trashPreview(ctx, in, false) },
	Run: func(ctx kit.Ctx, in MessageTrashIn) (LabelsUpdated, error) {
		return trashRun(ctx, in, routeUntrash, toolUntrash)
	},
}
