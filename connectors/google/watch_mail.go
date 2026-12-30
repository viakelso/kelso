package google

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"reflect"
	"slices"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kinds share these rules (kit.WatchKind): Normalize reads one raw page as the broker's poll returned it,
// never calls the service, skips what it can't parse and refuses a page that isn't the expected answer at all.

// Item types: the read ops' identities (pkg/manifest.ItemIdentity), "<connector>.<noun>".
const (
	ItemMailMessage   = "google.mail.message"
	ItemCalendarEvent = "google.calendar.event"
)

// Event types (api/schemas/latency-classes.json).
const (
	EventMailReceived      = "mail.received"
	EventMailSent          = "mail.sent"
	EventCalendarCreated   = "calendar.event.created"
	EventCalendarUpdated   = "calendar.event.updated"
	EventCalendarCancelled = "calendar.event.cancelled"
)

// errPage is a page that is not the answer the kind's poll expects. It names no content.
var errPage = errors.New("google: watch page is not the expected answer")

// maxWatchPage bounds a page Normalize parses (pkg/watchwire caps pages lower; this guards direct callers).
const maxWatchPage = 8 << 20

// pageBody checks a raw page's status and size: a 304 or 204 carries no changes (nil body, no error).
func pageBody(page kit.RawPage) ([]byte, error) {
	switch {
	case page.Status == 304 || page.Status == 204:
		return nil, nil
	case page.Status != 0 && (page.Status < 200 || page.Status > 299):
		return nil, errPage
	case len(page.Body) > maxWatchPage:
		return nil, errPage
	}
	return bytes.TrimSpace(page.Body), nil
}

// MailReceived is the watch kind google.mail.message.received: messages added to the mailbox with a label (INBOX
// by default), from users.history.list with the history id as a token cursor. A watch of SENT reports the owner's
// own sent mail as mail.sent (an app sees which threads the owner answered); every other label reports received
// mail as mail.received. Events carry ids and labels only, under the same data rules for every label: the app reads
// the message with google.message.get, where label-scoped rules and the content pipeline apply.
var MailReceived kit.WatchKind = mailReceived{}

type mailReceived struct{}

// MailWatchArgs are the kind's arguments.
type MailWatchArgs struct {
	Label string `json:"label,omitempty" doc:"Label id whose new mail to watch (default INBOX). SENT watches the owner's sent mail (mail.sent); DRAFT is refused." jsonschema:"maxLength=100,pattern=^[A-Za-z0-9_-]+$"`
}

// argsSchema generates a watch kind's argument schema from its Go type (kit.Schema). The types are fixed, so it
// can't fail at run time; a test checks every kind's schema.
func argsSchema(t reflect.Type) json.RawMessage {
	s, err := kit.Schema(t)
	if err != nil {
		return nil
	}
	return s
}

func (mailReceived) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: "google.mail.message.received", Op: "google.history.list@1", Item: ItemMailMessage,
		Args: argsSchema(reflect.TypeFor[MailWatchArgs]()), Events: []string{EventMailReceived, EventMailSent}}
}

// Canonicalize fills the default label and canonicalises system label ids to upper case. DRAFT is refused: drafts
// are unsent and change until sent, so they are not new mail.
func (mailReceived) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	label := "INBOX"
	for k, v := range args {
		if k != "label" {
			return nil, invalidInput("args: unknown argument; the only one is label")
		}
		s, ok := v.(string)
		if !ok || !validLabelID(s) {
			return nil, invalidInput("args.label: not a label id")
		}
		label = canonicalLabel(s)
	}
	if label == "DRAFT" {
		return nil, invalidInput("args.label: DRAFT holds unsent drafts, not new mail")
	}
	return map[string]any{"label": label}, nil
}

// Normalize turns a users.history.list page into events, one per message added, in history order. The source's
// label (page.Args, INBOX when absent) picks the type: a SENT watch gives mail.sent for every message, any other
// label mail.received, leaving out the owner's own sent mail that isn't also in the inbox. Drafts are left out of
// both. The item is the history record
// with that one message (google.history.list's item shape); its version is the record's history id. Time stays
// zero: history records carry no time, so the gateway's seen time is the best there is.
func (mailReceived) Normalize(_ kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	body, err := pageBody(page)
	if err != nil || body == nil {
		return nil, err
	}
	sent := false
	if v, ok := page.Args["label"]; ok {
		l, ok := v.(string)
		if !ok || !validLabelID(l) {
			return nil, errPage
		}
		sent = canonicalLabel(l) == "SENT"
	}
	typ := EventMailReceived
	if sent {
		typ = EventMailSent
	}
	var raw gmailHistory
	if json.Unmarshal(body, &raw) != nil {
		return nil, errPage
	}
	events := []kit.Event{}
	for _, r := range raw.History {
		changes := []string(nil)
		if len(r.LabelsAdded) > 0 || len(r.LabelsRemoved) > 0 {
			changes = []string{"labels"} // another change in the same record: kept, not mapped
		}
		one := gmailHistory{History: append(raw.History[:0:0], r)}
		usable := 0
		for _, rec := range one.records(math.MaxInt, &kit.PageState{}) { // every message added is an event; the page's size bounds them
			usable += len(rec.Messages)
			for _, m := range rec.Messages {
				own := slices.Contains(m.Labels, "SENT") && !slices.Contains(m.Labels, "INBOX")
				if slices.Contains(m.Labels, "DRAFT") || sent && !slices.Contains(m.Labels, "SENT") || !sent && own {
					continue
				}
				item, err := json.Marshal(HistoryRecord{HistoryID: rec.HistoryID, Messages: []MessageRef{m}})
				if err != nil {
					return nil, err
				}
				events = append(events, kit.Event{
					Type:    typ,
					Subject: kit.Subject{Type: ItemMailMessage, ID: m.ID},
					Version: rec.HistoryID,
					Item:    item,
					Changes: changes,
				})
			}
		}
		if usable < len(r.MessagesAdded) {
			events = append(events, kit.UnusableItem()) // a record or a message without a usable id
		}
	}
	return events, nil
}
