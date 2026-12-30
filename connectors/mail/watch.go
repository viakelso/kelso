package mail

import (
	"encoding/json"
	"errors"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Watch kind (32 Events: new mail): mail.message.received, a folder's new messages, polled by the broker with
// imap.changes (mail.changes.list's verb). The cursor is a token, "<uidvalidity>.<next uid>": a new source starts
// from the folder's UIDNEXT (no history), and a rebuilt folder (another UIDVALIDITY) answers expired, so the source
// starts again with a gap. Events carry the message ref only; content comes through mail.message.get and the
// pipeline, as for Google. A watch of the folder the connection's sent_folder setting names reports mail.sent;
// every other folder mail.received. On an intake connection the broker leaves withheld mail out of the poll, so it
// never becomes an event.
//
// The kind polls every 30 s by default; the broker holds an IMAP IDLE session (RFC 2177) per watched folder, and new
// mail the server reports there makes the poll come at once (32 Events). The poll is still what reads the folder.

// KindMessageReceived is the watch kind's name; ItemMessage its item type.
const (
	KindMessageReceived = "mail.message.received"
	ItemMessage         = "mail.message"
	EventReceived       = "mail.received"
	EventSent           = "mail.sent"
)

// errPage is returned by Normalize for a page that is not a successful poll page.
var errPage = errors.New("mail: a watch page is not a poll page")

// Watches returns the connector's watch kinds.
func Watches() []kit.WatchKind { return []kit.WatchKind{receivedWatch{}} }

var watchArgsSchema = json.RawMessage(`{"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",` +
	`"properties":{"folder":{"type":"string","minLength":1,"maxLength":1024,` +
	`"description":"The folder to watch, such as INBOX; the sent folder (setting sent_folder) reports mail.sent."}},` +
	`"required":["folder"],"additionalProperties":false}`)

type receivedWatch struct{}

func (receivedWatch) Spec() kit.WatchSpec {
	return kit.WatchSpec{Kind: KindMessageReceived, Op: "mail.changes.list@1", Item: ItemMessage,
		Args: append(json.RawMessage(nil), watchArgsSchema...), Events: []string{EventReceived, EventSent}}
}

// Canonicalize accepts {"folder": name} and returns it with INBOX in upper case.
func (receivedWatch) Canonicalize(_ kit.Ctx, args map[string]any) (map[string]any, error) {
	for k := range args {
		if k != "folder" {
			return nil, invalidInput("unknown watch argument; the only one is folder")
		}
	}
	f, ok := args["folder"].(string)
	if !ok {
		return nil, invalidInput("folder is a folder name")
	}
	f, err := checkFolder("folder", f)
	if err != nil {
		return nil, err
	}
	return map[string]any{"folder": f}, nil
}

// Normalize turns one poll page (a mailwire poll page: the token and the new messages) into events, in UID order.
// An item of another folder than the source's is skipped; one whose ref doesn't match its parts is unusable.
func (receivedWatch) Normalize(ctx kit.Ctx, page kit.RawPage) ([]kit.Event, error) {
	if page.Status != 200 {
		return nil, errPage
	}
	var p kit.MailPollPage
	if json.Unmarshal(page.Body, &p) != nil || p.Items == nil {
		return nil, errPage
	}
	folder, _ := page.Args["folder"].(string)
	if folder == "" {
		return nil, errPage
	}
	typ := EventReceived
	if ctx != nil {
		if s := strings.TrimSpace(ctx.Connection().Config[cfgSent]); s != "" && kit.SameMailFolder(s, folder) {
			typ = EventSent
		}
	}
	events := []kit.Event{}
	for _, it := range p.Items {
		f, v, u, ok := kit.ParseMailRef(it.ID)
		if !kit.SameMailFolder(it.Folder, folder) {
			continue
		}
		if !ok || f != it.Folder || v != it.UIDValidity || u != it.UID {
			events = append(events, kit.UnusableItem())
			continue
		}
		item, err := json.Marshal(ChangedEntry{ID: it.ID, Folder: it.Folder, UIDValidity: it.UIDValidity, UID: it.UID})
		if err != nil {
			return nil, err
		}
		events = append(events, kit.Event{Type: typ, Subject: kit.Subject{Type: ItemMessage, ID: it.ID}, Version: it.ID, Item: item})
	}
	return events, nil
}
