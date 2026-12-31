package mail

// Held mail (32 Held mail): the owner's view of an intake connection's mail. The owner verbs run only on an intake
// connection that withholds mail (unverified hold or drop), under the reserved op mailwire.OwnerOp, which no
// manifest declares: the gateway signs them for the workspace owner's admin view after a passkey step-up, never for
// an agent or an app.
//
//   - intake.held lists the folder's newest messages (args.limit) with what the forwarder check says of each (the
//     reason it holds one, "" for one that passes) and the owner's decision; with one UID it returns that message
//     whole (Result.Raw) for the owner to read, a passing one included: mail that passes the check but that a
//     never-pass lock withholds from agents (a sign-in code) is read there too.
//   - intake.release records that the owner lets held messages through: reads, searches and the watch pass them
//     from then on (a watch that already went past their UID doesn't report them).
//   - intake.drop records that the owner dismisses held messages: they stay withheld and leave the list.
//
// Both decisions are broker-local state (the store's meta, by connection, folder, UIDVALIDITY and UID): nothing on
// the mail server changes, so the connection's read access is enough. Only a message the check holds takes one.

import (
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// decisionKey is the store meta key of the owner's decision on one message.
func decisionKey(con, folder string, uv, uid uint32) string {
	if strings.EqualFold(folder, "INBOX") { // RFC 3501: INBOX is case-insensitive, every other name is not
		folder = "INBOX"
	}
	return "mail.intake\x00" + con + "\x00" + folder + "\x00" + strconv.FormatUint(uint64(uv), 10) + "\x00" +
		strconv.FormatUint(uint64(uid), 10)
}

// decision reads the owner's decision on a message ("" for none, or when the transport keeps none).
func (t *Transport) decision(con, folder string, uv, uid uint32) string {
	if t.c.Store == nil {
		return ""
	}
	var out string
	_ = t.c.Store.View(func(tx *store.Tx) error {
		out = string(tx.Meta(decisionKey(con, folder, uv, uid)))
		return nil
	})
	return out
}

// intakeOf is the intake check of a connection that withholds mail, nil for any other.
func (t *Transport) intakeOf(rec brokerlocal.ConnectionRecord) *intakeGate {
	in, ok := mailwire.ParseIntake(rec.Config)
	if !ok || !in.Withholds() {
		return nil
	}
	con := rec.ID
	return &intakeGate{in: in, released: func(folder string, uv, uid uint32) bool {
		return t.decision(con, folder, uv, uid) == mailwire.DecisionReleased
	}}
}

// heldChunk is how many messages one fetch of a held list reads (a protocol bound, as gateNewest's).
const heldChunk = 64

// ownerVerb runs an owner verb on an authenticated session (see the comment at the top of this file).
func (t *Transport) ownerVerb(c *client, call verify.MailCall, g *intakeGate) (mailwire.Result, error) {
	if g == nil {
		return mailwire.Result{}, fail(grant.RefusalRouteMismatch, false, "not an intake connection that withholds mail")
	}
	a := call.Args
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil {
		if r, ok := statusOf(err); ok {
			return r, nil
		}
		return mailwire.Result{}, err
	}
	if stale != nil {
		return *stale, nil
	}
	budget := call.MaxResponseBytes
	switch call.Verb {
	case mailwire.VerbHeld:
		if len(a.UIDs) == 1 {
			return t.heldOne(c, call, g, sd, &budget)
		}
		return t.heldList(c, call, g, sd, &budget)
	case mailwire.VerbRelease, mailwire.VerbDrop:
		return t.decide(c, call, g, sd, &budget)
	}
	return mailwire.Result{}, fail(grant.RefusalRequestMismatch, false, "not an owner verb")
}

// heldItems reads what the view shows of uids: the envelope, date, size, the check's reason and the decision.
func (t *Transport) heldItems(c *client, call verify.MailCall, g *intakeGate, uv uint32, uids []uint32,
	budget *int64) ([]mailwire.Held, error) {
	byUID := map[uint32]*mailwire.Held{}
	opts := &imap.FetchOptions{InternalDate: true, RFC822Size: true, Envelope: true,
		BodySection: []*imap.FetchItemBodySection{{Specifier: imap.PartSpecifierHeader, HeaderFields: intakeFields, Peek: true}}}
	err := fetch(c, uids, opts, func(uid uint32, it imapclient.FetchItemData) error {
		if !slices.Contains(uids, uid) {
			return nil
		}
		h := byUID[uid]
		if h == nil {
			h = &mailwire.Held{UID: uid}
			byUID[uid] = h
		}
		switch it := it.(type) {
		case imapclient.FetchItemDataInternalDate:
			h.InternalDate = it.Time.UTC().Format(time.RFC3339)
		case imapclient.FetchItemDataRFC822Size:
			h.Size = it.Size
		case imapclient.FetchItemDataEnvelope:
			h.Envelope = envelope(it.Envelope)
		case imapclient.FetchItemDataBodySection:
			b, err := readLiteral(it.Literal, budget)
			if err != nil {
				return err
			}
			h.Reason = mailwire.CheckIntake(b, g.in).Reason
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	out := make([]mailwire.Held, 0, len(uids))
	for _, u := range uids {
		if h := byUID[u]; h != nil {
			h.Decision = t.decision(call.Record.ID, call.Args.Folder, uv, u)
			out = append(out, *h)
		}
	}
	return out, nil
}

// heldList lists the folder's newest messages (args.limit, at least 1) for the view, oldest first; dropped ones
// are left out.
func (t *Transport) heldList(c *client, call verify.MailCall, g *intakeGate, sd *imap.SelectData,
	budget *int64) (mailwire.Result, error) {
	limit := int(max(call.Args.Limit, 1))
	data, err := c.UIDSearch(&imap.SearchCriteria{}, nil).Wait()
	if err != nil {
		return mailwire.Result{}, err
	}
	all, err := nums(data.All, c.answer.limit())
	if err != nil {
		return mailwire.Result{}, err
	}
	var out []mailwire.Held
	for end := len(all); end > 0 && len(out) < limit; {
		start := max(0, end-max(heldChunk, limit))
		items, err := t.heldItems(c, call, g, sd.UIDValidity, all[start:end], budget)
		if err != nil {
			return mailwire.Result{}, err
		}
		items = slices.DeleteFunc(items, func(h mailwire.Held) bool { return h.Decision == mailwire.DecisionDropped })
		out = append(items, out...)
		end = start
	}
	if len(out) > limit {
		out = out[len(out)-limit:]
	}
	return mailwire.Result{Mailbox: mailboxOf(call.Args.Folder, sd), Held: out}, nil
}

// heldOne returns one message whole, with what the view shows of it.
func (t *Transport) heldOne(c *client, call verify.MailCall, g *intakeGate, sd *imap.SelectData,
	budget *int64) (mailwire.Result, error) {
	items, err := t.heldItems(c, call, g, sd.UIDValidity, call.Args.UIDs, budget)
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(call.Args.Folder, sd)}
	if len(items) != 1 {
		res.Code = mailwire.CodeNotFound
		return res, nil
	}
	raw, err := fetchRaw(c, call.Args, budget)
	if err != nil {
		return mailwire.Result{}, err
	}
	res.Raw, res.Code, res.Held = raw.Raw, raw.Code, items
	return res, nil
}

// decide records the owner's decision on held messages: each must be there and held by the check.
func (t *Transport) decide(c *client, call verify.MailCall, g *intakeGate, sd *imap.SelectData,
	budget *int64) (mailwire.Result, error) {
	if t.c.Store == nil {
		return mailwire.Result{}, fail(grant.RefusalUpstreamError, false, "no store for decisions")
	}
	items, err := t.heldItems(c, call, g, sd.UIDValidity, call.Args.UIDs, budget)
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(call.Args.Folder, sd)}
	if len(items) != len(call.Args.UIDs) {
		res.Code = mailwire.CodeNotFound
		return res, nil
	}
	for _, h := range items {
		if h.Reason == "" {
			res.Status, res.Code = mailwire.StatusNo, "not_held"
			return res, nil
		}
	}
	decision := mailwire.DecisionReleased
	if call.Verb == mailwire.VerbDrop {
		decision = mailwire.DecisionDropped
	}
	uv := sd.UIDValidity
	if err := t.c.Store.Update(func(tx *store.Tx) error {
		for _, u := range call.Args.UIDs {
			if err := tx.PutMeta(decisionKey(call.Record.ID, call.Args.Folder, uv, u), []byte(decision)); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		// After the mailbox was read, unlike everywhere else: no caller is told what was sent for an owner's verb.
		return mailwire.Result{}, fail(grant.RefusalStoreUnavailable, false, "decision not stored")
	}
	res.Decided = slices.Clone(call.Args.UIDs)
	return res, nil
}
