package mail

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime/quotedprintable"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/emersion/go-imap/v2"
	"github.com/emersion/go-imap/v2/imapclient"

	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
)

// errTooLarge is a result above the response limit: the session is closed (the rest of the literal is unread).
var errTooLarge = fail(grant.RefusalResponseTooLarge, false, "result above the response limit")

// statusOf turns a tagged NO or BAD into the verb's result; any other error stays an error (the session failed).
func statusOf(err error) (mailwire.Result, bool) {
	var ie *imap.Error
	if !errors.As(err, &ie) {
		return mailwire.Result{}, false
	}
	r := mailwire.Result{Status: mailwire.StatusNo, Code: atom(string(ie.Code))}
	if ie.Type == imap.StatusResponseTypeBad {
		r.Status = mailwire.StatusBad
	}
	return r, true
}

// atom keeps a response code only when it is an IMAP atom of a sane length: the code is the only part of the
// server's answer the gateway sees, never its text.
func atom(s string) string {
	if s == "" || len(s) > 64 {
		return ""
	}
	for i := range len(s) {
		c := s[i]
		if (c < 'A' || c > 'Z') && (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' && c != '.' {
			return ""
		}
	}
	return strings.ToUpper(s)
}

// runVerb runs one IMAP verb on an authenticated session. sent reports whether a command that changes the mailbox
// may have reached the server (for an unknown outcome). A tagged NO or BAD is a result, not an error; an error means
// the session failed and is closed. limit is the connection's folder limit, which also filters a listing. intake,
// when not nil, is an intake connection's setting that withholds unverified mail (gateIntake). draftsOnly limits
// imap.expunge to messages flagged \Draft (a grant without the destructive effect, as a draft update or send).
func runVerb(c *client, verb string, a mailwire.Args, body []byte, maxb int64, limit mailwire.Limit, intake *intakeGate, draftsOnly bool) (res mailwire.Result, sent bool, err error) {
	defer func() {
		if v := recover(); v != nil { // a library panic on a hostile answer fails the call, never the broker
			res, err = mailwire.Result{}, fmt.Errorf("mail: verb panicked (%T)", v)
		}
	}()
	budget := maxb
	if intake != nil && len(a.UIDs) > 0 {
		// A verb that names messages runs only when every one passes the intake check; one the check holds is
		// refused held (withheld_by_filter to the caller), before anything is read or changed. fetch_meta, the
		// batch read behind a list, runs on the messages that pass and leaves the rest out, as it leaves out a
		// message gone (32 Reads and writes): a list skips a held message rather than failing whole.
		keep, held, stale, err := gateIntake(c, a.Folder, true, a.UIDValidity, a.UIDs, *intake, maxb)
		switch {
		case err != nil:
			if r, ok := statusOf(err); ok {
				return r, false, nil
			}
			return mailwire.Result{}, false, err
		case stale != nil:
			return *stale, false, nil
		case verb == mailwire.VerbFetchMeta && len(keep) > 0:
			a.UIDs = keep
		case len(keep) != len(a.UIDs):
			return heldOrGone(held), false, nil
		}
	}
	defer func() {
		// Searches and polls name only messages that pass the check (the folder is still selected).
		if err != nil || intake == nil || len(res.UIDs) == 0 || (verb != mailwire.VerbSearch && verb != mailwire.VerbChanges) {
			return
		}
		if res.Code == mailwire.CodeUIDValidity || res.Mailbox == nil {
			return
		}
		keep, gerr := gateNewest(c, res.Mailbox.Name, res.Mailbox.UIDValidity, res.UIDs, int(a.Limit), *intake, maxb)
		if gerr != nil {
			if r, ok := statusOf(gerr); ok {
				res = r
				return
			}
			res, err = mailwire.Result{}, gerr
			return
		}
		res.UIDs = keep
	}()
	switch verb {
	case mailwire.VerbList:
		res, err = list(c, limit)
	case mailwire.VerbStatus:
		res, err = status(c, a.Folder)
	case mailwire.VerbSearch:
		sa := a
		if intake != nil {
			sa.Limit = 0 // the limit applies to the messages that pass the check (gateNewest), not before it
		}
		res, err = search(c, sa)
	case mailwire.VerbChanges:
		res, err = changes(c, a)
	case mailwire.VerbFetchMeta:
		res, err = fetchMeta(c, a, &budget)
	case mailwire.VerbFetchText:
		res, err = fetchText(c, a, &budget)
	case mailwire.VerbFetchRaw:
		res, err = fetchRaw(c, a, &budget)
	case mailwire.VerbFetchPart:
		res, err = fetchPart(c, a, &budget)
	case mailwire.VerbStoreFlags:
		res, sent, err = storeFlags(c, a)
	case mailwire.VerbMove:
		res, sent, err = move(c, a)
	case mailwire.VerbAppend:
		res, sent, err = appendMsg(c, a, body)
	case mailwire.VerbExpunge:
		res, sent, err = expunge(c, a, draftsOnly)
	default:
		return mailwire.Result{}, false, fail(grant.RefusalRequestMismatch, false, "not an IMAP verb")
	}
	if err != nil {
		if r, ok := statusOf(err); ok {
			return r, sent, nil
		}
		return mailwire.Result{}, sent, err
	}
	if res.Status == "" {
		res.Status = mailwire.StatusOK
	}
	return res, sent, nil
}

// open selects a folder: EXAMINE (read-only) for reads, SELECT for writes. With want != 0 the folder must still
// have that UIDVALIDITY; otherwise the UIDs name other messages and the verb does nothing (CodeUIDValidity).
func open(c *client, folder string, write bool, want uint32) (*imap.SelectData, *mailwire.Result, error) {
	sd, err := c.Select(folder, &imap.SelectOptions{ReadOnly: !write}).Wait()
	if err != nil {
		return nil, nil, err
	}
	if want != 0 && sd.UIDValidity != want {
		return sd, &mailwire.Result{Status: mailwire.StatusOK, Code: mailwire.CodeUIDValidity, Mailbox: mailboxOf(folder, sd)}, nil
	}
	return sd, nil, nil
}

func mailboxOf(folder string, sd *imap.SelectData) *mailwire.Mailbox {
	return &mailwire.Mailbox{Name: folder, UIDValidity: sd.UIDValidity, UIDNext: uint32(sd.UIDNext), Messages: sd.NumMessages}
}

func uidSet(uids []uint32) imap.UIDSet {
	var s imap.UIDSet
	for _, u := range uids {
		s.AddNum(imap.UID(u))
	}
	return s
}

func list(c *client, limit mailwire.Limit) (mailwire.Result, error) {
	caps := c.Caps()
	opts := &imap.ListOptions{}
	if caps.Has(imap.CapSpecialUse) {
		opts.ReturnSpecialUse = true
	}
	if caps.Has(imap.CapListStatus) {
		opts.ReturnStatus = &imap.StatusOptions{NumMessages: true, UIDNext: true, UIDValidity: true, NumUnseen: true}
	}
	ls, err := c.List("", "*", opts).Collect()
	if err != nil {
		return mailwire.Result{}, err
	}
	var out []mailwire.Folder
	for _, l := range ls {
		if l == nil || mailwire.CheckFolder(l.Mailbox) != nil || !limit.Allows(l.Mailbox) {
			continue // outside the folder limit, or a name no verb could open
		}
		f := mailwire.Folder{Name: l.Mailbox}
		if l.Delim != 0 {
			f.Delim = string(l.Delim)
		}
		for _, at := range l.Attrs {
			f.Attrs = append(f.Attrs, string(at))
		}
		if st := l.Status; st != nil {
			f.Status = statusData(l.Mailbox, st)
		}
		out = append(out, f)
	}
	slices.SortFunc(out, func(a, b mailwire.Folder) int { return strings.Compare(a.Name, b.Name) })
	return mailwire.Result{Folders: out}, nil
}

func statusData(name string, st *imap.StatusData) *mailwire.Mailbox {
	m := &mailwire.Mailbox{Name: name, UIDValidity: st.UIDValidity, UIDNext: uint32(st.UIDNext)}
	if st.NumMessages != nil {
		m.Messages = *st.NumMessages
	}
	if st.NumUnseen != nil {
		m.Unseen = *st.NumUnseen
	}
	return m
}

func status(c *client, folder string) (mailwire.Result, error) {
	st, err := c.Status(folder, &imap.StatusOptions{NumMessages: true, UIDNext: true, UIDValidity: true, NumUnseen: true}).Wait()
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: statusData(folder, st)}
	caps := c.Caps()
	if caps.Has(imap.CapUIDPlus) {
		res.Caps = append(res.Caps, mailwire.CapUIDPlus)
	}
	if caps.Has(imap.CapMove) {
		res.Caps = append(res.Caps, mailwire.CapMove)
	}
	return res, nil
}

// criteria builds the library's search criteria from a validated tree.
func criteria(t mailwire.Criteria) imap.SearchCriteria {
	var sc imap.SearchCriteria
	day := func(s string) time.Time {
		d, _ := time.Parse(time.DateOnly, s) // validated
		return d
	}
	switch {
	case t.All != nil:
		for _, k := range t.All {
			kc := criteria(k)
			sc.And(&kc)
		}
	case t.Any != nil:
		left := criteria(t.Any[0])
		var right imap.SearchCriteria
		if len(t.Any) == 2 {
			right = criteria(t.Any[1])
		} else {
			right = criteria(mailwire.Criteria{Any: t.Any[1:]})
		}
		sc.Or = [][2]imap.SearchCriteria{{left, right}}
	case t.Not != nil:
		sc.Not = []imap.SearchCriteria{criteria(*t.Not)}
	case t.From != "":
		sc.Header = []imap.SearchCriteriaHeaderField{{Key: "From", Value: t.From}}
	case t.To != "":
		sc.Header = []imap.SearchCriteriaHeaderField{{Key: "To", Value: t.To}}
	case t.Cc != "":
		sc.Header = []imap.SearchCriteriaHeaderField{{Key: "Cc", Value: t.Cc}}
	case t.Subject != "":
		sc.Header = []imap.SearchCriteriaHeaderField{{Key: "Subject", Value: t.Subject}}
	case t.Body != "":
		sc.Body = []string{t.Body}
	case t.Text != "":
		sc.Text = []string{t.Text}
	case t.Header != nil:
		sc.Header = []imap.SearchCriteriaHeaderField{{Key: t.Header.Name, Value: t.Header.Value}}
	case t.Since != "":
		sc.Since = day(t.Since)
	case t.Before != "":
		sc.Before = day(t.Before)
	case t.Flag != "":
		sc.Flag = []imap.Flag{imap.Flag(t.Flag)}
	case t.NoFlag != "":
		sc.NotFlag = []imap.Flag{imap.Flag(t.NoFlag)}
	case t.UIDFrom != 0:
		// n:4294967295, the largest UID there can be, not n:*: "*" is the largest UID in use (RFC 3501 6.4.8) and
		// n:m is m:n, so n:* with n past the largest would match the largest message.
		sc.UID = []imap.UIDSet{{imap.UIDRange{Start: imap.UID(t.UIDFrom), Stop: imap.UID(math.MaxUint32)}}}
	case t.MinSize != 0:
		sc.Larger = int64(t.MinSize) - 1
	case t.MaxSize != 0:
		sc.Smaller = int64(t.MaxSize) + 1
	case t.Messages != nil:
		sc.UID = []imap.UIDSet{uidSet(t.Messages)}
	}
	return sc
}

func search(c *client, a mailwire.Args) (mailwire.Result, error) {
	sd, _, err := open(c, a.Folder, false, 0)
	if err != nil {
		return mailwire.Result{}, err
	}
	sc := imap.SearchCriteria{}
	if a.Criteria != nil {
		sc = criteria(*a.Criteria)
	}
	data, err := c.UIDSearch(&sc, nil).Wait()
	if err != nil {
		return mailwire.Result{}, err
	}
	var uids []uint32
	if a.Limit > 0 {
		// Only the newest are taken, whatever the size of the whole answer.
		set, serr := staticSet(data.All)
		uids, err = newest(set, uint64(a.Limit)), serr
	} else {
		uids, err = nums(data.All, c.answer.limit())
	}
	if err != nil {
		return mailwire.Result{}, err
	}
	return mailwire.Result{Mailbox: mailboxOf(a.Folder, sd), UIDs: uids}, nil
}

// changes is a poll: the folder's state, and with SinceUID the UIDs from it on.
func changes(c *client, a mailwire.Args) (mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, nil
		}
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(a.Folder, sd)}
	if sd.UIDNext == 0 && sd.NumMessages > 0 {
		// A server that left UIDNEXT out of its SELECT answer (RFC 9051 requires it): the newest message's UID
		// tells it, or a new watch would start at UID 1 and report the whole folder as new.
		next, err := uidNext(c, sd.NumMessages)
		if err != nil {
			return mailwire.Result{}, err
		}
		res.Mailbox.UIDNext = next
	}
	if a.SinceUID == 0 || sd.NumMessages == 0 {
		return res, nil
	}
	data, err := c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{{imap.UIDRange{Start: imap.UID(a.SinceUID), Stop: 0}}}}, nil).Wait()
	if err != nil {
		return mailwire.Result{}, err
	}
	uids, err := nums(data.All, c.answer.limit())
	if err != nil {
		return mailwire.Result{}, err
	}
	// UID n:* always matches the newest message, even below n (RFC 9051 6.4.4): keep only UIDs from n on.
	res.UIDs = slices.DeleteFunc(uids, func(u uint32) bool { return u < a.SinceUID })
	return res, nil
}

// uidNext is one more than the UID of message n, the newest of the selected folder.
func uidNext(c *client, n uint32) (uint32, error) {
	msgs, err := c.Fetch(imap.SeqSetNum(n), &imap.FetchOptions{UID: true}).Collect()
	if err != nil {
		return 0, err
	}
	var top uint32
	for _, m := range msgs {
		if m != nil && m.SeqNum == n {
			top = max(top, uint32(m.UID))
		}
	}
	if top == 0 || top == ^uint32(0) {
		return 0, errors.New("mail: the server named no UID for its newest message")
	}
	return top + 1, nil
}

// intakeFields are the header fields the intake check reads (mailwire.CheckIntake).
var intakeFields = []string{"Authentication-Results", "ARC-Seal", "ARC-Authentication-Results"}

// intakeGate is an intake connection's check as the transport applies it: the setting, and the owner's releases
// (32 Held mail): a message the owner released passes from then on.
type intakeGate struct {
	in mailwire.Intake
	// released reports whether the owner released a message (folder, UIDVALIDITY, UID); nil: none.
	released func(folder string, uidvalidity, uid uint32) bool
}

func (g intakeGate) passes(header []byte, folder string, uv, uid uint32) bool {
	if mailwire.CheckIntake(header, g.in).Verified {
		return true
	}
	return g.released != nil && g.released(folder, uv, uid)
}

// gateIntake returns the UIDs among uids whose messages pass the intake check, in order, and whether the check
// held any (a message the server answered for that did not pass). With open it opens the folder read-only first (a
// stale UIDVALIDITY answers stale, nothing checked); without it reads the folder the session has selected, whose
// UIDVALIDITY is want. A UID the server doesn't answer for is left out, and is not held.
func gateIntake(c *client, folder string, opened bool, want uint32, uids []uint32, g intakeGate, maxb int64) (keep []uint32, held bool, stale *mailwire.Result, err error) {
	if opened {
		if _, stale, err = open(c, folder, false, want); err != nil || stale != nil {
			return nil, false, stale, err
		}
	}
	budget := maxb
	pass := map[uint32]bool{}
	opts := &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{Specifier: imap.PartSpecifierHeader,
		HeaderFields: intakeFields, Peek: true}}}
	err = fetch(c, uids, opts, func(uid uint32, it imapclient.FetchItemData) error {
		bs, ok := it.(imapclient.FetchItemDataBodySection)
		if !ok || !slices.Contains(uids, uid) {
			return nil
		}
		b, err := readLiteral(bs.Literal, &budget)
		if err != nil {
			return err
		}
		pass[uid] = g.passes(b, folder, want, uid)
		return nil
	})
	if err != nil {
		return nil, false, nil, err
	}
	keep = make([]uint32, 0, len(uids))
	for _, u := range uids {
		p, answered := pass[u]
		switch {
		case p:
			keep = append(keep, u)
		case answered:
			held = true
		}
	}
	return keep, held, nil, nil
}

// heldOrGone is the answer to a verb that names a message the intake check holds (held: refused, the message is
// there but withheld) or one that is not in the folder (not_found).
func heldOrGone(held bool) mailwire.Result {
	if held {
		return mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeHeld}
	}
	return mailwire.Result{Status: mailwire.StatusOK, Code: mailwire.CodeNotFound}
}

// gateNewest keeps the UIDs that pass the intake check, newest first in chunks until limit pass (0: all), and
// returns them ascending. Filtering before the limit keeps a list full and a withheld message's content out of
// reach: a limit applied first would let a search's count say whether a withheld message matched.
func gateNewest(c *client, folder string, uv uint32, uids []uint32, limit int, in intakeGate, maxb int64) ([]uint32, error) {
	const chunk = 64
	var keep []uint32
	for end := len(uids); end > 0 && (limit <= 0 || len(keep) < limit); {
		start := max(0, end-max(chunk, limit))
		got, _, _, err := gateIntake(c, folder, false, uv, uids[start:end], in, maxb)
		if err != nil {
			return nil, err
		}
		keep = append(got, keep...)
		end = start
	}
	if limit > 0 && len(keep) > limit {
		keep = keep[len(keep)-limit:]
	}
	return keep, nil
}

// readLiteral reads a literal within the budget.
func readLiteral(r io.Reader, budget *int64) ([]byte, error) {
	if r == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r, *budget+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > *budget {
		return nil, errTooLarge
	}
	*budget -= int64(len(b))
	return b, nil
}

// fetch runs a UID FETCH and hands every item to f, streaming literals.
func fetch(c *client, uids []uint32, opts *imap.FetchOptions, f func(uid uint32, item imapclient.FetchItemData) error) error {
	opts.UID = true
	c.answer.fresh()
	cmd := c.Fetch(uidSet(uids), opts)
	defer func() { _ = cmd.Close() }()
	for {
		msg := cmd.Next()
		if msg == nil {
			break
		}
		var items []imapclient.FetchItemData
		var uid uint32
		for {
			it := msg.Next()
			if it == nil {
				break
			}
			if u, ok := it.(imapclient.FetchItemDataUID); ok {
				uid = uint32(u.UID)
			}
			// Body sections are read as they come (their literal is valid only until the next item).
			if bs, ok := it.(imapclient.FetchItemDataBodySection); ok {
				if bs.Literal != nil {
					bs.Literal = takenLiteral{LiteralReader: bs.Literal, m: c.answer}
				}
				if err := f(uid, bs); err != nil {
					return err
				}
				continue
			}
			items = append(items, it)
		}
		for _, it := range items {
			if err := f(uid, it); err != nil {
				return err
			}
		}
	}
	return cmd.Close()
}

func flagStrings(fs []imap.Flag) []string {
	out := make([]string, 0, len(fs))
	for _, f := range fs {
		out = append(out, string(f))
	}
	slices.Sort(out)
	return out
}

func addresses(as []imap.Address) []mailwire.Address {
	var out []mailwire.Address
	for _, a := range as {
		if a.IsGroupStart() || a.IsGroupEnd() {
			continue
		}
		out = append(out, mailwire.Address{Name: a.Name, Address: a.Addr()})
	}
	return out
}

func envelope(e *imap.Envelope) *mailwire.Envelope {
	if e == nil {
		return nil
	}
	out := &mailwire.Envelope{Subject: e.Subject, From: addresses(e.From), Sender: addresses(e.Sender),
		ReplyTo: addresses(e.ReplyTo), To: addresses(e.To), Cc: addresses(e.Cc), Bcc: addresses(e.Bcc),
		InReplyTo: e.InReplyTo, MessageID: e.MessageID}
	if !e.Date.IsZero() {
		out.Date = e.Date.UTC().Format(time.RFC3339)
	}
	return out
}

func section(path []int) string {
	parts := make([]string, len(path))
	for i, n := range path {
		parts[i] = strconv.Itoa(n)
	}
	return strings.Join(parts, ".")
}

// structure converts a body structure; section numbers follow RFC 9051 6.4.5 (a message that is not multipart
// has its body as part "1").
func structure(bs imap.BodyStructure, path []int) *mailwire.Part {
	switch p := bs.(type) {
	case *imap.BodyStructureSinglePart:
		if len(path) == 0 {
			path = []int{1}
		}
		out := &mailwire.Part{Section: section(path), Type: p.MediaType(), Params: p.Params, ID: p.ID,
			Description: p.Description, Encoding: strings.ToLower(p.Encoding), Size: p.Size, Filename: p.Filename()}
		if d := p.Disposition(); d != nil {
			out.Disposition = strings.ToLower(d.Value)
		}
		return out
	case *imap.BodyStructureMultiPart:
		out := &mailwire.Part{Section: section(path), Type: p.MediaType()}
		if d := p.Disposition(); d != nil {
			out.Disposition = strings.ToLower(d.Value)
		}
		if p.Extended != nil {
			out.Params = p.Extended.Params
		}
		for i, ch := range p.Children {
			sub := append(slices.Clone(path), i+1)
			if k := structure(ch, sub); k != nil {
				out.Parts = append(out.Parts, *k)
			}
		}
		return out
	}
	return nil
}

func fetchMeta(c *client, a mailwire.Args, budget *int64) (mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, nil
		}
		return mailwire.Result{}, err
	}
	byUID := map[uint32]*mailwire.Message{}
	msgOf := func(uid uint32) *mailwire.Message {
		if m := byUID[uid]; m != nil {
			return m
		}
		m := &mailwire.Message{UID: uid, Flags: []string{}}
		byUID[uid] = m
		return m
	}
	opts := &imap.FetchOptions{Flags: true, InternalDate: true, RFC822Size: true, Envelope: true,
		BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection:   []*imap.FetchItemBodySection{{Specifier: imap.PartSpecifierHeader, Peek: true}}}
	err = fetch(c, a.UIDs, opts, func(uid uint32, it imapclient.FetchItemData) error {
		if uid == 0 || !slices.Contains(a.UIDs, uid) {
			return nil // a message the request didn't name (an unsolicited FETCH)
		}
		m := msgOf(uid)
		switch it := it.(type) {
		case imapclient.FetchItemDataFlags:
			m.Flags = flagStrings(it.Flags)
		case imapclient.FetchItemDataInternalDate:
			m.InternalDate = it.Time.UTC().Format(time.RFC3339)
		case imapclient.FetchItemDataRFC822Size:
			m.Size = it.Size
		case imapclient.FetchItemDataEnvelope:
			m.Envelope = envelope(it.Envelope)
		case imapclient.FetchItemDataBodyStructure:
			m.Structure = structure(it.BodyStructure, nil)
		case imapclient.FetchItemDataBodySection:
			b, err := readLiteral(it.Literal, budget)
			if err != nil {
				return err
			}
			m.Header = b
		}
		return nil
	})
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(a.Folder, sd)}
	for _, u := range a.UIDs {
		if m := byUID[u]; m != nil {
			res.Messages = append(res.Messages, *m)
		}
	}
	return res, nil
}

func partPath(s string) []int {
	if s == "" {
		return nil
	}
	var out []int
	for p := range strings.SplitSeq(s, ".") {
		n, _ := strconv.Atoi(p) // validated
		out = append(out, n)
	}
	return out
}

func fetchText(c *client, a mailwire.Args, budget *int64) (mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, nil
		}
		return mailwire.Result{}, err
	}
	opts := &imap.FetchOptions{}
	for _, s := range a.Sections {
		sec := &imap.FetchItemBodySection{Part: partPath(s.Part), Peek: true}
		if s.Part == "" {
			sec.Specifier = imap.PartSpecifierText
		}
		if s.Max > 0 {
			sec.Partial = &imap.SectionPartial{Offset: 0, Size: int64(s.Max) + 1}
		}
		opts.BodySection = append(opts.BodySection, sec)
	}
	texts := map[string]*mailwire.Text{}
	found := false
	err = fetch(c, a.UIDs, opts, func(uid uint32, it imapclient.FetchItemData) error {
		bs, ok := it.(imapclient.FetchItemDataBodySection)
		if !ok || uid != a.UIDs[0] || bs.Section == nil {
			return nil
		}
		found = true
		key := section(bs.Section.Part)
		i := slices.IndexFunc(a.Sections, func(s mailwire.Section) bool { return s.Part == key })
		if i < 0 {
			return nil
		}
		b, err := readLiteral(bs.Literal, budget)
		if err != nil {
			return err
		}
		t := &mailwire.Text{Part: key, Data: b}
		if mx := a.Sections[i].Max; mx > 0 && uint32(len(b)) > mx { //nolint:gosec // G115: len is bounded by the budget
			t.Data, t.Truncated = b[:mx], true
		}
		texts[key] = t
		return nil
	})
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(a.Folder, sd)}
	if !found {
		res.Code = mailwire.CodeNotFound
	}
	for _, s := range a.Sections {
		if t := texts[s.Part]; t != nil {
			res.Texts = append(res.Texts, *t)
		}
	}
	return res, nil
}

func fetchRaw(c *client, a mailwire.Args, budget *int64) (mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, nil
		}
		return mailwire.Result{}, err
	}
	var raw []byte
	found := false
	opts := &imap.FetchOptions{BodySection: []*imap.FetchItemBodySection{{Peek: true}}}
	err = fetch(c, a.UIDs, opts, func(uid uint32, it imapclient.FetchItemData) error {
		bs, ok := it.(imapclient.FetchItemDataBodySection)
		if !ok || uid != a.UIDs[0] {
			return nil
		}
		b, err := readLiteral(bs.Literal, budget)
		if err != nil {
			return err
		}
		raw, found = b, true
		return nil
	})
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(a.Folder, sd), Raw: raw}
	if !found {
		res.Code = mailwire.CodeNotFound
	}
	return res, nil
}

// findPart returns the single part at a section path.
func findPart(bs imap.BodyStructure, path []int) *imap.BodyStructureSinglePart {
	var out *imap.BodyStructureSinglePart
	bs.Walk(func(p []int, part imap.BodyStructure) bool {
		if sp, ok := part.(*imap.BodyStructureSinglePart); ok && slices.Equal(p, path) {
			out = sp
		}
		return true
	})
	return out
}

// decode removes a part's transfer encoding.
func decode(encoding string, b []byte) ([]byte, error) {
	switch strings.ToLower(encoding) {
	case "base64":
		clean := bytes.Map(func(r rune) rune {
			if r == '\r' || r == '\n' || r == ' ' || r == '\t' {
				return -1
			}
			return r
		}, b)
		out := make([]byte, base64.StdEncoding.DecodedLen(len(clean)))
		n, err := base64.StdEncoding.Decode(out, clean)
		if err != nil {
			return nil, err
		}
		return out[:n], nil
	case "quoted-printable":
		return io.ReadAll(quotedprintable.NewReader(bytes.NewReader(b)))
	}
	return b, nil
}

func fetchPart(c *client, a mailwire.Args, budget *int64) (mailwire.Result, error) {
	sd, stale, err := open(c, a.Folder, false, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, nil
		}
		return mailwire.Result{}, err
	}
	path := partPath(a.Part)
	var bstruct imap.BodyStructure
	var data []byte
	found := false
	opts := &imap.FetchOptions{BodyStructure: &imap.FetchItemBodyStructure{Extended: true},
		BodySection: []*imap.FetchItemBodySection{{Part: path, Peek: true}}}
	err = fetch(c, a.UIDs, opts, func(uid uint32, it imapclient.FetchItemData) error {
		if uid != a.UIDs[0] {
			return nil
		}
		switch it := it.(type) {
		case imapclient.FetchItemDataBodyStructure:
			bstruct = it.BodyStructure
		case imapclient.FetchItemDataBodySection:
			b, err := readLiteral(it.Literal, budget)
			if err != nil {
				return err
			}
			data, found = b, true
		}
		return nil
	})
	if err != nil {
		return mailwire.Result{}, err
	}
	res := mailwire.Result{Mailbox: mailboxOf(a.Folder, sd)}
	var part *imap.BodyStructureSinglePart
	if bstruct != nil {
		part = findPart(bstruct, path)
	}
	if !found || part == nil {
		res.Code = mailwire.CodeNotFound
		return res, nil
	}
	out, err := decode(part.Encoding, data)
	if err != nil {
		res.Status, res.Code = mailwire.StatusNo, "encoding"
		return res, nil
	}
	res.Data = out
	return res, nil
}

func flags(fs []string) []imap.Flag {
	out := make([]imap.Flag, len(fs))
	for i, f := range fs {
		out[i] = imap.Flag(f)
	}
	return out
}

func storeFlags(c *client, a mailwire.Args) (mailwire.Result, bool, error) {
	_, stale, err := open(c, a.Folder, true, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, false, nil
		}
		return mailwire.Result{}, false, err
	}
	final := map[uint32][]string{}
	run := func(op imap.StoreFlagsOp, fs []string) error {
		if len(fs) == 0 {
			return nil
		}
		msgs, err := c.Store(uidSet(a.UIDs), &imap.StoreFlags{Op: op, Flags: flags(fs)}, nil).Collect()
		if err != nil {
			return err
		}
		for _, m := range msgs {
			if m != nil && slices.Contains(a.UIDs, uint32(m.UID)) {
				final[uint32(m.UID)] = flagStrings(m.Flags)
			}
		}
		return nil
	}
	if err := run(imap.StoreFlagsAdd, a.Add); err != nil {
		return mailwire.Result{}, true, err
	}
	if err := run(imap.StoreFlagsDel, a.Remove); err != nil {
		return mailwire.Result{}, true, err
	}
	var res mailwire.Result
	for _, u := range a.UIDs {
		if f, ok := final[u]; ok {
			res.Flags = append(res.Flags, mailwire.FlagChange{UID: u, Flags: f})
		}
	}
	if len(res.Flags) == 0 {
		res.Code = mailwire.CodeNotFound
	}
	return res, true, nil
}

// move moves the named UIDs: UID MOVE where the server has MOVE; else UID COPY, then UID STORE +FLAGS.SILENT
// (\Deleted) and UID EXPUNGE of exactly those UIDs, each step only after the one before succeeded. A server without
// MOVE and without UIDPLUS gets nothing (unsupported): a plain EXPUNGE would also remove messages the user marked
// \Deleted elsewhere.
func move(c *client, a mailwire.Args) (mailwire.Result, bool, error) {
	caps := c.Caps()
	hasMove, hasUIDPlus := caps.Has(imap.CapMove), caps.Has(imap.CapUIDPlus)
	if !hasMove && !hasUIDPlus {
		return mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeUnsupported, Missing: "UIDPLUS"}, false, nil
	}
	_, stale, err := open(c, a.Folder, true, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, false, nil
		}
		return mailwire.Result{}, false, err
	}
	set := uidSet(a.UIDs)
	if hasMove {
		md, err := c.Move(set, a.To).Wait()
		if err != nil {
			return mailwire.Result{}, true, err
		}
		return mailwire.Result{Moved: pairs(md.SourceUIDs, md.DestUIDs, len(a.UIDs)), Appended: dest(md.UIDValidity), Expunged: a.UIDs}, true, nil
	}
	cd, err := c.Copy(set, a.To).Wait()
	if err != nil {
		return mailwire.Result{}, true, err
	}
	if err := c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		return mailwire.Result{}, true, err
	}
	if _, err := c.UIDExpunge(set).Collect(); err != nil {
		return mailwire.Result{}, true, err
	}
	return mailwire.Result{Moved: pairs(cd.SourceUIDs, cd.DestUIDs, len(a.UIDs)), Appended: dest(cd.UIDValidity), Expunged: a.UIDs}, true, nil
}

// dest is the target folder's UIDVALIDITY of a COPYUID answer (UID 0: the UIDs are in Moved); nil without one.
func dest(uidValidity uint32) *mailwire.Appended {
	if uidValidity == 0 {
		return nil
	}
	return &mailwire.Appended{UIDValidity: uidValidity}
}

func appendMsg(c *client, a mailwire.Args, body []byte) (mailwire.Result, bool, error) {
	return appendStream(c, a, body, nil, 0)
}

// errStreamCut is a streamed message whose bytes stopped before their end or differed from the grant: the literal
// was not ended, and the session is closed (the server stores nothing).
var errStreamCut = fail(grant.RefusalUploadMismatch, false, "the streamed message was cut")

// appendStream appends head followed by size bytes of rest (nil: none) as one literal. A Read error of rest leaves
// the literal unfinished and fails with errStreamCut: the caller closes the session, so the server stores nothing.
func appendStream(c *client, a mailwire.Args, head []byte, rest io.Reader, size int64) (mailwire.Result, bool, error) {
	total := int64(len(head)) + size
	if lim, ok := c.Caps().AppendLimit(); ok && lim != nil && uint64(total) > uint64(*lim) { //nolint:gosec // total ≥ 0
		return mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeTooLarge}, false, nil
	}
	cmd := c.Append(a.Folder, total, &imap.AppendOptions{Flags: flags(a.Flags)})
	if _, err := cmd.Write(head); err != nil {
		if rest != nil {
			return mailwire.Result{}, false, err // the session failed with the literal unfinished: nothing stored
		}
		_ = cmd.Close()
		return mailwire.Result{}, true, err
	}
	if rest != nil {
		if n, err := io.Copy(cmd, io.LimitReader(rest, size)); err != nil || n != size {
			return mailwire.Result{}, false, errStreamCut // never Close: the literal stays unfinished
		}
		if n, err := rest.Read(make([]byte, 1)); n > 0 || (err != nil && !errors.Is(err, io.EOF)) {
			return mailwire.Result{}, false, errStreamCut
		}
	}
	if err := cmd.Close(); err != nil {
		return mailwire.Result{}, true, err
	}
	ad, err := cmd.Wait()
	if err != nil {
		return mailwire.Result{}, true, err
	}
	res := mailwire.Result{}
	if ad != nil && ad.UID != 0 {
		res.Appended = &mailwire.Appended{UIDValidity: ad.UIDValidity, UID: uint32(ad.UID)}
	}
	return res, true, nil
}

// expunge removes exactly the named UIDs: UID STORE +FLAGS.SILENT (\Deleted), then UID EXPUNGE of those UIDs,
// then a UID SEARCH of them; Expunged lists those the folder no longer holds. A server without UIDPLUS gets nothing
// (unsupported).
func expunge(c *client, a mailwire.Args, draftsOnly bool) (mailwire.Result, bool, error) {
	if !c.Caps().Has(imap.CapUIDPlus) {
		return mailwire.Result{Status: mailwire.StatusNo, Code: mailwire.CodeUnsupported, Missing: "UIDPLUS"}, false, nil
	}
	_, stale, err := open(c, a.Folder, true, a.UIDValidity)
	if err != nil || stale != nil {
		if stale != nil {
			return *stale, false, nil
		}
		return mailwire.Result{}, false, err
	}
	if draftsOnly {
		// A grant without the destructive effect removes drafts only: every UID must exist and carry \Draft,
		// which no verb but imap.append sets.
		drafts := map[uint32]bool{}
		err := fetch(c, a.UIDs, &imap.FetchOptions{Flags: true}, func(uid uint32, it imapclient.FetchItemData) error {
			if fl, ok := it.(imapclient.FetchItemDataFlags); ok && slices.Contains(fl.Flags, imap.FlagDraft) {
				drafts[uid] = true
			}
			return nil
		})
		if err != nil {
			return mailwire.Result{}, false, err
		}
		for _, u := range a.UIDs {
			if !drafts[u] {
				return mailwire.Result{}, false, fail(grant.RefusalRouteMismatch, false, "a non-destructive expunge names a message that is not a draft")
			}
		}
	}
	set := uidSet(a.UIDs)
	if err := c.Store(set, &imap.StoreFlags{Op: imap.StoreFlagsAdd, Silent: true, Flags: []imap.Flag{imap.FlagDeleted}}, nil).Close(); err != nil {
		return mailwire.Result{}, true, err
	}
	if _, err := c.UIDExpunge(set).Collect(); err != nil {
		return mailwire.Result{}, true, err
	}
	gone, err := stillGone(c, a.UIDs)
	if err != nil {
		return mailwire.Result{}, true, err
	}
	return mailwire.Result{Expunged: gone}, true, nil
}

// stillGone checks the selected folder again after UID EXPUNGE and returns the UIDs of uids it no longer holds. A
// server may answer UID EXPUNGE OK and keep a message: Gmail keeps a draft whose message is also a sent one (the
// same Message-ID), flagged \Deleted in the drafts folder. Expunged then lists only what is really gone, so the op
// can say what stayed (32 Drafts and draft send).
func stillGone(c *client, uids []uint32) ([]uint32, error) {
	data, err := c.UIDSearch(&imap.SearchCriteria{UID: []imap.UIDSet{uidSet(uids)}}, nil).Wait()
	if err != nil {
		return nil, err
	}
	left, err := staticSet(data.All)
	if err != nil {
		return nil, err
	}
	var gone []uint32
	for _, u := range uids {
		if !left.Contains(imap.UID(u)) {
			gone = append(gone, u)
		}
	}
	return gone, nil
}
