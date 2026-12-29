package fakes

import (
	"encoding/json"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"viakelso.com/kelso/conformance/testkit/canary"
)

// The Gmail fake's mailbox part: labels and label changes, threads, the mailbox history and the change script
// made visible in the API (23 Events and watches). Scripted changes on env.Gmail.Script:
//
//	Change{Kind: ChangeMessage, Target: "INBOX", ID: "m20new", Data: {"from", "to", "cc", "reply_to", "subject",
//	    "body", "thread_id", "labels", "message_id", "in_reply_to", "references"}}
//	    a message arrives with the target label (and UNREAD) at the change's time, which is its internalDate and Date,
//	    in thread_id's thread when given: a messageAdded history record. It answers the thread's latest message (or
//	    the message whose Message-ID is in_reply_to, whose thread it then joins) as a mail client's reply does:
//	    In-Reply-To that message's Message-ID, References its References (or In-Reply-To) and Message-ID, and
//	    subject "Re: <its subject>" when none is given (threadReply). message_id defaults to "<id@sender's domain>".
//	Change{Kind: ChangeUpdate, ID: "<message id>", Data: {"add": [...], "remove": [...]}}
//	    labels change: a labelsAdded or labelsRemoved record
//	Change{Kind: ChangeDelete, ID: "<message id>"}
//	    the message is deleted: a messagesDeleted record
//
// History ids start at GmailHistoryStart (the profile's historyId before any change) and grow by one per record.
// Script.ExpireSync makes every history id handed out so far too old: history.list answers 404 for it, as Gmail does
// for a startHistoryId it no longer keeps.

// GmailHistoryStart is the mailbox's history id before any scripted change; GmailHistoryKept is the oldest history
// id the fake still answers for (older ones are 404, as Gmail answers for history it no longer keeps).
const (
	GmailHistoryStart = 424242
	GmailHistoryKept  = 424000
)

// Google scopes for mail labels and the calendar.
const (
	ScopeGmailModify      = "https://www.googleapis.com/auth/gmail.modify"
	ScopeCalendarEvents   = "https://www.googleapis.com/auth/calendar.events"
	ScopeCalendarListRead = "https://www.googleapis.com/auth/calendar.calendarlist.readonly"
	// Drive (google manifest 1.7.0, raw requests only). No Drive fake serves them; the scopes may be granted.
	ScopeDriveRead = "https://www.googleapis.com/auth/drive.readonly"
	ScopeDrive     = "https://www.googleapis.com/auth/drive"
)

// GoogleToken is a Google access token with every scope of the google manifest 1.1 (mail read, send and modify,
// calendar events and the calendar list). GmailToken has no modify or calendar scope.
var GoogleToken = canary.GoogleAccess("full")

// GmailUserLabel is the fixture user label.
const GmailUserLabel = "Label_12"

// gmailLabels are the fake mailbox's labels.
var gmailLabels = []map[string]string{
	{"id": "INBOX", "name": "INBOX", "type": "system"}, {"id": "UNREAD", "name": "UNREAD", "type": "system"},
	{"id": "STARRED", "name": "STARRED", "type": "system"}, {"id": "SENT", "name": "SENT", "type": "system"},
	{"id": "TRASH", "name": "TRASH", "type": "system"}, {"id": "CATEGORY_PROMOTIONS", "name": "CATEGORY_PROMOTIONS", "type": "system"},
	{"id": GmailUserLabel, "name": "Receipts", "type": "user"},
}

type gmailHistoryRec struct {
	ID       uint64
	MsgID    string
	ThreadID string
	Labels   []string // the message's labels at the change
	Kind     string   // messagesAdded, labelsAdded, labelsRemoved, messagesDeleted
	Changed  []string // labels added or removed
}

// gmailState is the mutable part of the Gmail fake.
type gmailState struct {
	mu        sync.Mutex
	added     []GmailMessage      // scripted messages, oldest first
	labels    map[string][]string // label overrides by message id
	deleted   map[string]bool
	history   []gmailHistoryRec
	next      uint64 // the last history id handed out
	floor     uint64 // history ids below it are expired
	lastEpoch uint64
	drafts    []*gmailDraftRec // gmail_drafts.go, oldest first
	draftSeq  int
}

func (g *Gmail) st() *gmailState {
	g.once.Do(func() {
		g.state = &gmailState{labels: map[string][]string{}, deleted: map[string]bool{}, next: GmailHistoryStart, floor: GmailHistoryKept,
			drafts: fixtureDrafts()}
	})
	return g.state
}

// Epoch returns the script's sync epoch: it grows with every ExpireSync. Fakes whose service has its own sync
// tokens (Gmail history ids, calendar sync tokens) compare it with the epoch they handed a token out in.
func (s *Script) Epoch() uint64 {
	if s == nil {
		return 1
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.epoch
}

// registerMailbox adds the mailbox routes and scopes; newGmail and the handler call it.
func (g *Gmail) registerMailbox(mux *http.ServeMux) {
	read := gmailReadScopes // gmail.readonly, gmail.modify or full mail access
	mux.HandleFunc("GET /gmail/v1/users/{user}/labels", g.auth(read, g.labelList))
	mux.HandleFunc("POST /gmail/v1/users/{user}/messages/{id}/modify", g.auth([]string{ScopeGmailModify, "https://mail.google.com/"}, g.modify))
	mux.HandleFunc("GET /gmail/v1/users/{user}/threads/{id}", g.auth(read, g.thread))
	mux.HandleFunc("GET /gmail/v1/users/{user}/history", g.auth(read, g.historyList))
}

// apply makes a scripted change visible (Script.Apply).
func (g *Gmail) apply(c Change) {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	str := func(k string) string { v, _ := c.Data[k].(string); return v }
	strs := func(k string) []string {
		var out []string
		if vs, ok := c.Data[k].([]any); ok {
			for _, v := range vs {
				if x, ok := v.(string); ok {
					out = append(out, x)
				}
			}
		}
		if vs, ok := c.Data[k].([]string); ok {
			out = append(out, vs...)
		}
		return out
	}
	switch c.Kind {
	case ChangeMessage, ChangeCreate:
		labels := strs("labels")
		if len(labels) == 0 {
			target := c.Target
			if target == "" {
				target = "INBOX"
			}
			labels = []string{target, "UNREAD"}
		}
		at := c.At // a change applies once its time has come: the message arrives then
		if at.IsZero() {
			at = g.now()
		}
		m := GmailMessage{ID: c.ID, From: str("from"), To: str("to"), Cc: str("cc"), ReplyTo: str("reply_to"),
			Subject: str("subject"), Date: at.UTC().Format(time.RFC1123Z), Received: at.UTC(), Thread: str("thread_id"),
			Labels: labels, Body: str("body"), MessageID: str("message_id"), InReplyTo: str("in_reply_to"),
			References: strs("references")}
		if m.From == "" {
			m.From = "Bob Colleague <bob@example.com>"
		}
		if m.To == "" {
			m.To = GmailAddress
		}
		s.threadReply(&m)
		s.added = append(s.added, m)
		s.record(gmailHistoryRec{MsgID: m.ID, ThreadID: m.ThreadID(), Labels: labels, Kind: "messagesAdded"})
	case ChangeUpdate:
		thread := s.threadOf(c.ID)
		cur := s.labelsOf(c.ID)
		add, remove := strs("add"), strs("remove")
		for _, l := range add {
			if !slices.Contains(cur, l) {
				cur = append(cur, l)
			}
		}
		cur = slices.DeleteFunc(cur, func(l string) bool { return slices.Contains(remove, l) })
		s.labels[c.ID] = cur
		if len(add) > 0 {
			s.record(gmailHistoryRec{MsgID: c.ID, ThreadID: thread, Labels: cur, Kind: "labelsAdded", Changed: add})
		}
		if len(remove) > 0 {
			s.record(gmailHistoryRec{MsgID: c.ID, ThreadID: thread, Labels: cur, Kind: "labelsRemoved", Changed: remove})
		}
	case ChangeDelete:
		thread := s.threadOf(c.ID)
		s.deleted[c.ID] = true
		s.record(gmailHistoryRec{MsgID: c.ID, ThreadID: thread, Kind: "messagesDeleted"})
	}
}

// threadReply makes a scripted message a reply in its thread (caller holds mu): its parent is the message whose
// Message-ID is InReplyTo, or else the latest message of Thread. Fields the script set are kept.
func (s *gmailState) threadReply(m *GmailMessage) {
	var parent GmailMessage
	found := false
	for _, x := range s.allLocked() {
		if m.InReplyTo != "" && x.MessageIDHeader() == m.InReplyTo || m.InReplyTo == "" && m.Thread != "" && x.ThreadID() == m.Thread {
			parent, found = x, true
		}
	}
	if found {
		if m.Thread == "" {
			m.Thread = parent.ThreadID()
		}
		m.InReplyTo = parent.MessageIDHeader()
		if m.Subject == "" {
			m.Subject = parent.Subject
			if len(m.Subject) < 3 || !strings.EqualFold(m.Subject[:3], "re:") {
				m.Subject = "Re: " + m.Subject
			}
		}
	}
	if m.References != nil || m.InReplyTo == "" {
		return
	}
	switch {
	case found && len(parent.References) > 0:
		m.References = append(slices.Clone(parent.References), m.InReplyTo)
	case found && parent.InReplyTo != "":
		m.References = []string{parent.InReplyTo, m.InReplyTo}
	default:
		m.References = []string{m.InReplyTo}
	}
}

// allLocked returns every message, oldest first, with current labels (caller holds mu).
func (s *gmailState) allLocked() []GmailMessage {
	var out []GmailMessage
	for _, f := range GmailFixtures {
		if m, ok := s.messageLocked(f.ID); ok {
			out = append(out, m)
		}
	}
	for _, a := range s.added {
		if m, ok := s.messageLocked(a.ID); ok {
			out = append(out, m)
		}
	}
	return out
}

func (s *gmailState) record(r gmailHistoryRec) {
	s.next++
	r.ID = s.next
	s.history = append(s.history, r)
}

// threadOf returns a message's thread id (caller holds mu).
func (s *gmailState) threadOf(id string) string {
	if m, ok := s.messageLocked(id); ok {
		return m.ThreadID()
	}
	return "t" + id
}

// labelsOf returns a message's current labels (caller holds mu).
func (s *gmailState) labelsOf(id string) []string {
	if l, ok := s.labels[id]; ok {
		return slices.Clone(l)
	}
	if m, ok := s.messageLocked(id); ok {
		return slices.Clone(m.Labels)
	}
	return nil
}

func (s *gmailState) messageLocked(id string) (GmailMessage, bool) {
	if s.deleted[id] {
		return GmailMessage{}, false
	}
	for _, m := range s.added {
		if m.ID == id {
			if l, ok := s.labels[id]; ok {
				m.Labels = l
			}
			return m, true
		}
	}
	m, ok := GmailFixture(id)
	if ok {
		if l, ok := s.labels[id]; ok {
			m.Labels = l
		}
	}
	return m, ok
}

// message returns a fixture or scripted message with its current labels.
func (g *Gmail) message(id string) (GmailMessage, bool) {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.messageLocked(id)
}

// messages returns every message, oldest first, with current labels.
func (g *Gmail) messages() []GmailMessage {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.allLocked()
}

// historyID returns the mailbox's current history id.
func (g *Gmail) historyID() string {
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	return strconv.FormatUint(s.next, 10)
}

// checkExpiry moves the expiry floor when the script's epoch moved (Script.ExpireSync).
func (g *Gmail) checkExpiry() {
	e := g.Script.Epoch()
	s := g.st()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.lastEpoch == 0 {
		s.lastEpoch = e
	}
	if e != s.lastEpoch {
		s.lastEpoch, s.floor = e, s.next
	}
}

func (g *Gmail) labelList(w http.ResponseWriter, _ *http.Request, _ Grant) {
	writeJSON(w, http.StatusOK, map[string]any{"labels": gmailLabels})
}

func (g *Gmail) modify(w http.ResponseWriter, r *http.Request, _ Grant) {
	var in struct {
		Add    []string `json:"addLabelIds"`
		Remove []string `json:"removeLabelIds"`
	}
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid JSON payload received.")
		return
	}
	id := r.PathValue("id")
	m, ok := g.message(id)
	if !ok {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	for _, l := range append(slices.Clone(in.Add), in.Remove...) {
		if !slices.ContainsFunc(gmailLabels, func(x map[string]string) bool { return x["id"] == l }) && !slices.Contains([]string{"IMPORTANT"}, l) {
			googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid label: "+l)
			return
		}
	}
	g.apply(Change{Kind: ChangeUpdate, ID: id, Data: map[string]any{"add": in.Add, "remove": in.Remove}})
	m, _ = g.message(id)
	writeJSON(w, http.StatusOK, map[string]any{"id": m.ID, "threadId": m.ThreadID(), "labelIds": m.Labels})
}

func (g *Gmail) thread(w http.ResponseWriter, r *http.Request, _ Grant) {
	id := r.PathValue("id")
	format := r.URL.Query().Get("format")
	if format == "" {
		format = "full" // Gmail's default
	}
	var msgs []map[string]any
	for _, m := range g.messages() {
		if m.ThreadID() == id {
			msgs = append(msgs, m.Wire(format, r.URL.Query()["metadataHeaders"]...))
		}
	}
	if len(msgs) == 0 {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "historyId": g.historyID(), "messages": msgs})
}

// historyList serves users.history.list: startHistoryId (required), historyTypes, labelId, maxResults, pageToken.
func (g *Gmail) historyList(w http.ResponseWriter, r *http.Request, _ Grant) {
	g.checkExpiry()
	q := r.URL.Query()
	start, err := strconv.ParseUint(q.Get("startHistoryId"), 10, 64)
	if err != nil {
		googleErr(w, http.StatusBadRequest, "invalidArgument", "Invalid startHistoryId")
		return
	}
	s := g.st()
	s.mu.Lock()
	floor, cur := s.floor, s.next
	recs := slices.Clone(s.history)
	s.mu.Unlock()
	if start < floor || start > cur {
		googleErr(w, http.StatusNotFound, "notFound", "Requested entity was not found.")
		return
	}
	types := q["historyTypes"]
	label := q.Get("labelId")
	var items []map[string]any
	for _, h := range recs {
		if h.ID <= start || len(types) > 0 && !slices.Contains(types, histType(h.Kind)) {
			continue
		}
		if label != "" && !slices.Contains(h.Labels, label) {
			continue
		}
		msg := map[string]any{"id": h.MsgID, "threadId": h.ThreadID}
		rec := map[string]any{"id": strconv.FormatUint(h.ID, 10), "messages": []any{msg}}
		withLabels := map[string]any{"id": h.MsgID, "threadId": h.ThreadID, "labelIds": h.Labels}
		switch h.Kind {
		case "messagesAdded":
			rec["messagesAdded"] = []any{map[string]any{"message": withLabels}}
		case "messagesDeleted":
			rec["messagesDeleted"] = []any{map[string]any{"message": msg}}
		default:
			rec[h.Kind] = []any{map[string]any{"message": withLabels, "labelIds": h.Changed}}
		}
		items = append(items, rec)
	}
	limit, _ := strconv.Atoi(q.Get("maxResults"))
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	off, _ := strconv.Atoi(q.Get("pageToken"))
	off = min(max(off, 0), len(items))
	end := min(off+limit, len(items))
	out := map[string]any{"historyId": strconv.FormatUint(cur, 10)}
	if end > off {
		out["history"] = items[off:end]
	}
	if end < len(items) {
		out["nextPageToken"] = strconv.Itoa(end)
	}
	writeJSON(w, http.StatusOK, out)
}

// histType maps a record kind to its historyTypes value (messagesAdded → messageAdded).
func histType(kind string) string {
	switch kind {
	case "messagesAdded":
		return "messageAdded"
	case "messagesDeleted":
		return "messageDeleted"
	case "labelsAdded":
		return "labelAdded"
	case "labelsRemoved":
		return "labelRemoved"
	}
	return kind
}
