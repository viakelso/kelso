package google

import (
	"strconv"

	"viakelso.com/kelso/connectors/kit"
)

// Mailbox history: Gmail numbers every change of a mailbox with a history id. google.history.list reads the
// changes after one, and the watch kind google.mail.message.received polls the same route at the broker with the
// history id as its token cursor (23 Per connector). History records carry message ids, thread ids and labels only,
// never content: an event of a new message is thin by nature, and the app reads the message with google.message.get,
// where the content pipeline (auth-mail withholding included) applies.

const (
	routeHistory = "/users/me/history"
	routeProfile = "/users/me/profile"

	defaultHistoryPage = 100
	maxHistoryPage     = 500 // users.history.list's own largest maxResults
)

// HistoryListIn reads mailbox changes after a history id.
type HistoryListIn struct {
	kit.PageInput
	StartHistoryID string `json:"start_history_id,omitempty" kelso:"summary" doc:"Return changes after this history id (from history_id of an earlier answer, or of a message). Empty: no changes, only the mailbox's current history_id to start from." jsonschema:"maxLength=20,pattern=^[0-9]+$"`
	Label          string `json:"label,omitempty" kelso:"summary,target" doc:"Only messages added with this label id (INBOX for received mail). Empty: every label." jsonschema:"maxLength=100,pattern=^[A-Za-z0-9_-]+$"`
}

// MessageRef names a message in a history record.
type MessageRef struct {
	ID        string        `json:"id" doc:"Gmail message id; read it with google.message.get."`
	ThreadID  string        `json:"thread_id" doc:"Gmail thread id."`
	Labels    []string      `json:"labels" doc:"The message's label ids when it was added."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// HistoryRecord is one change: messages added to the mailbox.
type HistoryRecord struct {
	HistoryID string       `json:"history_id" doc:"The change's history id; later changes have larger ids."`
	Messages  []MessageRef `json:"messages" doc:"The messages added (usually one), at most max_items."`
	// Truncated: messages past the connection's max_items.
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// HistoryPage is google.history.list's output.
type HistoryPage struct {
	Items []HistoryRecord `json:"items" doc:"Changes in order, oldest first: messages added to the mailbox."`
	Next  string          `json:"next,omitempty" doc:"Cursor of the next page."`
	kit.PageState
	// HistoryID is where the next read starts: pass it as start_history_id once every page is read.
	HistoryID string `json:"history_id" doc:"The mailbox's current history id: start_history_id of the next read."`
}

// gmailHistory is users.history.list's answer (and the raw page of a mail watch batch).
type gmailHistory struct {
	History []struct {
		ID            string `json:"id"`
		MessagesAdded []struct {
			Message struct {
				ID       string   `json:"id"`
				ThreadID string   `json:"threadId"`
				LabelIDs []string `json:"labelIds"`
			} `json:"message"`
		} `json:"messagesAdded"`
		LabelsAdded   []any `json:"labelsAdded"`
		LabelsRemoved []any `json:"labelsRemoved"`
	} `json:"history"`
	NextPageToken string `json:"nextPageToken"`
	HistoryID     string `json:"historyId"`
}

// validHistoryID reports whether s is a history id: decimal, at most 20 digits.
func validHistoryID(s string) bool {
	if s == "" || len(s) > 20 {
		return false
	}
	_, err := strconv.ParseUint(s, 10, 64)
	return err == nil
}

// records projects a history answer: messagesAdded only (up to most a record, the rest counted in truncated), with
// checked ids; records without a usable id or message are left out (never guessed at) and withheld in st.
func (h *gmailHistory) records(most int, st *kit.PageState) []HistoryRecord {
	out := []HistoryRecord{}
	for _, r := range h.History {
		if !validHistoryID(r.ID) {
			st.Withhold()
			continue
		}
		rec := HistoryRecord{HistoryID: r.ID, Messages: []MessageRef{}}
		for _, a := range r.MessagesAdded {
			m := a.Message
			if !validID(m.ID) || !validID(m.ThreadID) || len(rec.Messages) >= most {
				continue // no usable ids, or past most: counted in truncated below
			}
			ref := MessageRef{ID: m.ID, ThreadID: m.ThreadID}
			ref.Labels = validLabels(m.LabelIDs, &ref.Truncated)
			rec.Messages = append(rec.Messages, ref)
		}
		if len(rec.Messages) < len(r.MessagesAdded) {
			rec.Truncated.Cut("messages", len(r.MessagesAdded))
		}
		switch {
		case len(rec.Messages) > 0:
			out = append(out, rec)
		case len(r.MessagesAdded) > 0:
			st.Withhold() // messages added, none with usable ids
		}
	}
	return out
}

// HistoryList reads the mailbox's changes after a history id: messages added, oldest first.
var HistoryList = kit.Op[HistoryListIn, HistoryPage]{
	ID: "google.history.list", Version: 1, Title: "List new mail since a point",
	Summary: "List mail added in {connection} after history id {start_history_id} with label {label}",
	Targets: kit.Targets{"label": func(_ kit.Ctx, v string) (string, error) {
		if !validLabelID(v) {
			return "", invalidInput("input.label: not a label id")
		}
		return canonicalLabel(v), nil
	}},
	Run: func(ctx kit.Ctx, in HistoryListIn) (HistoryPage, error) {
		if in.StartHistoryID == "" {
			if in.Cursor != "" {
				return HistoryPage{}, invalidInput("input: a cursor needs start_history_id")
			}
			var p struct {
				HistoryID string `json:"historyId"`
			}
			if err := do(ctx, ctx.Request("GET", routeProfile), &p); err != nil {
				return HistoryPage{}, err
			}
			if !validHistoryID(p.HistoryID) {
				return HistoryPage{}, kit.ErrUpstreamBody
			}
			return HistoryPage{Items: []HistoryRecord{}, Complete: true, HistoryID: p.HistoryID}, nil
		}
		if !validHistoryID(in.StartHistoryID) {
			return HistoryPage{}, invalidInput("input.start_history_id: not a history id")
		}
		opts := []kit.RequestOption{kit.Query("startHistoryId", in.StartHistoryID), kit.Query("historyTypes", "messageAdded"),
			kit.Query("maxResults", kit.Limit(in.Limit, defaultHistoryPage, maxHistoryPage)), kit.QueryIf("pageToken", in.Cursor)}
		if in.Label != "" {
			opts = append(opts, kit.Query("labelId", canonicalLabel(in.Label)))
		}
		most, err := maxItems(ctx)
		if err != nil {
			return HistoryPage{}, err
		}
		var raw gmailHistory
		if err := do(ctx, ctx.Request("GET", routeHistory, opts...), &raw); err != nil {
			return HistoryPage{}, err
		}
		if !validHistoryID(raw.HistoryID) {
			return HistoryPage{}, kit.ErrUpstreamBody
		}
		out := HistoryPage{HistoryID: raw.HistoryID, Complete: true}
		out.Items = raw.records(most, &out.PageState)
		out.Next = out.Rest(raw.NextPageToken != "", raw.NextPageToken)
		return out, nil
	},
}
