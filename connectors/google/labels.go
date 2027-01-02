package google

import (
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/connectors/kit"
)

// Gmail routes of the label ops and threads.
const (
	routeLabels = "/users/me/labels"
	routeModify = "/users/me/messages/{id}/modify"
	routeThread = "/users/me/threads/{id}"
)

// --- google.label.list ---

// LabelListIn takes no arguments: a mailbox has few labels, all returned at once.
type LabelListIn struct{}

// Label is one Gmail label.
type Label struct {
	ID   string `json:"id" doc:"Label id, as message labels and google.message.labels.update name it."`
	Name string `json:"name" doc:"Label name as the mailbox owner (or Gmail, for system labels) named it."`
	Type string `json:"type" doc:"system for Gmail's own labels (INBOX, UNREAD, STARRED), user for the owner's."`
}

// Labels is google.label.list's output.
type Labels struct {
	Items     []Label       `json:"items" doc:"The mailbox's labels, system labels first, then by name."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

type gmailLabels struct {
	Labels []gmailLabel `json:"labels"`
}

type gmailLabel struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
}

// maxLabels caps how many labels one answer projects (Gmail allows 10 000 user labels).
const maxLabels = 10000

// LabelList lists the mailbox's labels.
var LabelList = kit.Op[LabelListIn, Labels]{
	ID: "google.label.list", Version: 1, Title: "List mail labels",
	Summary: "List mail labels in {connection}",
	Run: func(ctx kit.Ctx, _ LabelListIn) (Labels, error) {
		var raw gmailLabels
		var err error
		if kit.ByTool(ctx) {
			raw, err = labelsByTool(ctx)
		} else {
			err = do(ctx, ctx.Request("GET", routeLabels), &raw)
		}
		if err != nil {
			return Labels{}, err
		}
		out := Labels{Items: make([]Label, 0, min(len(raw.Labels), maxLabels))}
		for _, l := range raw.Labels {
			if len(out.Items) == maxLabels || !validLabelID(l.ID) {
				// past Gmail's own label limit, or an id that couldn't be passed back: never projected, named in truncated
				out.Truncated.Cut("items", len(raw.Labels))
				continue
			}
			typ := "user"
			if strings.EqualFold(l.Type, "system") {
				typ = "system"
			}
			out.Items = append(out.Items, Label{ID: l.ID, Name: oneLine(l.Name), Type: typ})
		}
		slices.SortStableFunc(out.Items, func(a, b Label) int {
			if a.Type != b.Type {
				return strings.Compare(a.Type, b.Type) // "system" < "user"
			}
			return strings.Compare(a.Name, b.Name)
		})
		return out, nil
	},
}

// validLabelID reports whether s is a label id as the ops accept it ([A-Za-z0-9_-], 1..100).
func validLabelID(s string) bool {
	if s == "" || len(s) > 100 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !alnum(c) && c != '_' && c != '-' {
			return false
		}
	}
	return true
}

// --- google.message.labels.update ---

// MessageLabelsUpdateIn adds and removes labels of one message: archive (remove INBOX), mark read (remove UNREAD),
// mark unread (add UNREAD), star (add STARRED), unstar, or a user label.
type MessageLabelsUpdateIn struct {
	ID     string   `json:"id" kelso:"summary,target" doc:"Gmail message id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	Add    []string `json:"add,omitempty" kelso:"summary" doc:"Label ids to add: STARRED, UNREAD, IMPORTANT, INBOX (move back to the inbox) or a user label id. TRASH and SPAM are refused." jsonschema:"minLength=1,maxLength=100,pattern=^[A-Za-z0-9_-]+$"`
	Remove []string `json:"remove,omitempty" kelso:"summary" doc:"Label ids to remove: INBOX archives, UNREAD marks read, STARRED unstars." jsonschema:"minLength=1,maxLength=100,pattern=^[A-Za-z0-9_-]+$"`
}

// LabelsUpdated is what google.message.labels.update returns: the message's labels afterwards.
type LabelsUpdated struct {
	ID        string        `json:"id"`
	ThreadID  string        `json:"thread_id"`
	Labels    []string      `json:"labels" doc:"The message's labels afterwards. Google's MCP server doesn't say them for the trash: then truncated names them."`
	Truncated kit.Truncated `json:"truncated,omitempty" doc:"Fields of this object cut short (by a connection setting such as max_items, a fixed bound, or the service's own limit): the field's name and how many the service has (items or characters), null when it doesn't say how many, or cuts at this length without saying so: the field may then be whole. Absent when nothing was cut."`
}

// refusedLabels can't be added here: trash and spam move mail towards deletion or out of sight and need ops of
// their own, with their own risk.
var refusedLabels = []string{"TRASH", "SPAM", "DRAFT", "SENT"}

// labelEdit checks an update: at least one label, no label both added and removed, no refused label, ids canonical.
func labelEdit(in MessageLabelsUpdateIn) (add, remove []string, err error) {
	canon := func(name string, ls []string) ([]string, error) {
		out := []string{}
		for i, l := range ls {
			if !validLabelID(l) {
				return nil, invalidInput("input." + name + "[" + strconv.Itoa(i) + "]: not a label id")
			}
			l = canonicalLabel(l)
			if !slices.Contains(out, l) {
				out = append(out, l)
			}
		}
		return out, nil
	}
	if add, err = canon("add", in.Add); err != nil {
		return nil, nil, err
	}
	if remove, err = canon("remove", in.Remove); err != nil {
		return nil, nil, err
	}
	if len(add) == 0 && len(remove) == 0 {
		return nil, nil, invalidInput("input: give labels to add or remove")
	}
	for _, l := range add {
		if slices.Contains(refusedLabels, l) {
			return nil, nil, invalidInput("input.add: " + l + " can't be added with this op")
		}
		if slices.Contains(remove, l) {
			return nil, nil, invalidInput("input: a label is both added and removed")
		}
	}
	for _, l := range remove {
		if slices.Contains(refusedLabels, l) {
			return nil, nil, invalidInput("input.remove: " + l + " can't be removed with this op")
		}
	}
	return add, remove, nil
}

// systemLabels are Gmail's system label ids; Gmail treats them case-insensitively, so they canonicalise to upper
// case. User label ids (Label_12) are case-sensitive and stay as given.
var systemLabels = []string{"INBOX", "UNREAD", "STARRED", "IMPORTANT", "SENT", "DRAFT", "SPAM", "TRASH", "CHAT",
	"CATEGORY_PERSONAL", "CATEGORY_SOCIAL", "CATEGORY_PROMOTIONS", "CATEGORY_UPDATES", "CATEGORY_FORUMS"}

func canonicalLabel(l string) string {
	if u := strings.ToUpper(l); slices.Contains(systemLabels, u) {
		return u
	}
	return l
}

// describeEdit says in words what an edit does, for the preview.
func describeEdit(add, remove []string) []string {
	words := map[string]string{"-INBOX": "archive", "+INBOX": "move to the inbox", "-UNREAD": "mark as read",
		"+UNREAD": "mark as unread", "+STARRED": "star", "-STARRED": "unstar", "+IMPORTANT": "mark as important",
		"-IMPORTANT": "mark as not important"}
	var out []string
	for _, l := range add {
		if w, ok := words["+"+l]; ok {
			out = append(out, w)
		} else {
			out = append(out, "add label "+l)
		}
	}
	for _, l := range remove {
		if w, ok := words["-"+l]; ok {
			out = append(out, w)
		} else {
			out = append(out, "remove label "+l)
		}
	}
	return out
}

// MessageLabelsUpdate changes a message's labels. It changes only the owner's own mailbox and repeating it gives
// the same labels, but labels are what label-scoped data rules match (the message ops' content scope): removing a
// label can take a message out of a rule that withholds it, and adding one can bring it under a rule that releases
// it. So the op is risk 3 (asked under trusted-writes as well), and the preview names the message with its sender,
// subject and labels before and after. The preview reads the message as google.message.get itself (kit.ReadOp, a
// declared read: the manifest's reads), so the gateway screens what the approver sees as that op's output, with its
// field map and its label content scope: a label-scoped rule that withholds the message withholds its sender and
// subject from the preview too. Run reads the message again (screenMessage: a message the filter withholds whole is
// never relabelled), then sends the modify request, the call's whole plan.
//
// The refused labels (TRASH, SPAM, DRAFT, SENT) are enforced here, in the gateway; the broker checks the route
// (POST …/modify), not the body.
var MessageLabelsUpdate = kit.Op[MessageLabelsUpdateIn, LabelsUpdated]{
	ID: "google.message.labels.update", Version: 1, Title: "Change mail labels (archive, read, star)",
	Summary: "Change labels of mail message {id} in {connection}: add {add}, remove {remove}",
	Targets: kit.Targets{"id": func(_ kit.Ctx, v string) (string, error) {
		if !validID(v) {
			return "", invalidInput("input.id: not a message id")
		}
		return v, nil
	}},
	Preview: func(ctx kit.Ctx, in MessageLabelsUpdateIn) (kit.Preview, error) {
		add, remove, err := labelEdit(in)
		if err != nil {
			return kit.Preview{}, err
		}
		if !validID(in.ID) {
			return kit.Preview{}, invalidInput("input.id: not a message id")
		}
		var m Message
		if err := kit.ReadOp(ctx, MessageGet.ID, MessageGetIn{ID: in.ID, View: kit.View{Fields: kit.FieldsMinimal}}, &m); err != nil {
			return kit.Preview{}, err
		}
		before := validLabels(m.Labels, nil)
		after := labelsAfter(before, add, remove)
		what := describeEdit(add, remove)
		var b strings.Builder
		b.WriteString("Message: " + in.ID + "\n")
		if from := previewSender(m.From); from != "" {
			b.WriteString("From: " + from + "\n")
		}
		if m.Subject != "" {
			b.WriteString("Subject: " + oneLine(m.Subject) + "\n")
		}
		b.WriteString("Change: " + strings.Join(what, ", ") + "\n")
		if len(add) > 0 {
			b.WriteString("Adds labels: " + strings.Join(add, ", ") + "\n")
		}
		if len(remove) > 0 {
			b.WriteString("Removes labels: " + strings.Join(remove, ", ") + "\n")
		}
		notes := []string{"Changes labels in this mailbox only; it can be undone.",
			"Data rules can be scoped to labels: after this change, rules for " + strings.Join(append(append([]string{}, add...), remove...), ", ") +
				" may apply to this message differently (a removed label no longer withholds it)."}
		if slices.Contains(remove, "INBOX") {
			notes = append(notes, "Archived mail leaves the inbox but stays in All Mail.")
		}
		if m.From.NameShowsOtherAddress {
			notes = append(notes, "The sender's display name shows another mail address than the sender's: likely spoofing.")
		}
		return kit.Preview{Before: strings.Join(before, ", "), After: strings.Join(after, ", "), Text: b.String(), RiskNotes: notes}, nil
	},
	Run: func(ctx kit.Ctx, in MessageLabelsUpdateIn) (LabelsUpdated, error) {
		add, remove, err := labelEdit(in)
		if err != nil {
			return LabelsUpdated{}, err
		}
		if !validID(in.ID) {
			return LabelsUpdated{}, invalidInput("input.id: not a message id")
		}
		now, err := screenMessage(ctx, in.ID)
		if err != nil {
			return LabelsUpdated{}, err
		}
		if kit.ByTool(ctx) {
			return relabelByTool(ctx, now, add, remove)
		}
		body := map[string][]string{"addLabelIds": add, "removeLabelIds": remove}
		var m gmailMessage
		if err := do(ctx, ctx.Request("POST", routeModify, kit.Path(in.ID), kit.JSON(body)), &m); err != nil {
			return LabelsUpdated{}, err
		}
		if !validID(m.ID) || (m.ThreadID != "" && !validID(m.ThreadID)) {
			return LabelsUpdated{}, kit.ErrUpstreamBody
		}
		out := LabelsUpdated{ID: m.ID, ThreadID: m.ThreadID}
		out.Labels = validLabels(m.LabelIDs, &out.Truncated)
		return out, nil
	},
}

// validLabels keeps the label ids that are well formed, so no free text rides in an id field; when it leaves one
// out it names labels in cut (if not nil), with how many the service gave.
func validLabels(ls []string, cut *kit.Truncated) []string {
	out := []string{}
	for _, l := range ls {
		if validLabelID(l) {
			out = append(out, l)
		}
	}
	if len(out) < len(ls) && cut != nil {
		cut.Cut("labels", len(ls))
	}
	return out
}

// previewSender is a sender as a preview shows it: the address, with the display name the sender chose (screened as
// google.message.get's output before op code sees it) quoted in front.
func previewSender(f Mailbox) string {
	name := oneLine(f.Name)
	switch {
	case f.Address == "":
		return name
	case name == "":
		return f.Address
	}
	return strconv.Quote(name) + " <" + f.Address + ">"
}

// labelsAfter is a message's label ids after an edit, for the preview.
func labelsAfter(before, add, remove []string) []string {
	out := []string{}
	for _, l := range before {
		if !slices.Contains(remove, canonicalLabel(l)) {
			out = append(out, l)
		}
	}
	for _, l := range add {
		if !slices.Contains(out, l) {
			out = append(out, l)
		}
	}
	return out
}

// --- google.thread.get ---

// ThreadGetIn names one thread.
type ThreadGetIn struct {
	ID string `json:"id" kelso:"summary" doc:"Gmail thread id, from a message's thread_id." jsonschema:"minLength=1,maxLength=256,pattern=^[A-Za-z0-9_-]+$"`
	kit.PageInput
}

// Thread is a page of a conversation: its messages' metadata and snippets, oldest first within the page. The first
// page holds the newest messages and next reads back to older ones, so a thread cut by the page size always shows
// its latest message (as a chat history pages back from the newest). Read a message's body with google.message.get.
type Thread struct {
	ID string `json:"id" doc:"Gmail thread id."`
	kit.Page[MessageSummary]
	Total int `json:"total" doc:"How many messages the thread has, on every page. Google's MCP server leaves drafts out; when it counts more messages than it gives, complete is false on every page."`
}

type gmailThread struct {
	ID       string         `json:"id"`
	Messages []gmailMessage `json:"messages"`
}

// threadKey orders a thread's messages: when Gmail received them, then by id. The cursor of a page is the key of
// its oldest message ("<internalDate>:<id>"), so a message added since the first page never shifts the next.
type threadKey struct {
	at int64
	id string
}

func (k threadKey) String() string { return strconv.FormatInt(k.at, 10) + ":" + k.id }

func (k threadKey) before(o threadKey) bool { return k.at < o.at || k.at == o.at && k.id < o.id }

func keyOf(m *gmailMessage) threadKey {
	at, err := strconv.ParseInt(m.InternalDate, 10, 64)
	if err != nil || at < 0 {
		at = 0
	}
	return threadKey{at: at, id: m.ID}
}

func parseThreadCursor(c string) (threadKey, bool) {
	at, id, ok := strings.Cut(c, ":")
	n, err := strconv.ParseInt(at, 10, 64)
	if !ok || err != nil || n < 0 || !validID(id) {
		return threadKey{}, false
	}
	return threadKey{at: n, id: id}, true
}

// ThreadGet reads a thread's messages (metadata and snippets) a page at a time: limit messages (default and at most
// the connection's max_items), newest first across pages, oldest first within one. Gmail answers the whole thread in
// one request whichever page is asked for, so total is the thread's count. A message whose id isn't one is left out
// and counted in omitted on the first page.
var ThreadGet = kit.Op[ThreadGetIn, Thread]{
	ID: "google.thread.get", Version: 1, Title: "Read a mail thread",
	Summary: "Read mail thread {id} in {connection}",
	Run: func(ctx kit.Ctx, in ThreadGetIn) (Thread, error) {
		sz, err := summarySizesOf(ctx)
		if err != nil {
			return Thread{}, err
		}
		most := sz.refs
		var below *threadKey
		if in.Cursor != "" {
			k, ok := parseThreadCursor(in.Cursor)
			if !ok {
				return Thread{}, kit.ErrCursorInvalid
			}
			below = &k
		}
		read := threadByAPI
		if kit.ByTool(ctx) {
			read = threadByTool
		}
		id, all, count, err := read(ctx, in.ID, sz)
		if err != nil {
			return Thread{}, err
		}
		if !validID(id) {
			return Thread{}, kit.ErrUpstreamBody
		}
		out := Thread{ID: id, Page: kit.Page[MessageSummary]{Items: []MessageSummary{}, Complete: true}}
		msgs := make([]threadMessage, 0, len(all))
		for _, m := range all {
			switch {
			case !validID(m.ID):
				if below == nil {
					out.Withhold()
				}
			default:
				msgs = append(msgs, m)
			}
		}
		out.Total = len(msgs)
		if count != len(all) { // which ones are missing, and so on which page, isn't known
			out.Total = max(count, len(msgs))
			out.Short(kit.IncompleteServiceCap)
		}
		slices.SortStableFunc(msgs, func(a, b threadMessage) int {
			switch {
			case a.key.before(b.key):
				return -1
			case b.key.before(a.key):
				return 1
			}
			return 0
		})
		if below != nil {
			n := 0
			for n < len(msgs) && msgs[n].key.before(*below) {
				n++
			}
			msgs = msgs[:n]
		}
		if limit := kit.Limit(in.Limit, most, most); len(msgs) > limit {
			msgs = msgs[len(msgs)-limit:]
			out.Next, out.Complete = msgs[0].key.String(), false
		}
		for _, m := range msgs {
			out.Items = append(out.Items, m.MessageSummary)
		}
		return out, nil
	},
}

// threadMessage is a message of a thread with its place in it.
type threadMessage struct {
	key threadKey
	MessageSummary
}

// threadByAPI returns a thread's messages and how many it has by Google's count, which is theirs: the API gives them all.
func threadByAPI(ctx kit.Ctx, id string, sz summarySizes) (threadID string, msgs []threadMessage, count int, err error) {
	opts := []kit.RequestOption{kit.Path(id), kit.Query("format", "metadata")}
	for _, h := range metadataHeaders {
		opts = append(opts, kit.Query("metadataHeaders", h))
	}
	var raw gmailThread
	if err := do(ctx, ctx.Request("GET", routeThread, opts...), &raw); err != nil {
		return "", nil, 0, err
	}
	for i := range raw.Messages {
		msgs = append(msgs, threadMessage{key: keyOf(&raw.Messages[i]), MessageSummary: summarize(&raw.Messages[i], sz)})
	}
	return raw.ID, msgs, len(msgs), nil
}
