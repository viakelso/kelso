package fakes

import (
	"math"
	"net/mail"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // after: and before: dates are Pacific time (DST-aware), wherever the fake runs
	"unicode"
	"unicode/utf8"
)

// The Gmail fake's search (users.messages.list q), after Gmail's documented search operators
// (https://support.google.com/mail/answer/7190, and the API's note that dates are midnight Pacific time):
//
//	word, "a phrase"          words of the subject, body, sender or recipients, matched as whole words in order
//	from: to: cc: bcc:        words of that header; "me" is the mailbox's own address
//	subject:                  words of the subject
//	in: label:                a label by id or name, case-insensitive, with spaces and slashes written as dashes;
//	                          in:anywhere matches every message, spam and trash included
//	is:unread is:read is:starred is:important
//	newer_than: older_than:   a period back from the fake's clock: <n>d (days), h (hours), m (months), y (years)
//	after: before:            (newer: older:) a date, yyyy/mm/dd or mm/dd/yyyy at midnight America/Los_Angeles
//	                          (PST or PDT, as the date falls), or Unix seconds
//	rfc822msgid:              the Message-ID, with or without its angle brackets
//	a AROUND n b              words a and b at most n words apart, in either order
//	-term                     not term
//	a OR b, {a b}             either; OR binds tighter than the implicit AND between terms
//	( ... ), op:( ... )       a group; op:(a b) applies op to every term inside
//
// A documented operator the fake doesn't implement (has:, list:, filename:, category:, deliveredto:, size:,
// larger:, smaller:), an is: it doesn't know, or a value it can't read matches every message: negated
// or not, and an OR with such a term matches every message too. Any other word with a colon (http://x, re:lunch) is
// searched for as text. Like Gmail, a search leaves out spam and trash unless the request sets includeSpamTrash, its
// labelIds name SPAM or TRASH, or the query names in:spam, in:trash or in:anywhere as a term of its own (not negated,
// not inside OR or a group).
//
// The parser and the evaluation use no recursion, so a deeply nested query costs memory in proportion to its length,
// not stack.

// qres is a term's result on one message: qSkip for a term the fake ignores (it matches every message).
type qres int8

const (
	qSkip qres = iota
	qNo
	qYes
)

type qleaf func(m GmailMessage) qres

// qnode is a node of a parsed query. Nodes are stored children first, so one pass in order evaluates them (a node
// AROUND made unused is evaluated too, and not looked at).
type qnode struct {
	leaf   qleaf // nil: an AND (or an OR) of kids
	or     bool
	kids   []int
	neg    bool
	text   []string // a plain-word leaf's words (for AROUND)
	trashy bool     // in:/label: spam, trash or anywhere
}

// gmailQuery is a parsed search.
type gmailQuery struct {
	nodes     []qnode
	root      int  // the root node; -1: an empty query
	spamTrash bool // the query names in:spam, in:trash or in:anywhere as a top-level term
}

// match reports whether m matches the query (a query of ignored terms only matches everything).
func (q gmailQuery) match(m GmailMessage) bool {
	res := make([]qres, len(q.nodes))
	for i, n := range q.nodes {
		var r qres
		switch {
		case n.leaf != nil:
			r = n.leaf(m)
		case n.or:
			r = qNo
			for _, k := range n.kids {
				if res[k] == qSkip {
					r = qSkip // a term that matches every message: so does the OR
					break
				}
				if res[k] == qYes {
					r = qYes
				}
			}
			if len(n.kids) == 0 {
				r = qSkip
			}
		default:
			for _, k := range n.kids {
				if res[k] == qNo {
					r = qNo
					break
				}
				if res[k] == qYes {
					r = qYes
				}
			}
		}
		if n.neg && r != qSkip {
			r = qbool(r == qNo)
		}
		res[i] = r
	}
	return q.root < 0 || res[q.root] != qNo
}

// qframe is an open group while parsing: its items are ANDed, each item's alternatives ORed (a {} group ORs all).
type qframe struct {
	field  string // the operator of an op:( ... ) group
	brace  bool
	items  [][]int
	negs   int  // - signs waiting for the next term
	orNext bool // an OR waits for the next term
	around int  // AROUND n waits for the next word: n+1
}

// gmailOps are Gmail's documented operators the fake implements; gmailIgnoredOps the documented ones it ignores.
var (
	gmailOps = []string{"from", "to", "cc", "bcc", "subject", "in", "label", "is", "newer_than", "older_than",
		"after", "before", "newer", "older", "rfc822msgid"}
	gmailIgnoredOps = []string{"has", "list", "filename", "category", "deliveredto", "size", "larger", "smaller"}
)

// parseGmailQuery parses q; now is the time newer_than: and older_than: count back from.
func parseGmailQuery(q string, now time.Time) gmailQuery {
	p := &qparser{s: q, now: now}
	stack := []*qframe{{}}
	top := func() *qframe { return stack[len(stack)-1] }
	for {
		p.skipSpace()
		if p.eof() {
			break
		}
		f := top()
		r, size := utf8.DecodeRuneInString(p.s[p.i:])
		switch r {
		case '(', '{':
			p.i += size
			stack = append(stack, &qframe{field: f.field, brace: r == '{'})
			continue
		case ')', '}':
			p.i += size
			if len(stack) > 1 { // a stray closing bracket is skipped
				stack = stack[:len(stack)-1]
				p.add(top(), p.close(f))
			}
			continue
		case '-':
			if next, _ := utf8.DecodeRuneInString(p.s[p.i+size:]); p.i+size < len(p.s) && !unicode.IsSpace(next) {
				p.i += size
				f.negs++
				continue
			}
		case '"':
			p.add(f, p.leaf(f.field, p.quoted()))
			continue
		}
		w := p.word()
		switch {
		case w == "OR" && len(f.items) > 0 && f.negs == 0:
			f.orNext = true
			continue
		case w == "AND" && f.negs == 0:
			continue
		case w == "AROUND" && f.negs == 0 && p.aroundAfter(f):
			continue
		}
		if op, val, ok := strings.Cut(w, ":"); ok && f.field == "" {
			op = strings.ToLower(op)
			if slices.Contains(gmailOps, op) || slices.Contains(gmailIgnoredOps, op) {
				if val == "" && !p.eof() && p.s[p.i] == '(' {
					p.i++
					stack = append(stack, &qframe{field: op})
					continue
				}
				if val == "" && !p.eof() && p.s[p.i] == '"' {
					val = p.quoted()
				}
				if val != "" {
					p.add(f, p.leaf(op, val))
					continue
				}
			}
		}
		p.add(f, p.leaf(f.field, strings.TrimPrefix(w, "+"))) // +word: Gmail's exact word, a word here anyway
	}
	for len(stack) > 1 { // groups left open close at the end
		f := top()
		stack = stack[:len(stack)-1]
		p.add(top(), p.close(f))
	}
	root := stack[0]
	spamTrash := false
	for _, alts := range root.items {
		if n := p.nodes[alts[0]]; len(alts) == 1 && n.trashy && !n.neg {
			spamTrash = true
		}
	}
	out := gmailQuery{root: -1, spamTrash: spamTrash}
	if len(root.items) > 0 {
		out.root = p.close(root)
	}
	out.nodes = p.nodes
	return out
}

type qparser struct {
	s     string
	i     int
	now   time.Time
	nodes []qnode
}

func (p *qparser) eof() bool { return p.i >= len(p.s) }

func (p *qparser) skipSpace() {
	for p.i < len(p.s) {
		r, size := utf8.DecodeRuneInString(p.s[p.i:])
		if !unicode.IsSpace(r) {
			return
		}
		p.i += size
	}
}

func (p *qparser) node(n qnode) int {
	p.nodes = append(p.nodes, n)
	return len(p.nodes) - 1
}

// add puts a finished term into a frame: the frame's pending - signs negate it, a pending OR joins it to the item
// before, and a pending AROUND joins it to the word before.
func (p *qparser) add(f *qframe, id int) {
	if f.negs%2 == 1 {
		p.nodes[id].neg = !p.nodes[id].neg
	}
	f.negs = 0
	if f.around > 0 {
		left := f.items[len(f.items)-1][0]
		if b := p.nodes[id].text; len(b) > 0 && p.nodes[id].leaf != nil && !p.nodes[id].neg {
			a, n := p.nodes[left].text, f.around-1
			p.nodes[left].leaf = func(m GmailMessage) qres { return qbool(qnear(qwords(m.searchText()), a, b, n)) }
			p.nodes[left].text = nil
			f.around = 0
			return
		}
		f.around = 0
	}
	if f.orNext && len(f.items) > 0 {
		f.items[len(f.items)-1] = append(f.items[len(f.items)-1], id)
	} else {
		f.items = append(f.items, []int{id})
	}
	f.orNext = false
}

// aroundAfter reads AROUND's distance: true when a number follows and the item before is one plain word or phrase.
// Otherwise AROUND is a word.
func (p *qparser) aroundAfter(f *qframe) bool {
	if len(f.items) == 0 || f.orNext {
		return false
	}
	last := f.items[len(f.items)-1]
	if n := p.nodes[last[0]]; len(last) != 1 || len(n.text) == 0 || n.neg {
		return false
	}
	save := p.i
	p.skipSpace()
	n, err := strconv.Atoi(p.word())
	if err != nil || n < 0 || n == math.MaxInt {
		p.i = save
		return false
	}
	f.around = n + 1
	return true
}

// close turns a frame into one node.
func (p *qparser) close(f *qframe) int {
	if f.brace {
		var alts []int
		for _, item := range f.items {
			alts = append(alts, item...)
		}
		if len(alts) == 1 {
			return alts[0]
		}
		return p.node(qnode{or: true, kids: alts})
	}
	var ands []int
	for _, item := range f.items {
		if len(item) == 1 {
			ands = append(ands, item[0])
		} else {
			ands = append(ands, p.node(qnode{or: true, kids: item}))
		}
	}
	if len(ands) == 1 {
		return ands[0]
	}
	return p.node(qnode{kids: ands})
}

// quoted reads a "phrase" (the closing quote may be missing).
func (p *qparser) quoted() string {
	p.i++ // the opening quote
	end := strings.IndexByte(p.s[p.i:], '"')
	if end < 0 {
		v := p.s[p.i:]
		p.i = len(p.s)
		return v
	}
	v := p.s[p.i : p.i+end]
	p.i += end + 1
	return v
}

// word reads up to a space, a quote or a bracket.
func (p *qparser) word() string {
	start := p.i
	for p.i < len(p.s) {
		r, size := utf8.DecodeRuneInString(p.s[p.i:])
		if unicode.IsSpace(r) || strings.ContainsRune(`(){}"`, r) {
			break
		}
		p.i += size
	}
	return p.s[start:p.i]
}

// leaf adds the node of one operator (field "" for plain words) and value.
func (p *qparser) leaf(field, val string) int {
	skip := func(GmailMessage) qres { return qSkip }
	words := func(text func(GmailMessage) string) int {
		want := qwords(val)
		if len(want) == 0 {
			return p.node(qnode{leaf: skip})
		}
		n := qnode{leaf: func(m GmailMessage) qres { return qbool(qphrase(qwords(text(m)), want)) }}
		if field == "" {
			n.text = want
		}
		return p.node(n)
	}
	header := func(name string) func(GmailMessage) string {
		return func(m GmailMessage) string { return m.header(name) }
	}
	switch field {
	case "":
		return words(GmailMessage.searchText)
	case "from", "to", "cc", "bcc":
		if strings.EqualFold(val, "me") {
			val = GmailAddress
		}
		return words(header(field))
	case "subject":
		return words(func(m GmailMessage) string { return m.Subject })
	case "in", "label":
		l := qlabel(val)
		switch l {
		case "anywhere":
			return p.node(qnode{leaf: skip, trashy: true})
		case "spam", "trash":
			return p.node(qnode{leaf: qhasLabel(l), trashy: true})
		}
		return p.node(qnode{leaf: qhasLabel(l)})
	case "is":
		switch strings.ToLower(val) {
		case "unread", "starred", "important":
			return p.node(qnode{leaf: qhasLabel(qlabel(val))})
		case "read":
			return p.node(qnode{leaf: func(m GmailMessage) qres { return qbool(!slices.Contains(m.Labels, "UNREAD")) }})
		}
	case "rfc822msgid": // the Message-ID, with or without its angle brackets
		id := strings.Trim(val, "<>")
		return p.node(qnode{leaf: func(m GmailMessage) qres {
			return qbool(id != "" && strings.Trim(m.MessageIDHeader(), "<>") == id)
		}})
	case "newer_than", "older_than":
		if cut, ok := qperiod(p.now, val); ok {
			return p.node(qnode{leaf: qtime(field == "newer_than", cut)})
		}
	case "after", "newer", "before", "older":
		if cut, ok := qdate(val); ok {
			return p.node(qnode{leaf: qtime(field == "after" || field == "newer", cut)})
		}
	}
	return p.node(qnode{leaf: skip})
}

// searchText is what plain words search: the subject, body, sender and recipients.
func (m GmailMessage) searchText() string {
	return strings.Join([]string{m.Subject, m.Body, m.From, m.header("To"), m.header("Cc")}, "\n")
}

// qtime matches messages received at or after cut (after) or before it.
func qtime(after bool, cut time.Time) qleaf {
	return func(m GmailMessage) qres {
		at := m.received()
		if at.IsZero() {
			return qNo
		}
		return qbool(!at.Before(cut) == after)
	}
}

var qperiodRe = regexp.MustCompile(`^([0-9]+)([dhmyDHMY])$`)

// qperiod reads a newer_than/older_than period: Gmail's d, m (months) and y, and h (hours), which Gmail takes too.
// A period longer than the clock can count back reaches the earliest time.
func qperiod(now time.Time, v string) (time.Time, bool) {
	g := qperiodRe.FindStringSubmatch(v)
	if g == nil {
		return time.Time{}, false
	}
	n, err := strconv.Atoi(g[1])
	if err != nil {
		return time.Time{}, true // more digits than an int holds
	}
	var cut time.Time
	switch strings.ToLower(g[2]) {
	case "h":
		if int64(n) > math.MaxInt64/int64(time.Hour) {
			return time.Time{}, true // past what a time.Duration holds
		}
		cut = now.Add(-time.Duration(n) * time.Hour)
	case "d":
		cut = now.AddDate(0, 0, -n)
	case "m":
		cut = now.AddDate(0, -n, 0)
	default:
		cut = now.AddDate(-n, 0, 0)
	}
	if cut.After(now) {
		return time.Time{}, true // the date arithmetic wrapped around
	}
	return cut, true
}

// gmailSearchZone is the zone Gmail reads query dates in ("midnight on that date in the PST timezone").
var gmailSearchZone = func() *time.Location {
	l, err := time.LoadLocation("America/Los_Angeles")
	if err != nil {
		return time.FixedZone("PST", -8*3600)
	}
	return l
}()

// qdate reads an after/before value: Unix seconds, yyyy/mm/dd or mm/dd/yyyy (dashes too).
func qdate(v string) (time.Time, bool) {
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		return time.Unix(n, 0), true
	}
	v = strings.ReplaceAll(v, "-", "/")
	for _, layout := range []string{"2006/1/2", "1/2/2006"} {
		if t, err := time.ParseInLocation(layout, v, gmailSearchZone); err == nil {
			return t, true
		}
	}
	return time.Time{}, false
}

// qlabel canonicalises a label as a query writes it: lower case, spaces, slashes and underscores as dashes.
func qlabel(v string) string {
	v = strings.ToLower(v)
	v = strings.NewReplacer(" ", "-", "/", "-", "_", "-").Replace(v)
	switch v {
	case "drafts":
		return "draft"
	case "chats":
		return "chat"
	}
	return v
}

// qhasLabel matches messages with the query label l.
func qhasLabel(l string) qleaf {
	return func(m GmailMessage) qres {
		return qbool(slices.ContainsFunc(m.Labels, func(id string) bool { return gmailLabelIs(id, l) }))
	}
}

// gmailLabelIs reports whether label id names the query label l, by its id or its name.
func gmailLabelIs(id, l string) bool {
	if qlabel(id) == l {
		return true
	}
	for _, x := range gmailLabels {
		if x["id"] == id && qlabel(x["name"]) == l {
			return true
		}
	}
	return false
}

// qwords splits text into lower-case words (runs of letters and digits), as Gmail matches whole words.
func qwords(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) })
}

// qphrase reports whether want appears in words as a run.
func qphrase(words, want []string) bool {
	for i := 0; i+len(want) <= len(words); i++ {
		if slices.Equal(words[i:i+len(want)], want) {
			return true
		}
	}
	return false
}

// qnear reports whether phrases a and b both occur in words with at most n words between them, in either order.
func qnear(words, a, b []string, n int) bool {
	for i := 0; i+len(a) <= len(words); i++ {
		if !slices.Equal(words[i:i+len(a)], a) {
			continue
		}
		for j := 0; j+len(b) <= len(words); j++ {
			if !slices.Equal(words[j:j+len(b)], b) {
				continue
			}
			if j >= i+len(a) && j-(i+len(a)) <= n || i >= j+len(b) && i-(j+len(b)) <= n {
				return true
			}
		}
	}
	return false
}

func qbool(b bool) qres {
	if b {
		return qYes
	}
	return qNo
}

// header returns a header's value: From, To, Subject or one of Headers (several joined by newlines).
func (m GmailMessage) header(name string) string {
	var vs []string
	for _, h := range m.headers() {
		if strings.EqualFold(h["name"], name) {
			vs = append(vs, h["value"])
		}
	}
	return strings.Join(vs, "\n")
}

// received is when Gmail received the message (internalDate): Received, or else its Date header.
func (m GmailMessage) received() time.Time {
	if !m.Received.IsZero() {
		return m.Received
	}
	t, err := mail.ParseDate(m.Date)
	if err != nil {
		return time.Time{}
	}
	return t
}
