package fakes

import (
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// A JQL subset for the Jira fake: enough for the connector's searches and its watch kind's poll.
//
//	query   := [or] [ORDER BY field [ASC|DESC] {, field [ASC|DESC]}]
//	or      := and {OR and}
//	and     := not {AND not}
//	not     := [NOT] primary
//	primary := "(" or ")" | field op value | field [NOT] IN "(" value {, value} ")" | field IS [NOT] EMPTY
//	         | field CHANGED [FROM value] [TO value] [AFTER value] [BEFORE value]
//	op      := = | != | > | >= | < | <= | ~ | !~
//
// CHANGED takes assignee, reporter and status (Jira's history search also takes fix version, priority and
// resolution) and matches an issue whose changelog has an entry for the field within the dates, from and to the
// values given; AFTER and BEFORE take the date values below.
// Fields: project, key (issuekey), id, status, statusCategory, labels, assignee, reporter, watcher, type
// (issuetype), priority, resolution, summary, description, comment, text, created, updated. Values are words,
// "quoted" or 'quoted' strings with backslash escapes, numbers, currentUser(), and for dates "yyyy-MM-dd[ HH:mm]" or
// "yyyy/MM/dd[ HH:mm]" in the account's time zone, or relative "-5m", "-2h", "-1d", "-1w". Anything else is a 400,
// as Jira answers. "comment ~ currentUser()" (and text ~) finds the issues whose comments mention the account, as
// Jira Cloud's mention markup writes it ("[~accountid:<id>]"; on Data Center "[~<name>]"), except in a comment
// written in the new issue view (jiraCommentState.Untokenized), as Jira Cloud's index misses those.

type jqlTok struct {
	kind byte // 'w' word, 's' string, 'p' punctuation or operator
	text string
}

var errJQL = errors.New("jql")

func jqlLex(s string) ([]jqlTok, error) {
	var out []jqlTok
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			var b strings.Builder
			j := i + 1
			for ; j < len(s) && s[j] != c; j++ {
				if s[j] == '\\' && j+1 < len(s) {
					j++
				}
				b.WriteByte(s[j])
			}
			if j >= len(s) {
				return nil, fmt.Errorf("%w: unterminated string", errJQL)
			}
			out = append(out, jqlTok{'s', b.String()})
			i = j + 1
		case strings.ContainsRune("(),", rune(c)):
			out = append(out, jqlTok{'p', string(c)})
			i++
		case strings.ContainsRune("=!<>~", rune(c)):
			j := i + 1
			if j < len(s) && strings.ContainsRune("=~", rune(s[j])) {
				j++
			}
			out = append(out, jqlTok{'p', s[i:j]})
			i = j
		default:
			j := i
			for j < len(s) && !strings.ContainsRune(" \t\r\n\"'(),=!<>~", rune(s[j])) {
				j++
			}
			if j == i {
				return nil, fmt.Errorf("%w: unexpected %q", errJQL, c)
			}
			out = append(out, jqlTok{'w', s[i:j]})
			i = j
		}
	}
	return out, nil
}

// jqlNode is a parsed condition.
type jqlNode struct {
	op       string // and, or, not, clause
	kids     []*jqlNode
	field    string
	cmp      string // = != > >= < <= ~ !~ in notin empty notempty changed
	values   []string
	function []bool // per value: currentUser()
	// changed: the predicates of a CHANGED clause by keyword (from, to, after, before), each a value and whether it
	// is currentUser().
	changed map[string]jqlValue
}

type jqlValue struct {
	text string
	fn   bool
}

type jqlOrder struct {
	field string
	desc  bool
}

type jqlQuery struct {
	where *jqlNode
	order []jqlOrder
}

type jqlParser struct {
	toks []jqlTok
	pos  int
}

func (p *jqlParser) peek() (jqlTok, bool) {
	if p.pos >= len(p.toks) {
		return jqlTok{}, false
	}
	return p.toks[p.pos], true
}

func (p *jqlParser) keyword(k string) bool {
	if t, ok := p.peek(); ok && t.kind == 'w' && strings.EqualFold(t.text, k) {
		p.pos++
		return true
	}
	return false
}

func (p *jqlParser) punct(s string) bool {
	if t, ok := p.peek(); ok && t.kind == 'p' && t.text == s {
		p.pos++
		return true
	}
	return false
}

func parseJQL(s string) (*jqlQuery, error) {
	toks, err := jqlLex(s)
	if err != nil {
		return nil, err
	}
	p := &jqlParser{toks: toks}
	q := &jqlQuery{}
	if t, ok := p.peek(); ok && (t.kind != 'w' || !strings.EqualFold(t.text, "order")) {
		if q.where, err = p.or(); err != nil {
			return nil, err
		}
	}
	if p.keyword("order") {
		if !p.keyword("by") {
			return nil, fmt.Errorf("%w: ORDER without BY", errJQL)
		}
		for {
			t, ok := p.peek()
			if !ok || t.kind != 'w' {
				return nil, fmt.Errorf("%w: ORDER BY needs a field", errJQL)
			}
			p.pos++
			o := jqlOrder{field: strings.ToLower(t.text)}
			if p.keyword("desc") {
				o.desc = true
			} else {
				p.keyword("asc")
			}
			q.order = append(q.order, o)
			if !p.punct(",") {
				break
			}
		}
	}
	if p.pos != len(p.toks) {
		return nil, fmt.Errorf("%w: unexpected input after the query", errJQL)
	}
	return q, nil
}

func (p *jqlParser) or() (*jqlNode, error) {
	n, err := p.and()
	if err != nil {
		return nil, err
	}
	for p.keyword("or") {
		m, err := p.and()
		if err != nil {
			return nil, err
		}
		n = &jqlNode{op: "or", kids: []*jqlNode{n, m}}
	}
	return n, nil
}

func (p *jqlParser) and() (*jqlNode, error) {
	n, err := p.not()
	if err != nil {
		return nil, err
	}
	for p.keyword("and") {
		m, err := p.not()
		if err != nil {
			return nil, err
		}
		n = &jqlNode{op: "and", kids: []*jqlNode{n, m}}
	}
	return n, nil
}

func (p *jqlParser) not() (*jqlNode, error) {
	if p.keyword("not") {
		n, err := p.primary()
		if err != nil {
			return nil, err
		}
		return &jqlNode{op: "not", kids: []*jqlNode{n}}, nil
	}
	return p.primary()
}

var jqlFields = map[string]string{
	"project": "project", "key": "key", "issuekey": "key", "id": "id", "status": "status",
	"statuscategory": "statuscategory", "labels": "labels", "assignee": "assignee", "reporter": "reporter",
	"type": "type", "issuetype": "type", "priority": "priority", "resolution": "resolution", "summary": "summary",
	"description": "description", "text": "text", "created": "created", "updated": "updated",
	"watcher": "watcher", "comment": "comment", "parent": "parent",
}

func (p *jqlParser) primary() (*jqlNode, error) {
	if p.punct("(") {
		n, err := p.or()
		if err != nil {
			return nil, err
		}
		if !p.punct(")") {
			return nil, fmt.Errorf("%w: missing )", errJQL)
		}
		return n, nil
	}
	t, ok := p.peek()
	if !ok || t.kind == 'p' {
		return nil, fmt.Errorf("%w: expected a field", errJQL)
	}
	field, known := jqlFields[strings.ToLower(t.text)]
	if !known {
		return nil, fmt.Errorf("%w: field %q does not exist or you do not have permission to view it", errJQL, t.text)
	}
	p.pos++
	n := &jqlNode{op: "clause", field: field}
	switch {
	case p.keyword("changed"):
		return n, p.changedClause(n)
	case p.keyword("is"):
		n.cmp = "empty"
		if p.keyword("not") {
			n.cmp = "notempty"
		}
		if !p.keyword("empty") && !p.keyword("null") {
			return nil, fmt.Errorf("%w: IS needs EMPTY", errJQL)
		}
		return n, nil
	case p.keyword("not"):
		if !p.keyword("in") {
			return nil, fmt.Errorf("%w: NOT needs IN here", errJQL)
		}
		n.cmp = "notin"
		return n, p.list(n)
	case p.keyword("in"):
		n.cmp = "in"
		return n, p.list(n)
	}
	op, ok := p.peek()
	if !ok || op.kind != 'p' || !slices.Contains([]string{"=", "!=", ">", ">=", "<", "<=", "~", "!~"}, op.text) {
		return nil, fmt.Errorf("%w: expected an operator", errJQL)
	}
	p.pos++
	n.cmp = op.text
	return n, p.value(n)
}

// changedClause parses the predicates of a CHANGED clause.
func (p *jqlParser) changedClause(n *jqlNode) error {
	if !slices.Contains([]string{"assignee", "reporter", "status"}, n.field) {
		return fmt.Errorf("%w: field %s does not support searching history", errJQL, n.field)
	}
	n.cmp, n.changed = "changed", map[string]jqlValue{}
	for {
		t, ok := p.peek()
		if !ok || t.kind != 'w' {
			return nil
		}
		kw := strings.ToLower(t.text)
		if !slices.Contains([]string{"from", "to", "after", "before"}, kw) {
			return nil
		}
		if _, dup := n.changed[kw]; dup {
			return fmt.Errorf("%w: %s given twice", errJQL, kw)
		}
		p.pos++
		var v jqlNode
		if err := p.value(&v); err != nil {
			return err
		}
		n.changed[kw] = jqlValue{text: v.values[0], fn: v.function[0]}
	}
}

func (p *jqlParser) list(n *jqlNode) error {
	if !p.punct("(") {
		return fmt.Errorf("%w: IN needs a list", errJQL)
	}
	for {
		if err := p.value(n); err != nil {
			return err
		}
		if p.punct(")") {
			return nil
		}
		if !p.punct(",") {
			return fmt.Errorf("%w: bad list", errJQL)
		}
	}
}

func (p *jqlParser) value(n *jqlNode) error {
	t, ok := p.peek()
	if !ok || t.kind == 'p' {
		return fmt.Errorf("%w: expected a value", errJQL)
	}
	p.pos++
	fn := false
	if t.kind == 'w' && p.punct("(") {
		if !strings.EqualFold(t.text, "currentUser") || !p.punct(")") {
			return fmt.Errorf("%w: unknown function", errJQL)
		}
		fn = true
	}
	n.values = append(n.values, t.text)
	n.function = append(n.function, fn)
	return nil
}

// jqlEnv is what a query is evaluated against.
type jqlEnv struct {
	now  time.Time
	tz   *time.Location
	user string // the account's handle (currentUser())
	j    *Jira
}

var relativeRE = regexp.MustCompile(`^([-+]?)(\d+)([mhdw])$`)

// jqlTime parses a JQL date value.
func (e jqlEnv) jqlTime(v string) (time.Time, error) {
	if m := relativeRE.FindStringSubmatch(strings.TrimSpace(v)); m != nil {
		n, _ := strconv.Atoi(m[2])
		unit := map[string]time.Duration{"m": time.Minute, "h": time.Hour, "d": 24 * time.Hour, "w": 7 * 24 * time.Hour}[m[3]]
		d := time.Duration(n) * unit
		if m[1] == "-" {
			d = -d
		}
		return e.now.Add(d), nil
	}
	for _, layout := range []string{"2006-01-02 15:04", "2006/01/02 15:04", "2006-01-02", "2006/01/02"} {
		if t, err := time.ParseInLocation(layout, v, e.tz); err == nil {
			return t, nil
		}
	}
	return time.Time{}, fmt.Errorf("%w: date value %q for field is invalid", errJQL, v)
}

func (e jqlEnv) match(n *jqlNode, is *jiraIssueState) (bool, error) {
	if n == nil {
		return true, nil
	}
	switch n.op {
	case "and", "or":
		a, err := e.match(n.kids[0], is)
		if err != nil {
			return false, err
		}
		if n.op == "and" && !a || n.op == "or" && a {
			return a, nil
		}
		return e.match(n.kids[1], is)
	case "not":
		a, err := e.match(n.kids[0], is)
		return !a, err
	}
	return e.clause(n, is)
}

func (e jqlEnv) clause(n *jqlNode, is *jiraIssueState) (bool, error) {
	// Dates.
	if n.field == "created" || n.field == "updated" {
		at := is.Created
		if n.field == "updated" {
			at = is.Updated
		}
		if len(n.values) != 1 {
			return false, fmt.Errorf("%w: one date expected", errJQL)
		}
		t, err := e.jqlTime(n.values[0])
		if err != nil {
			return false, err
		}
		switch n.cmp {
		case ">=":
			return !at.Before(t), nil
		case ">":
			return at.After(t), nil
		case "<=":
			return !at.After(t), nil
		case "<":
			return at.Before(t), nil
		case "=":
			return at.Equal(t), nil
		}
		return false, fmt.Errorf("%w: operator %s is not supported for dates", errJQL, n.cmp)
	}
	if n.cmp == "changed" {
		return e.changed(n, is)
	}
	have := e.values(n.field, is)
	switch n.cmp {
	case "empty":
		return len(have) == 0, nil
	case "notempty":
		return len(have) > 0, nil
	case "~", "!~":
		hit := false
		for _, h := range have {
			for i, v := range n.values {
				if n.function[i] {
					// currentUser() in a text search: a mention of the account.
					u := e.j.users[e.user]
					if strings.Contains(h, "[~accountid:"+u.AccountID+"]") || (u.Name != "" && strings.Contains(h, "[~"+u.Name+"]")) {
						hit = true
					}
					continue
				}
				if strings.Contains(strings.ToLower(h), strings.ToLower(v)) {
					hit = true
				}
			}
		}
		return hit == (n.cmp == "~"), nil
	}
	want := make([]string, len(n.values))
	for i, v := range n.values {
		if n.function[i] {
			v = e.user
		}
		want[i] = e.normalise(n.field, v)
	}
	hit := false
	for _, h := range have {
		if slices.Contains(want, h) {
			hit = true
		}
	}
	switch n.cmp {
	case "=", "in":
		return hit, nil
	case "!=", "notin":
		return !hit, nil
	}
	return false, fmt.Errorf("%w: operator %s is not supported for %s", errJQL, n.cmp, n.field)
}

// changed evaluates a CHANGED clause against the issue's changelog. Changelog items of users hold handles and
// those of statuses ids, the forms values and normalise use.
func (e jqlEnv) changed(n *jqlNode, is *jiraIssueState) (bool, error) {
	var after, before time.Time
	var err error
	if v, ok := n.changed["after"]; ok {
		if after, err = e.jqlTime(v.text); err != nil {
			return false, err
		}
	}
	if v, ok := n.changed["before"]; ok {
		if before, err = e.jqlTime(v.text); err != nil {
			return false, err
		}
	}
	want := func(kw string, have *string) bool {
		v, ok := n.changed[kw]
		if !ok {
			return true
		}
		s := v.text
		if v.fn {
			s = e.user
		}
		return have != nil && strings.ToLower(*have) == e.normalise(n.field, s)
	}
	for _, h := range is.Histories {
		if !after.IsZero() && h.Created.Before(after) || !before.IsZero() && !h.Created.Before(before) {
			continue
		}
		for _, it := range h.Items {
			if it.Field == n.field && want("from", it.From) && want("to", it.To) {
				return true, nil
			}
		}
	}
	return false, nil
}

// values returns an issue's values of a field in the form normalise gives query values.
func (e jqlEnv) values(field string, is *jiraIssueState) []string {
	one := func(s string) []string {
		if s == "" {
			return nil
		}
		return []string{strings.ToLower(s)}
	}
	switch field {
	case "project":
		return one(is.ProjectID)
	case "key":
		return one(is.Key)
	case "id":
		return one(is.ID)
	case "parent":
		if par := e.j.find(is.Parent); is.Parent != "" && par != nil {
			return []string{par.ID, strings.ToLower(par.Key)}
		}
		return nil
	case "status":
		return one(is.Status)
	case "statuscategory":
		return one(jiraStatuses[is.Status].category)
	case "labels":
		out := []string{}
		for _, l := range is.Labels {
			out = append(out, strings.ToLower(l))
		}
		return out
	case "assignee":
		return one(is.Assignee)
	case "reporter":
		return one(is.Reporter)
	case "watcher":
		out := []string{}
		for _, w := range is.Watchers {
			out = append(out, strings.ToLower(w))
		}
		return out
	case "comment":
		out := []string{}
		for _, c := range is.Comments {
			out = append(out, c.indexed())
		}
		return out
	case "type":
		return one(is.Type)
	case "priority":
		return one(is.Priority)
	case "resolution":
		return one(is.Resolution)
	case "summary":
		return []string{is.Summary}
	case "description":
		return []string{is.Description}
	case "text":
		out := []string{is.Summary, is.Description}
		for _, c := range is.Comments {
			out = append(out, c.indexed())
		}
		return out
	}
	return nil
}

// normalise maps a query value to the form values returns: project keys and status names to ids, users to handles.
func (e jqlEnv) normalise(field, v string) string {
	v = strings.TrimFunc(v, unicode.IsSpace)
	switch field {
	case "project":
		for _, p := range e.j.projects {
			if strings.EqualFold(p.Key, v) || p.ID == v {
				return p.ID
			}
		}
	case "status":
		for id, s := range jiraStatuses {
			if strings.EqualFold(s.name, v) || id == v {
				return id
			}
		}
	case "assignee", "reporter", "watcher":
		for h, u := range e.j.users {
			if u.AccountID == v || strings.EqualFold(u.Name, v) {
				return h
			}
		}
	}
	return strings.ToLower(v)
}

// JiraJQLConfined parses jql with the fake's JQL grammar and reports whether it parsed and, if so, whether its
// condition is "project = <project> AND <rest>" with the project clause at the top level, so no part of rest can
// widen it. The connector's tests use it to tie its JQL checker to a second grammar.
func JiraJQLConfined(jql, project string) (parsed, confined bool) {
	q, err := parseJQL(jql)
	if err != nil {
		return false, false
	}
	w := q.where
	if w == nil || w.op != "and" || len(w.kids) != 2 {
		return true, w != nil && isProjectClause(w, project)
	}
	return true, isProjectClause(w.kids[0], project)
}

func isProjectClause(n *jqlNode, project string) bool {
	return n.op == "clause" && n.field == "project" && n.cmp == "=" && len(n.values) == 1 && n.values[0] == project &&
		!n.function[0]
}
