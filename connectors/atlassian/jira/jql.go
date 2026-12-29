package jira

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

// MaxJQL bounds the caller's JQL filter, in bytes.
const MaxJQL = 2000

// maxJQLDepth bounds the nesting of parentheses and NOT in a filter.
const maxJQLDepth = 32

// JQL check errors (fixed text: the caller's JQL is never echoed).
const (
	errJQLLength    = "jql: at most 2000 bytes of valid UTF-8 without control characters"
	errJQLSyntax    = "jql: not a filter this connector accepts: clauses of a listed field, an operator and values, joined by AND, OR, NOT and parentheses"
	errJQLField     = "jql: that field is not allowed in a filter (allowed: " + allowedFieldList + ")"
	errJQLFunction  = "jql: that function is not allowed in a filter (allowed: " + allowedFunctionList + ")"
	errJQLOrder     = "jql: ORDER BY is not allowed; use the order input"
	errJQLLiteral   = "jql: a string literal is not closed or has an escape other than \\\" \\' \\\\ \\t \\n \\r \\u0020-style"
	errJQLWord      = "jql: an unquoted value may hold only letters, digits, -, _ and :; quote anything else"
	errJQLDepth     = "jql: parentheses and NOT nest too deep"
	errJQLArguments = "jql: wrong arguments: currentUser, currentLogin, lastLogin, now and the sprint functions take none, startOf/endOf functions at most a date offset such as -1d, membersOf one group name"
	errJQLSprint    = "jql: sprint takes only openSprints(), closedSprints(), futureSprints() or EMPTY"
)

// allowedFields are the fields a filter may test, lower-case to their canonical spelling. They describe the issue
// itself. Fields that name other issues, saved filters, other projects or app sub-queries (project, issue, issuekey,
// key, id, parent, filter, savedFilter, request, issueFunction, "Epic Link", "Parent Link", custom fields) are left
// out: a predicate on them is an oracle on what the confined search can't return. Components, versions and sprints
// by name or id are project or board objects of possibly other projects, so they are out too (sprint is allowed with
// the sprint functions only).
var allowedFields = map[string]string{
	"assignee": "assignee", "comment": "comment", "created": "created", "createddate": "createdDate",
	"creator": "creator", "description": "description", "due": "due", "duedate": "dueDate",
	"environment": "environment", "issuetype": "issuetype", "labels": "labels", "priority": "priority",
	"reporter": "reporter", "resolution": "resolution", "resolutiondate": "resolutionDate", "resolved": "resolved",
	"sprint": "sprint", "status": "status", "statuscategory": "statusCategory", "summary": "summary", "text": "text",
	"type": "type", "updated": "updated", "updateddate": "updatedDate", "watcher": "watcher",
}

const allowedFieldList = "assignee, comment, created, creator, description, due, environment, issuetype, labels, priority, " +
	"reporter, resolution, resolutiondate, resolved, sprint, status, statusCategory, summary, text, type, updated, watcher"

// allowedFunctions are the functions a value may call: dates, the account and groups, and the sprint sets. None takes
// a query, an issue or a filter.
var allowedFunctions = map[string]string{
	"currentuser": "currentUser", "currentlogin": "currentLogin", "lastlogin": "lastLogin", "now": "now",
	"startofday": "startOfDay", "endofday": "endOfDay", "startofweek": "startOfWeek", "endofweek": "endOfWeek",
	"startofmonth": "startOfMonth", "endofmonth": "endOfMonth", "startofyear": "startOfYear", "endofyear": "endOfYear",
	"membersof":   "membersOf",
	"opensprints": "openSprints", "closedsprints": "closedSprints", "futuresprints": "futureSprints",
}

const allowedFunctionList = "currentUser, currentLogin, lastLogin, now, startOf/endOf Day, Week, Month or Year, membersOf, " +
	"openSprints, closedSprints, futureSprints"

var sprintFunctions = map[string]bool{"openSprints": true, "closedSprints": true, "futureSprints": true}

// jqlKeywords are JQL words the filter grammar gives a meaning; none is a value.
var jqlKeywords = map[string]bool{"and": true, "or": true, "not": true, "in": true, "is": true, "order": true, "by": true,
	"empty": true, "null": true}

var jqlOperators = map[string]bool{"=": true, "!=": true, ">": true, ">=": true, "<": true, "<=": true, "~": true, "!~": true}

// CheckJQL parses the caller's JQL filter with an allow-list grammar and returns it re-rendered, the only form the
// search sends (buildJQL wraps it as "project = <id> AND (<filter>)"):
//
//	filter  := or
//	or      := and {OR and}
//	and     := not {AND not}
//	not     := NOT not | "(" or ")" | clause
//	clause  := field op value | field [NOT] IN (list | function) | field IS [NOT] (EMPTY | NULL)
//	value   := word | "literal" | 'literal' | function | EMPTY | NULL
//	function := name "(" [word-or-literal {, word-or-literal}] ")"
//
// field is one of allowedFields, name one of allowedFunctions, op one of = != > >= < <= ~ !~. A word holds only
// ASCII letters, digits, '-', '_' and ':'; anything else must be a literal, whose escapes (\" \' \\ \t \n \r
// \<space> \uXXXX) are decoded and re-escaped. The input is valid UTF-8 of at most MaxJQL bytes without control
// characters (tab, LF and CR aside). ORDER BY is refused (the order input orders).
//
// Functions take the arguments Jira defines: none for currentUser, currentLogin, lastLogin, now and the sprint
// functions; at most one relative date offset (-1d, 2w, "+3M") for startOf*/endOf*; one group name for membersOf.
//
// So the filter can't leave its parentheses (the result set stays the project's; IssueSearch also drops any item
// outside it), and its predicates can only look at the issue's own fields: no field or function names another issue,
// a saved filter, another project or a sub-query. The message is fixed text.
//
// One residual oracle remains, on names rather than issue data: Jira answers 400 to a value it doesn't know (a
// status, issue type, priority, resolution, user or group name) and 200 to one it knows, so a caller can test
// whether a name exists on the site. Users, groups, priorities and resolutions are site-wide, but in team-managed
// projects on Cloud statuses and issue types belong to one project, so this can confirm that some other project
// has a status or issue type of a given name. The 400 is reported as fixed text (IssueSearch), never Jira's
// message; answering it as an empty page would close the oracle but hide every mistyped filter as "no issues".
func CheckJQL(s string) (rendered, msg string, ok bool) {
	if len(s) > MaxJQL || !utf8.ValidString(s) {
		return "", errJQLLength, false
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; c < 0x20 && c != '\t' && c != '\n' && c != '\r' || c == 0x7f {
			return "", errJQLLength, false
		}
	}
	toks, msg := lexJQL(s)
	if msg != "" {
		return "", msg, false
	}
	if len(toks) == 0 {
		return "", "", true
	}
	p := &jqlParser{toks: toks}
	if msg := p.or(0); msg != "" {
		return "", msg, false
	}
	if p.pos != len(p.toks) {
		if t := p.toks[p.pos]; t.kind == tokWord && strings.EqualFold(t.text, "order") {
			return "", errJQLOrder, false
		}
		return "", errJQLSyntax, false
	}
	return strings.Join(p.out, " "), "", true
}

// Token kinds.
const (
	tokWord    = 'w' // bare word
	tokLiteral = 's' // decoded string literal
	tokPunct   = 'p' // ( ) ,
	tokOp      = 'o' // comparison operator
)

type jqlToken struct {
	kind byte
	text string
}

// lexJQL splits a filter into tokens; it refuses any character outside the grammar.
func lexJQL(s string) ([]jqlToken, string) {
	var toks []jqlToken
	for i := 0; i < len(s); {
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		case c == '"' || c == '\'':
			text, end, ok := readLiteral(s, i)
			if !ok {
				return nil, errJQLLiteral
			}
			toks = append(toks, jqlToken{tokLiteral, text})
			i = end + 1
		case c == '(' || c == ')' || c == ',':
			toks = append(toks, jqlToken{tokPunct, string(c)})
			i++
		case c == '=' || c == '!' || c == '<' || c == '>' || c == '~':
			j := i + 1
			if j < len(s) && (s[j] == '=' || s[j] == '~') {
				j++
			}
			if !jqlOperators[s[i:j]] {
				return nil, errJQLSyntax
			}
			toks = append(toks, jqlToken{tokOp, s[i:j]})
			i = j
		case isWordByte(c):
			j := i
			for j < len(s) && isWordByte(s[j]) {
				j++
			}
			toks = append(toks, jqlToken{tokWord, s[i:j]})
			i = j
		default:
			return nil, errJQLWord
		}
	}
	return toks, ""
}

// isWordByte reports a byte of a bare JQL word. Every one is an ordinary character to Jira's lexer too (none is
// reserved), so a word means the same to both.
func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == ':'
}

// readLiteral decodes the literal opened at s[i]: its text, the index of its closing quote, and whether it is closed
// with valid escapes only.
func readLiteral(s string, i int) (string, int, bool) {
	q := s[i]
	var b strings.Builder
	for j := i + 1; j < len(s); j++ {
		c := s[j]
		switch {
		case c == q:
			return b.String(), j, true
		case c != '\\':
			b.WriteByte(c)
			continue
		}
		if j+1 >= len(s) {
			return "", 0, false
		}
		j++
		switch s[j] {
		case '"', '\'', '\\', ' ':
			b.WriteByte(s[j])
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'u':
			if j+4 >= len(s) {
				return "", 0, false
			}
			n, err := strconv.ParseUint(s[j+1:j+5], 16, 16)
			r := rune(n)
			if err != nil || utf8.RuneLen(r) < 0 || r < 0x20 && r != '\t' && r != '\n' && r != '\r' || r == 0x7f {
				return "", 0, false
			}
			b.WriteRune(r)
			j += 4
		default:
			return "", 0, false
		}
	}
	return "", 0, false
}

// quoteLiteral renders a decoded literal for Jira: double quotes, with the escapes Jira reads.
func quoteLiteral(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for i := 0; i < len(s); i++ {
		switch c := s[i]; c {
		case '"', '\\':
			b.WriteByte('\\')
			b.WriteByte(c)
		case '\t':
			b.WriteString(`\t`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(c)
		}
	}
	b.WriteByte('"')
	return b.String()
}

// jqlParser parses tokens and collects the rendered filter, one token per entry.
type jqlParser struct {
	toks []jqlToken
	pos  int
	out  []string
}

func (p *jqlParser) peek() (jqlToken, bool) {
	if p.pos >= len(p.toks) {
		return jqlToken{}, false
	}
	return p.toks[p.pos], true
}

// keyword consumes the keyword k (any case) and renders it in upper case.
func (p *jqlParser) keyword(k string) bool {
	if t, ok := p.peek(); ok && t.kind == tokWord && strings.EqualFold(t.text, k) {
		p.pos++
		p.out = append(p.out, strings.ToUpper(k))
		return true
	}
	return false
}

func (p *jqlParser) punct(s string) bool {
	if t, ok := p.peek(); ok && t.kind == tokPunct && t.text == s {
		p.pos++
		p.out = append(p.out, s)
		return true
	}
	return false
}

func (p *jqlParser) or(depth int) string {
	if msg := p.and(depth); msg != "" {
		return msg
	}
	for p.keyword("or") {
		if msg := p.and(depth); msg != "" {
			return msg
		}
	}
	return ""
}

func (p *jqlParser) and(depth int) string {
	if msg := p.not(depth); msg != "" {
		return msg
	}
	for p.keyword("and") {
		if msg := p.not(depth); msg != "" {
			return msg
		}
	}
	return ""
}

func (p *jqlParser) not(depth int) string {
	if depth > maxJQLDepth {
		return errJQLDepth
	}
	if p.keyword("not") {
		return p.not(depth + 1)
	}
	if p.punct("(") {
		if msg := p.or(depth + 1); msg != "" {
			return msg
		}
		if !p.punct(")") {
			return errJQLSyntax
		}
		return ""
	}
	return p.clause()
}

func (p *jqlParser) clause() string {
	t, ok := p.peek()
	if !ok || t.kind != tokWord {
		return errJQLSyntax
	}
	lower := strings.ToLower(t.text)
	if lower == "order" {
		return errJQLOrder
	}
	field, allowed := allowedFields[lower]
	if !allowed {
		return errJQLField
	}
	p.pos++
	p.out = append(p.out, field)
	sprint := field == "sprint"
	switch {
	case p.keyword("is"):
		p.keyword("not")
		if !p.keyword("empty") && !p.keyword("null") {
			return errJQLSyntax
		}
		return ""
	case p.keyword("not"):
		if !p.keyword("in") {
			return errJQLSyntax
		}
		return p.list(sprint)
	case p.keyword("in"):
		return p.list(sprint)
	}
	op, ok := p.peek()
	if !ok || op.kind != tokOp {
		return errJQLSyntax
	}
	p.pos++
	p.out = append(p.out, op.text)
	return p.value(sprint)
}

// list parses the operand of IN: a parenthesised list of values or one function.
func (p *jqlParser) list(sprint bool) string {
	if !p.punct("(") {
		return p.function(sprint)
	}
	for {
		if msg := p.value(sprint); msg != "" {
			return msg
		}
		if p.punct(")") {
			return ""
		}
		if !p.punct(",") {
			return errJQLSyntax
		}
	}
}

// value parses one operand. A sprint takes only the sprint functions or EMPTY.
func (p *jqlParser) value(sprint bool) string {
	t, ok := p.peek()
	if !ok {
		return errJQLSyntax
	}
	if t.kind == tokWord && (strings.EqualFold(t.text, "empty") || strings.EqualFold(t.text, "null")) {
		p.pos++
		p.out = append(p.out, strings.ToUpper(t.text))
		return ""
	}
	if p.pos+1 < len(p.toks) && t.kind == tokWord && p.toks[p.pos+1] == (jqlToken{tokPunct, "("}) {
		return p.function(sprint)
	}
	if sprint {
		return errJQLSprint
	}
	return p.scalar()
}

// scalar parses a word or a literal (a value, or a function's argument).
func (p *jqlParser) scalar() string {
	t, ok := p.peek()
	switch {
	case !ok:
		return errJQLSyntax
	case t.kind == tokLiteral:
		p.out = append(p.out, quoteLiteral(t.text))
	case t.kind == tokWord && !jqlKeywords[strings.ToLower(t.text)]:
		p.out = append(p.out, t.text)
	case t.kind == tokWord && strings.EqualFold(t.text, "order"):
		return errJQLOrder
	default:
		return errJQLSyntax
	}
	p.pos++
	return ""
}

// function parses an allowed function call; its arguments are words and literals.
func (p *jqlParser) function(sprint bool) string {
	t, ok := p.peek()
	if !ok || t.kind != tokWord {
		return errJQLSyntax
	}
	name, allowed := allowedFunctions[strings.ToLower(t.text)]
	if !allowed {
		return errJQLFunction
	}
	if sprint != sprintFunctions[name] {
		if sprint {
			return errJQLSprint
		}
		return errJQLFunction
	}
	p.pos++
	if !p.punct("(") {
		return errJQLSyntax
	}
	// Render name( without a space: Jira reads "name (" the same, but the canonical form is one token.
	p.out[len(p.out)-1] = name + "("
	if p.punct(")") {
		if functionArity[name] == arityOne {
			return errJQLArguments
		}
		p.joinLast()
		return ""
	}
	arg, ok := p.peek()
	if !ok || !functionArgOK(name, arg) {
		return errJQLArguments
	}
	if msg := p.scalar(); msg != "" {
		return msg
	}
	if !p.punct(")") {
		return errJQLArguments
	}
	return ""
}

// Function arities.
const (
	arityNone     = iota // no argument
	arityOptional        // at most one relative date offset
	arityOne             // exactly one name
)

// functionArity is each allowed function's arity (canonical names; absent is arityNone).
var functionArity = map[string]int{
	"startOfDay": arityOptional, "endOfDay": arityOptional, "startOfWeek": arityOptional, "endOfWeek": arityOptional,
	"startOfMonth": arityOptional, "endOfMonth": arityOptional, "startOfYear": arityOptional, "endOfYear": arityOptional,
	"membersOf": arityOne,
}

// dateOffsetRE is a relative date offset, as startOf*/endOf* take it.
var dateOffsetRE = regexp.MustCompile(`^[+-]?[0-9]{1,6}[ymMwdhs]?$`)

// functionArgOK reports whether t may be the one argument of name.
func functionArgOK(name string, t jqlToken) bool {
	if t.kind != tokWord && t.kind != tokLiteral {
		return false
	}
	switch functionArity[name] {
	case arityOptional:
		return dateOffsetRE.MatchString(t.text)
	case arityOne:
		return t.text != "" && (t.kind != tokWord || !jqlKeywords[strings.ToLower(t.text)])
	}
	return false
}

// joinLast joins the last two rendered tokens ("name(" and ")").
func (p *jqlParser) joinLast() {
	n := len(p.out)
	p.out[n-2] += p.out[n-1]
	p.out = p.out[:n-1]
}

// Orders a search may ask for.
var searchOrders = map[string]string{
	"":             "updated DESC",
	"updated_desc": "updated DESC",
	"updated_asc":  "updated ASC",
	"created_desc": "created DESC",
	"created_asc":  "created ASC",
}

// Involvements are the account's relations to an issue a search or a watch may select by (atlassian.jira.issue.search's
// involvement, atlassian.jira.issue.changed's argument): a fixed set, each rendered to a fixed JQL fragment, so no JQL from
// a caller reaches a watch and policy sees one of four words.
const (
	InvolvementAssignee  = "assignee"
	InvolvementReporter  = "reporter"
	InvolvementWatcher   = "watcher"
	InvolvementMentioned = "mentioned"
)

// involvementJQL is each involvement's JQL fragment. "comment ~ currentUser()" is Jira Cloud's search for comments
// that mention the account (its mention markup names the accountId); Data Center has no such search, so the
// connector refuses mentioned there. Mentions in descriptions are not covered, and Cloud's index misses mentions
// written in the new issue view (JRACLOUD-72207), so the search can miss them; the watch doesn't use this fragment
// (InvolvementPollJQL).
var involvementJQL = map[string]string{
	InvolvementAssignee:  "assignee = currentUser()",
	InvolvementReporter:  "reporter = currentUser()",
	InvolvementWatcher:   "watcher = currentUser()",
	InvolvementMentioned: "comment ~ currentUser()",
}

// InvolvementPollJQL returns the fragment atlassian.jira.issue.changed's poll uses for an involvement (the manifest's
// variants; TestInvolvementVariants): InvolvementJQL's, and for assignee and reporter also the issues whose field
// changed away from the account since the cursor, so the poll sees an issue leave (IssueChanged). The fragment holds
// the {cursor.since} placeholder the broker fills. Mentioned's is "": Jira Cloud's "comment ~ currentUser()" misses
// mentions written in the new issue view (JRACLOUD-72207), so its poll reads every updated issue and Normalize keeps
// the ones whose comments mention the account.
func InvolvementPollJQL(involvement string) (string, bool) {
	f, ok := involvementJQL[involvement]
	if involvement == InvolvementMentioned {
		return "", ok // Normalize selects (mentionsAccount): the JQL misses new-view mentions
	}
	if ok && (involvement == InvolvementAssignee || involvement == InvolvementReporter) {
		f = "(" + f + " OR " + involvement + ` CHANGED FROM currentUser() AFTER "{cursor.since}")`
	}
	return f, ok
}

// InvolvementJQL returns an involvement's fixed JQL fragment.
func InvolvementJQL(involvement string) (string, bool) {
	f, ok := involvementJQL[involvement]
	return f, ok
}

// buildJQL returns the search's JQL: the project clause (when a project is named), the involvement's fragment, the
// filter CheckJQL rendered in parentheses, and the order. With none of the three it is "" (an unbounded search,
// which the caller refuses: Jira Cloud refuses it too).
func buildJQL(project, involvement, filter, order string) string {
	var cl []string
	if project != "" {
		cl = append(cl, "project = "+project)
	}
	if involvement != "" {
		f, ok := involvementJQL[involvement]
		if !ok {
			return "" // never a broader search than asked: the caller refuses an empty JQL
		}
		cl = append(cl, f)
	}
	if filter != "" {
		cl = append(cl, "("+filter+")")
	}
	if len(cl) == 0 {
		return ""
	}
	return strings.Join(cl, " AND ") + " ORDER BY " + searchOrders[order]
}
