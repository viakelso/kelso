package manifest

import (
	"slices"
	"strings"
	"unicode/utf8"
)

// A raw GraphQL read the broker checks itself (31 The broker classifies too). The broker carries no
// schema and no GraphQL library (its dependency budget), so it reads a request body's document with the small lexer
// below, which follows the GraphQL spec's lexical grammar (October 2021, plus the \u{…} escape of the working draft)
// and fails closed on anything it doesn't know. A document is a read only when every definition in it is a query
// (the `{ … }` shorthand or `query`) or a fragment: a mutation, a subscription or any other definition (a type
// system definition, an extension) anywhere in the document makes it a non-read, whichever operation operationName
// selects. Names are compared without the document's structure, so the check over-counts: a name token anywhere
// (a field, an alias, an argument, a variable, a fragment's name) that a sensitive root names, or that a query
// pattern classifying a write names, makes the document a non-read. Pinned queries stay as they are (PinnedQuery);
// this covers the rest.

// QueryOnly reports whether a raw GraphQL request is a read the broker can run under a read class: its URL query,
// encoding, content type and body pass the shape checks of CheckDocument (one JSON object with query,
// operationName and variables, no extensions or persisted-query hash), and its document holds only queries and
// fragments and names no sensitive root nor a root of a query pattern that classifies a write.
func (m *Manifest) QueryOnly(contentType, contentEncoding, rawQuery string, body []byte) bool {
	if m.GraphQL == nil {
		return false
	}
	// A body that isn't UTF-8 decodes differently in other JSON decoders (encoding/json replaces each bad byte).
	if !utf8.Valid(body) {
		return false
	}
	q, err := documentBody(contentType, contentEncoding, rawQuery, body)
	if err != nil {
		return false
	}
	names, ok := queryDocumentNames(q)
	if !ok {
		return false
	}
	for n := range names {
		if slices.Contains(m.GraphQL.SensitiveRoots, n) {
			return false
		}
		for _, p := range m.Patterns {
			g := p.Match.GraphQL
			if g == nil || g.Type != GraphQLQuery || p.As.Kind == KindRead {
				continue
			}
			if len(g.Roots) == 0 || slices.ContainsFunc(g.Roots, func(glob string) bool { return NameGlobMatch(glob, n) }) {
				return false
			}
		}
	}
	return true
}

// gqlToken is one lexical token of a GraphQL document: a punctuator (kind 'p', text the punctuator), a name ('n'),
// or a value ('v': a number or a string, whose text doesn't matter here).
type gqlToken struct {
	kind byte
	text string
}

// queryDocumentNames lexes a document and checks that its definitions are queries and fragments only, with at
// least one query. It returns every name token in the document; ok is false for a document that doesn't lex, is
// unbalanced, or holds any other definition.
func queryDocumentNames(doc string) (map[string]bool, bool) {
	toks, ok := lexGraphQL(doc)
	if !ok || len(toks) == 0 {
		return nil, false
	}
	names := map[string]bool{}
	var stack []byte
	start, queries := true, 0
	for _, t := range toks {
		if t.kind == 'n' {
			names[t.text] = true
		}
		if len(stack) == 0 && start {
			// The first token of a definition says what it is.
			switch {
			case t.kind == 'p' && t.text == "{":
				queries++
			case t.kind == 'n' && t.text == "query":
				queries++
			case t.kind == 'n' && t.text == "fragment":
			default:
				return nil, false // mutation, subscription, a type system definition or extension, or junk
			}
			start = false
		}
		if t.kind != 'p' {
			continue
		}
		switch t.text {
		case "{", "(", "[":
			stack = append(stack, t.text[0])
		case "}", ")", "]":
			open := map[string]byte{"}": '{', ")": '(', "]": '['}[t.text]
			if len(stack) == 0 || stack[len(stack)-1] != open {
				return nil, false
			}
			stack = stack[:len(stack)-1]
			// A definition ends with its selection set, the first brace opened at depth 0.
			if len(stack) == 0 && t.text == "}" {
				start = true
			}
		}
	}
	if len(stack) != 0 || !start || queries == 0 {
		return nil, false
	}
	return names, true
}

// bom is the byte order mark, an ignored token.
const bom = "\uFEFF"

// maxGraphQLTokens bounds the tokens of a document the broker lexes (a raw request's body is bounded too).
const maxGraphQLTokens = 1 << 20

// lexGraphQL splits a document into tokens. Ignored tokens (white space, line terminators, commas, comments and a
// byte order mark) are dropped. It fails on any character the grammar doesn't allow outside a string or comment, an
// unterminated string, a bad escape or a line terminator inside a quoted string.
func lexGraphQL(s string) ([]gqlToken, bool) {
	var out []gqlToken
	i := 0
	for i < len(s) {
		if len(out) > maxGraphQLTokens {
			return nil, false
		}
		c := s[i]
		switch {
		case c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == ',':
			i++
		case strings.HasPrefix(s[i:], bom):
			i += len(bom)
		case c == '#':
			// A comment runs to a line terminator. Some servers end it at more than \n and \r (graphql-java: U+2028
			// and U+2029 too), which would make the rest of the line code there, so a comment holds printable ASCII
			// and tabs only; anything else fails closed.
			for i++; i < len(s) && s[i] != '\n' && s[i] != '\r'; i++ {
				if s[i] != '\t' && (s[i] < ' ' || s[i] > '~') {
					return nil, false
				}
			}
		case strings.HasPrefix(s[i:], "..."):
			out = append(out, gqlToken{'p', "..."})
			i += 3
		case strings.IndexByte("!$&()[]{}:=@|", c) >= 0:
			out = append(out, gqlToken{'p', string(c)})
			i++
		case c == '_' || isLetter(c):
			j := i + 1
			for j < len(s) && (s[j] == '_' || isLetter(s[j]) || isDigit(s[j])) {
				j++
			}
			out = append(out, gqlToken{'n', s[i:j]})
			i = j
		case c == '-' || isDigit(c):
			j, ok := lexNumber(s, i)
			if !ok {
				return nil, false
			}
			out = append(out, gqlToken{'v', ""})
			i = j
		case strings.HasPrefix(s[i:], `"""`):
			j := strings.Index(blockBody(s[i+3:]), `"""`)
			if j < 0 {
				return nil, false
			}
			out = append(out, gqlToken{'v', ""})
			i += 3 + j + 3
		case c == '"':
			j, ok := lexString(s, i+1)
			if !ok {
				return nil, false
			}
			out = append(out, gqlToken{'v', ""})
			i = j
		default:
			return nil, false
		}
	}
	return out, true
}

// blockBody returns s with every escaped triple quote (\""") blanked, so the first """ left closes the block
// string.
func blockBody(s string) string {
	return strings.ReplaceAll(s, `\"""`, "    ")
}

// lexString returns the index after the closing quote of a string whose body starts at i.
func lexString(s string, i int) (int, bool) {
	for i < len(s) {
		switch s[i] {
		case '"':
			return i + 1, true
		case '\n', '\r':
			return 0, false
		case '\\':
			if i+1 >= len(s) {
				return 0, false
			}
			switch s[i+1] {
			case '"', '\\', '/', 'b', 'f', 'n', 'r', 't':
				i += 2
			case 'u':
				j, ok := lexUnicodeEscape(s, i+2)
				if !ok {
					return 0, false
				}
				i = j
			default:
				return 0, false
			}
		default:
			i++
		}
	}
	return 0, false
}

// lexUnicodeEscape returns the index after \uXXXX or \u{X…} whose hex digits start at i.
func lexUnicodeEscape(s string, i int) (int, bool) {
	if i < len(s) && s[i] == '{' {
		j := i + 1
		for j < len(s) && isHex(s[j]) {
			j++
		}
		if j == i+1 || j-i-1 > 6 || j >= len(s) || s[j] != '}' {
			return 0, false
		}
		return j + 1, true
	}
	if i+4 > len(s) {
		return 0, false
	}
	for k := i; k < i+4; k++ {
		if !isHex(s[k]) {
			return 0, false
		}
	}
	return i + 4, true
}

// lexNumber returns the index after an IntValue or FloatValue starting at i. A number may not run into a name or
// another number (the spec's lookahead restriction), so "1a" and "1.2.3" fail.
func lexNumber(s string, i int) (int, bool) {
	if s[i] == '-' {
		i++
	}
	digits := func() bool {
		j := i
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		return i > j
	}
	if !digits() {
		return 0, false
	}
	if i < len(s) && s[i] == '.' {
		i++
		if !digits() {
			return 0, false
		}
	}
	if i < len(s) && (s[i] == 'e' || s[i] == 'E') {
		i++
		if i < len(s) && (s[i] == '+' || s[i] == '-') {
			i++
		}
		if !digits() {
			return 0, false
		}
	}
	if i < len(s) && (s[i] == '_' || s[i] == '.' || isLetter(s[i]) || isDigit(s[i])) {
		return 0, false
	}
	return i, true
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }
func isDigit(c byte) bool  { return c >= '0' && c <= '9' }
func isHex(c byte) bool    { return isDigit(c) || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F' }
