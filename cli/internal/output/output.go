// Package output renders command results: JSON when the output is not a terminal or --json is given, aligned tables
// on a terminal. Everything printed to a terminal passes through Clean, so text from services (issue titles, approval
// summaries, account labels) can't move the cursor, retitle the window or hide characters.
package output

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
	"unicode/utf16"
	"unicode/utf8"
)

// Mode is the output format.
type Mode int

// Output modes.
const (
	JSON Mode = iota
	Table
	// Plain is tab-separated values without headers (--plain), for line tools: a list one row per item, an object
	// one "key<TAB>value" line per field, a scalar one line.
	Plain
)

// ModeFor picks the format: --json or KELSO_OUTPUT=json force JSON; otherwise tables on a terminal, JSON elsewhere.
func ModeFor(jsonFlag bool, env func(string) string, tty bool) Mode {
	if jsonFlag || env("KELSO_OUTPUT") == "json" || !tty {
		return JSON
	}
	return Table
}

// Clean removes terminal escape sequences, control and format characters (including bidi overrides and zero-width
// characters) and replaces newlines and tabs with spaces.
func Clean(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			b.WriteRune('�')
		case r == 0x1b:
			i += escapeLen(s[i:])
			continue
		case r == '\n' || r == '\t' || r == '\r':
			b.WriteByte(' ')
		case r == 0x9b: // C1 CSI
			i += n
			for i < len(s) && (s[i] < 0x40 || s[i] > 0x7e) {
				i++
			}
			if i < len(s) {
				i++
			}
			continue
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}

// escapeLen returns the length of the escape sequence at the start of s (which begins with ESC).
func escapeLen(s string) int {
	if len(s) < 2 {
		return len(s)
	}
	switch s[1] {
	case '[': // CSI: parameters and intermediates, then a final byte 0x40–0x7e
		for i := 2; i < len(s); i++ {
			if s[i] >= 0x40 && s[i] <= 0x7e {
				return i + 1
			}
		}
		return len(s)
	case ']', 'P', '_', '^', 'X': // OSC, DCS, APC, PM, SOS: up to BEL or ST
		for i := 2; i < len(s); i++ {
			if s[i] == 0x07 {
				return i + 1
			}
			if s[i] == 0x1b && i+1 < len(s) && s[i+1] == '\\' {
				return i + 2
			}
		}
		return len(s)
	default:
		return 2
	}
}

// PickFields keeps the given dot paths of an object, or of every item of an array.
func PickFields(v any, fields []string) any {
	if len(fields) == 0 {
		return v
	}
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = PickFields(e, fields)
		}
		return out
	case map[string]any:
		out := map[string]any{}
		for _, f := range fields {
			copyPath(out, x, strings.Split(f, "."))
		}
		return out
	}
	return v
}

func copyPath(dst, src map[string]any, path []string) {
	v, ok := src[path[0]]
	if !ok {
		return
	}
	if len(path) == 1 {
		dst[path[0]] = v
		return
	}
	sub, ok := v.(map[string]any)
	if !ok {
		return
	}
	d, _ := dst[path[0]].(map[string]any)
	if d == nil {
		d = map[string]any{}
		dst[path[0]] = d
	}
	copyPath(d, sub, path[1:])
}

// Normalize converts a typed value to the generic JSON form (maps, slices, strings, numbers).
func Normalize(v any) (any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var out any
	if err := d.Decode(&out); err != nil {
		return nil, err
	}
	return out, nil
}

// EscapeJSON writes the characters of encoded JSON that a terminal may act on and encoding/json leaves as they are
// (DEL, the C1 controls, and format characters such as bidi overrides) as \u escapes: the same JSON, safe to show.
func EscapeJSON(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); {
		r, n := utf8.DecodeRune(b[i:])
		switch {
		case r == 0x7f || r >= 0x80 && r <= 0x9f || unicode.Is(unicode.Cf, r):
			for _, u := range utf16.Encode([]rune{r}) {
				out = fmt.Appendf(out, `\u%04x`, u)
			}
		default:
			out = append(out, b[i:i+n]...)
		}
		i += n
	}
	return out
}

// Column is one table column: a header and a dot path into each row. Else is the path of a row that has nothing at Path.
// Whole keeps a long cell whole, for a last column whose end matters.
type Column struct {
	Header string
	Path   string
	Else   string
	Whole  bool
}

func (c Column) of(row map[string]any) string {
	s := scalar(lookup(row, c.Path))
	if s == "" && c.Else != "" {
		s = scalar(lookup(row, c.Else))
	}
	return s
}

// ColumnsWithValues keeps columns populated in at least one row. An empty list keeps its headings.
// Callers choose this for human tables; plain output keeps its fixed columns.
func ColumnsWithValues(v any, cols []Column) ([]Column, error) {
	g, err := Normalize(v)
	if err != nil {
		return nil, err
	}
	rows, ok := g.([]any)
	if !ok || len(rows) == 0 {
		return cols, nil
	}
	var out []Column
	for _, c := range cols {
		for _, row := range rows {
			m, _ := row.(map[string]any)
			if Clean(c.of(m)) != "" {
				out = append(out, c)
				break
			}
		}
	}
	return out, nil
}

// Write renders v. In JSON mode v is printed as indented JSON (after --fields). In table mode, a list renders as a
// table with cols (or the --fields), and an object renders as aligned "key  value" lines.
func Write(w io.Writer, mode Mode, v any, cols []Column, fields []string) error {
	g, err := Normalize(v)
	if err != nil {
		return err
	}
	g = PickFields(g, fields)
	if mode == JSON {
		var b bytes.Buffer
		enc := json.NewEncoder(&b)
		enc.SetIndent("", "  ")
		if err := enc.Encode(g); err != nil {
			return err
		}
		_, err := w.Write(EscapeJSON(b.Bytes()))
		return err
	}
	if len(fields) > 0 {
		cols = cols[:0:0]
		for _, f := range fields {
			cols = append(cols, Column{Header: strings.ToUpper(strings.ReplaceAll(f, ".", "_")), Path: f})
		}
	}
	if mode == Plain {
		return plain(w, g, cols)
	}
	switch x := g.(type) {
	case []any:
		return table(w, x, cols)
	case map[string]any:
		return object(w, x, cols)
	default:
		_, err := fmt.Fprintln(w, Clean(scalar(g)))
		return err
	}
}

func table(w io.Writer, rows []any, cols []Column) error {
	if len(cols) == 0 {
		cols = inferColumns(rows)
	}
	cells := make([][]string, 0, len(rows)+1)
	head := make([]string, len(cols))
	for i, c := range cols {
		head[i] = c.Header
	}
	cells = append(cells, head)
	for _, r := range rows {
		m, _ := r.(map[string]any)
		line := make([]string, len(cols))
		for i, c := range cols {
			line[i] = Clean(c.of(m))
			if !c.Whole {
				line[i] = truncate(line[i], 60)
			}
		}
		cells = append(cells, line)
	}
	return align(w, cells)
}

func plain(w io.Writer, g any, cols []Column) error {
	var b strings.Builder
	switch x := g.(type) {
	case []any:
		if len(cols) == 0 {
			cols = inferColumns(x)
		}
		for _, r := range x {
			m, isMap := r.(map[string]any)
			if !isMap {
				b.WriteString(Clean(scalar(r)) + "\n")
				continue
			}
			line := make([]string, len(cols))
			for i, c := range cols {
				line[i] = Clean(c.of(m))
			}
			b.WriteString(strings.Join(line, "\t") + "\n")
		}
	case map[string]any:
		if len(cols) == 0 {
			keys := make([]string, 0, len(x))
			for k := range x {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				cols = append(cols, Column{Header: k, Path: k})
			}
		}
		for _, c := range cols {
			b.WriteString(Clean(c.Path) + "\t" + Clean(c.of(x)) + "\n")
		}
	default:
		b.WriteString(Clean(scalar(g)) + "\n")
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func object(w io.Writer, m map[string]any, cols []Column) error {
	var cells [][]string
	if len(cols) > 0 {
		for _, c := range cols {
			cells = append(cells, []string{c.Header, Clean(c.of(m))})
		}
	} else {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			cells = append(cells, []string{Clean(k), Clean(scalar(m[k]))})
		}
	}
	return align(w, cells)
}

func inferColumns(rows []any) []Column {
	seen := map[string]bool{}
	var cols []Column
	for _, r := range rows {
		m, _ := r.(map[string]any)
		keys := make([]string, 0, len(m))
		for k, v := range m {
			switch v.(type) {
			case map[string]any, []any:
				continue
			}
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !seen[k] {
				seen[k] = true
				cols = append(cols, Column{Header: strings.ToUpper(Clean(k)), Path: k})
			}
		}
	}
	return cols
}

func align(w io.Writer, cells [][]string) error {
	widths := map[int]int{}
	for _, line := range cells {
		for i, c := range line {
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	var b strings.Builder
	for _, line := range cells {
		for i, c := range line {
			if i == len(line)-1 {
				b.WriteString(c)
				break
			}
			b.WriteString(c)
			b.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)+2))
		}
		b.WriteByte('\n')
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func lookup(m map[string]any, path string) any {
	var cur any = m
	for _, p := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = mm[p]
	}
	return cur
}

func scalar(v any) string {
	switch x := v.(type) {
	case nil:
		return ""
	case string:
		return x
	case json.Number:
		return x.String()
	case bool:
		if x {
			return "yes"
		}
		return "no"
	case []any:
		parts := make([]string, 0, len(x))
		for _, e := range x {
			parts = append(parts, scalar(e))
		}
		return strings.Join(parts, ",")
	default:
		b, _ := json.Marshal(x)
		return string(b)
	}
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n-1]) + "…"
}
