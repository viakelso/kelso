package profile

import (
	"strconv"
	"strings"
)

// tomlLine is one line of config.toml as the line finder reads it: the table it is in and, for a key line, the key.
type tomlLine struct {
	n      int      // 1-based
	header bool     // a [table] or [[array]] header
	path   []string // the full key: the table's path (array entries by index) and the line's own key
}

// scanLines reads the structure of config.toml line by line: table headers, array-of-tables headers (counted, so
// [[folder]] number i is folder.i) and key lines (key = …, dotted keys included). It is only for naming lines in
// errors and for the text edits of edit.go; the TOML decoder decides what the file means.
func scanLines(src []byte) []tomlLine {
	var out []tomlLine
	var table []string
	arrays := map[string]int{}
	inMulti := "" // the delimiter of a multi-line string being skipped
	for i, raw := range strings.Split(string(src), "\n") {
		line := strings.TrimSpace(raw)
		if inMulti != "" {
			if strings.Contains(line, inMulti) {
				inMulti = ""
			}
			continue
		}
		if line == "" || line[0] == '#' {
			continue
		}
		switch {
		case strings.HasPrefix(line, "[["):
			end := strings.Index(line, "]]")
			if end < 0 {
				continue
			}
			name := splitKey(line[2:end])
			k := strings.Join(name, ".")
			idx := arrays[k]
			arrays[k] = idx + 1
			table = append(append([]string(nil), name...), strconv.Itoa(idx))
			out = append(out, tomlLine{n: i + 1, header: true, path: table})
		case line[0] == '[':
			end := strings.Index(line, "]")
			if end < 0 {
				continue
			}
			table = arrayPath(splitKey(line[1:end]), arrays)
			out = append(out, tomlLine{n: i + 1, header: true, path: table})
		default:
			eq := keyEnd(line)
			if eq < 0 {
				continue
			}
			key := splitKey(line[:eq])
			out = append(out, tomlLine{n: i + 1, path: append(append([]string(nil), table...), key...)})
			rest := strings.TrimSpace(line[eq+1:])
			for _, d := range []string{`"""`, `'''`} {
				if strings.HasPrefix(rest, d) && !strings.Contains(rest[3:], d) {
					inMulti = d
				}
			}
		}
	}
	return out
}

// arrayPath maps a sub-table header under an array of tables ([folder.focus] after [[folder]]) to the last entry.
func arrayPath(name []string, arrays map[string]int) []string {
	var out []string
	for i, part := range name {
		out = append(out, part)
		if n, ok := arrays[strings.Join(name[:i+1], ".")]; ok && n > 0 {
			out = append(out, strconv.Itoa(n-1))
		}
	}
	return out
}

// keyEnd returns the index of the '=' that ends a key, outside quotes; -1 when the line has none.
func keyEnd(line string) int {
	var q byte
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '=':
			return i
		}
	}
	return -1
}

// splitKey splits a dotted key, unquoting quoted parts.
func splitKey(s string) []string {
	var out []string
	var cur strings.Builder
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
				continue
			}
			cur.WriteByte(c)
		case c == '"' || c == '\'':
			q = c
		case c == '.':
			out = append(out, strings.TrimSpace(cur.String()))
			cur.Reset()
		case c == ' ' || c == '\t':
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, strings.TrimSpace(cur.String()))
}

// lineOf returns the line that defines key (a path with array entries by index, as JSON Schema instance locations
// and toml keys give them), or of its nearest defined ancestor; 0 when nothing matches.
func lineOf(src []byte, key []string) int {
	lines := scanLines(src)
	for n := len(key); n > 0; n-- {
		for _, l := range lines {
			if pathMatch(l.path, key[:n]) {
				return l.n
			}
		}
	}
	return 0
}

// pathMatch compares a line's path with a key; a key without the array index (as toml.Key gives undecoded keys
// under [[folder]]) matches any entry.
func pathMatch(line, key []string) bool {
	if len(line) == len(key) {
		for i := range line {
			if line[i] != key[i] {
				return false
			}
		}
		return true
	}
	// Drop the array indexes the key lacks.
	var stripped []string
	for _, p := range line {
		if _, err := strconv.Atoi(p); err != nil {
			stripped = append(stripped, p)
		}
	}
	if len(stripped) != len(key) {
		return false
	}
	for i := range stripped {
		if stripped[i] != key[i] {
			return false
		}
	}
	return true
}
