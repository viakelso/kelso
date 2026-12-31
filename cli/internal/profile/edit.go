package profile

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Text edits of config.toml for the commands that change it (kelso login --profile, folder add, account alias and
// default, profile remove). They change only the lines they must, so the user's comments and layout stay; the
// caller checks the whole result (Write) before anything is written, and a result that doesn't decode to what was
// asked is refused with a pointer to `kelso config edit`.

// ErrHandEdit is returned when an edit can't be made safely by text; the user edits the file instead.
var ErrHandEdit = errors.New("config.toml is laid out in a way kelso can't edit safely; change it with `kelso config edit`")

// tomlString quotes s as a TOML basic string.
func tomlString(s string) string {
	var b strings.Builder
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 || r == 0x7f {
				fmt.Fprintf(&b, `\u%04X`, r)
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
	return b.String()
}

// tomlKey quotes a key part when it isn't a bare key.
func tomlKey(s string) string {
	for _, c := range s {
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '_' && c != '-' {
			return tomlString(s)
		}
	}
	if s == "" {
		return `""`
	}
	return s
}

func tomlTable(path []string) string {
	parts := make([]string, len(path))
	for i, p := range path {
		parts[i] = tomlKey(p)
	}
	return strings.Join(parts, ".")
}

func tomlStrings(l []string) string {
	parts := make([]string, len(l))
	for i, s := range l {
		parts[i] = tomlString(s)
	}
	return "[" + strings.Join(parts, ", ") + "]"
}

func tomlInlineMap(m map[string]string) string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := make([]string, len(keys))
	for i, k := range keys {
		parts[i] = tomlKey(k) + " = " + tomlString(m[k])
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// appendBlock appends a block of lines at the end of src, separated by a blank line.
func appendBlock(src []byte, block string) []byte {
	out := bytes.TrimRight(src, "\n")
	if len(out) > 0 {
		out = append(out, "\n\n"...)
	}
	return append(out, block+"\n"...)
}

func lines(src []byte) []string { return strings.Split(string(src), "\n") }

// headerLine returns the 1-based line of the header of table path (an array entry by index), or 0.
func headerLine(src []byte, path []string) int {
	for _, l := range scanLines(src) {
		if l.header && pathMatchExact(l.path, path) {
			return l.n
		}
	}
	return 0
}

func pathMatchExact(a, b []string) bool {
	return slices.Equal(a, b)
}

// blockEnd returns the 1-based line of the next header after line n (or len+1).
func blockEnd(src []byte, n int) int {
	for _, l := range scanLines(src) {
		if l.header && l.n > n {
			return l.n
		}
	}
	return len(lines(src)) + 1
}

// setInTable sets key = value (TOML text) in the table at path: it replaces the key's line when the table has one,
// inserts it after the header otherwise, and appends the table when the file has no header for it.
func setInTable(src []byte, path []string, key, value string) []byte {
	h := headerLine(src, path)
	if h == 0 {
		return appendBlock(src, "["+tomlTable(path)+"]\n"+tomlKey(key)+" = "+value)
	}
	ls := lines(src)
	end := blockEnd(src, h)
	full := append(append([]string(nil), path...), key)
	for _, l := range scanLines(src) {
		if !l.header && l.n > h && l.n < end && pathMatchExact(l.path, full) {
			indent := ls[l.n-1][:len(ls[l.n-1])-len(strings.TrimLeft(ls[l.n-1], " \t"))]
			ls[l.n-1] = indent + tomlKey(key) + " = " + value
			return []byte(strings.Join(ls, "\n"))
		}
	}
	ls = append(ls[:h], append([]string{tomlKey(key) + " = " + value}, ls[h:]...)...)
	return []byte(strings.Join(ls, "\n"))
}

// removeLines deletes the 1-based lines [from, to).
// keepNextComments moves end, the line of the header after a block that starts at line from, above the comment lines
// directly over that header: they describe the next table, so removing the block keeps them.
func keepNextComments(src []byte, from, end int) int {
	ls := lines(src)
	if end > len(ls) {
		return end
	}
	for end-1 > from && strings.HasPrefix(strings.TrimSpace(ls[end-2]), "#") {
		end--
	}
	return end
}

func removeLines(src []byte, from, to int) []byte {
	ls := lines(src)
	if from < 1 || to <= from || from > len(ls) {
		return src
	}
	if to > len(ls)+1 {
		to = len(ls) + 1
	}
	ls = append(ls[:from-1], ls[to-1:]...)
	return []byte(strings.Join(ls, "\n"))
}

// keyLineIn returns the line of key directly in the table whose header is line h, or 0.
func keyLineIn(src []byte, h int, path []string, key string) int {
	end := blockEnd(src, h)
	full := append(append([]string(nil), path...), key)
	for _, l := range scanLines(src) {
		if !l.header && l.n > h && l.n < end && pathMatchExact(l.path, full) {
			return l.n
		}
	}
	return 0
}

// AddProfile adds [profile.<name>] with the profile's scalar and list keys (accounts, focus and pins are added by
// their own edits); the profile must not exist yet.
func AddProfile(src []byte, name string, p *Profile) ([]byte, error) {
	var b strings.Builder
	b.WriteString("[profile." + tomlKey(name) + "]")
	str := func(k, v string) {
		if v != "" {
			b.WriteString("\n" + k + " = " + tomlString(v))
		}
	}
	list := func(k string, v []string) {
		if len(v) > 0 {
			b.WriteString("\n" + k + " = " + tomlStrings(v))
		}
	}
	str("kind", p.Kind)
	str("gateway", p.Gateway)
	str("workspace", p.Workspace)
	str("parent", p.Parent)
	list("connections", p.Connections)
	list("ops", p.Ops)
	str("ttl", p.TTL)
	str("note", p.Note)
	return appendBlock(src, b.String()), nil
}

// SetDefaultProfile sets the top-level default_profile: it replaces the key's line when the file has one, and
// otherwise inserts it above the first table (above the comments directly over that table's header, which describe
// the table).
func SetDefaultProfile(src []byte, name string) []byte {
	line := "default_profile = " + tomlString(name)
	first := 0
	for _, l := range scanLines(src) {
		if l.header {
			if first == 0 {
				first = l.n
			}
			continue
		}
		if pathMatchExact(l.path, []string{"default_profile"}) {
			ls := lines(src)
			ls[l.n-1] = line
			return []byte(strings.Join(ls, "\n"))
		}
	}
	if first == 0 {
		return appendBlock(src, line)
	}
	ls := lines(src)
	at := first
	for at > 1 && strings.HasPrefix(strings.TrimSpace(ls[at-2]), "#") {
		at--
	}
	ins := []string{line}
	if at > 1 && strings.TrimSpace(ls[at-2]) != "" {
		ins = []string{"", line}
	}
	ins = append(ins, "")
	ls = append(ls[:at-1], append(ins, ls[at-1:]...)...)
	return []byte(strings.Join(ls, "\n"))
}

// SetProfileKey sets a top-level string key of [profile.<name>] (gateway).
func SetProfileKey(src []byte, name, key, value string) []byte {
	return setInTable(src, []string{"profile", name}, key, tomlString(value))
}

// SetProfileList sets a list key of [profile.<name>] (a child's connections and ops).
func SetProfileList(src []byte, name, key string, value []string) []byte {
	return setInTable(src, []string{"profile", name}, key, tomlStrings(value))
}

// SetAlias sets [profile.<name>.accounts.<service>] <alias> = "<id>" (also default = "<ref>").
func SetAlias(src []byte, name, service, alias, value string) []byte {
	return setInTable(src, []string{"profile", name, "accounts", service}, alias, tomlString(value))
}

// AddFolder appends a [[folder]] entry.
func AddFolder(src []byte, f *Folder) []byte {
	return appendBlock(src, RenderFolder(f))
}

// RenderFolder writes a [[folder]] entry with every key it has, and its per-profile tables after it.
func RenderFolder(f *Folder) string {
	var b strings.Builder
	b.WriteString("[[folder]]\n")
	fmt.Fprintf(&b, "path = %s\n", tomlString(f.Path))
	fmt.Fprintf(&b, "profiles = %s\n", tomlStrings(f.Profiles))
	if f.Default != "" {
		fmt.Fprintf(&b, "default = %s\n", tomlString(f.Default))
	}
	if f.Note != "" {
		fmt.Fprintf(&b, "note = %s\n", tomlString(f.Note))
	}
	if f.Focus != nil {
		fmt.Fprintf(&b, "focus = %s\n", tomlFocus(f.Focus))
	}
	if len(f.Accounts) > 0 {
		fmt.Fprintf(&b, "accounts = %s\n", tomlInlineMap(f.Accounts))
	}
	if len(f.Pin) > 0 {
		fmt.Fprintf(&b, "pin = %s\n", tomlStrings(f.Pin))
	}
	if f.Budget != 0 {
		fmt.Fprintf(&b, "budget = %d\n", f.Budget)
	}
	if len(f.ReadRoots) > 0 {
		fmt.Fprintf(&b, "read_roots = %s\n", tomlStrings(f.ReadRoots))
	}
	if len(f.Removed) > 0 {
		fmt.Fprintf(&b, "removed = %s\n", tomlStrings(f.Removed))
	}
	for _, name := range sortedKeys(f.PerProfile) {
		fp := f.PerProfile[name]
		fmt.Fprintf(&b, "\n[folder.profile.%s]\n", tomlKey(name))
		if fp.Focus != nil {
			fmt.Fprintf(&b, "focus = %s\n", tomlFocus(fp.Focus))
		}
		if len(fp.Accounts) > 0 {
			fmt.Fprintf(&b, "accounts = %s\n", tomlInlineMap(fp.Accounts))
		}
	}
	return strings.TrimRight(b.String(), "\n")
}

// tomlFocus writes a focus as an inline table.
func tomlFocus(f *Focus) string {
	var parts []string
	for _, kv := range []struct {
		k string
		v []string
	}{{"services", f.Services}, {"accounts", f.Accounts}, {"ops", f.Ops}} {
		if kv.v != nil {
			parts = append(parts, kv.k+" = "+tomlStrings(kv.v))
		}
	}
	if len(parts) == 0 {
		return "{}"
	}
	return "{ " + strings.Join(parts, ", ") + " }"
}

// folderBlock returns the lines [from, to) of the i-th [[folder]] entry with its sub-tables ([folder.focus],
// [folder.profile.<name>]); the comment lines directly above the next table stay with it.
func folderBlock(src []byte, i int) (from, to int, ok bool) {
	path := []string{"folder", strconv.Itoa(i)}
	h := headerLine(src, path)
	if h == 0 {
		return 0, 0, false
	}
	end := blockEnd(src, h)
	for _, l := range scanLines(src) {
		if l.header && l.n >= end && len(l.path) > 2 && l.path[0] == "folder" && l.path[1] == path[1] {
			end = blockEnd(src, l.n)
		}
	}
	return h, keepNextComments(src, h, end), true
}

// ReplaceFolder replaces the i-th [[folder]] entry (with its sub-tables) by f, written as AddFolder writes it.
// Comments inside the old entry go with it; every other line stays. f's file must define the entry only by its
// own tables (an entry also set by dotted keys elsewhere is ErrHandEdit).
func ReplaceFolder(src []byte, file *File, i int, f *Folder) ([]byte, error) {
	if i < 0 || i >= len(file.Folder) {
		return nil, ErrHandEdit
	}
	from, to, ok := folderBlock(src, i)
	if !ok {
		return nil, ErrHandEdit
	}
	ls := lines(src)
	block := strings.Split(RenderFolder(f), "\n")
	// Keep one blank line between the entry and what follows it.
	if to <= len(ls) && strings.TrimSpace(ls[to-2]) == "" {
		block = append(block, "")
	}
	out := append(append(append([]string(nil), ls[:from-1]...), block...), ls[to-1:]...)
	return []byte(strings.Join(out, "\n")), nil
}

// SetFolderAccounts replaces the accounts of the i-th [[folder]] entry with m (one inline table line).
func SetFolderAccounts(src []byte, i int, m map[string]string) ([]byte, error) {
	path := []string{"folder", strconv.Itoa(i)}
	h := headerLine(src, path)
	if h == 0 {
		return nil, ErrHandEdit
	}
	if headerLine(src, append(path, "accounts")) != 0 {
		return nil, ErrHandEdit // a [folder.accounts] sub-table
	}
	if n := keyLineIn(src, h, path, "accounts"); n != 0 {
		ls := lines(src)
		if !strings.HasSuffix(strings.TrimSpace(stripComment(ls[n-1])), "}") {
			return nil, ErrHandEdit // a multi-line inline table
		}
		ls[n-1] = "accounts = " + tomlInlineMap(m)
		return []byte(strings.Join(ls, "\n")), nil
	}
	return setInTable(src, path, "accounts", tomlInlineMap(m)), nil
}

func stripComment(s string) string {
	var q byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'':
			q = c
		case c == '#':
			return s[:i]
		}
	}
	return s
}

// RemoveProfile deletes [profile.<name>] and its sub-tables, drops the name from every folder entry (an entry left
// without profiles is deleted, a default naming it removed) and default_profile when it names it. An entry that a child
// leaves with a login profile, or with none, notes the child in removed and stays, so that no wider profile takes the
// child's place there; one that waits already goes on waiting. Folder entries
// are rewritten through their profiles and default lines; an entry laid out otherwise is ErrHandEdit.
func RemoveProfile(src []byte, f *File, name string) ([]byte, error) {
	// Folder entries, last first so earlier line numbers stay valid.
	for i := len(f.Folder) - 1; i >= 0; i-- {
		fe := f.Folder[i]
		if !containsStr(fe.Profiles, name) {
			continue
		}
		path := []string{"folder", strconv.Itoa(i)}
		h := headerLine(src, path)
		if h == 0 {
			return nil, ErrHandEdit
		}
		rest := without(fe.Profiles, name)
		waits := len(fe.Removed) > 0 || f.Profile[name] != nil && f.Profile[name].IsChild() && !onlyChildren(f, rest)
		if len(rest) == 0 && !waits {
			end := blockEnd(src, h)
			// Sub-tables of this entry ([folder.focus]) end the block too; remove them with it.
			for _, l := range scanLines(src) {
				if l.header && l.n >= end && len(l.path) > 2 && l.path[0] == "folder" && l.path[1] == path[1] {
					end = blockEnd(src, l.n)
				}
			}
			src = removeLines(src, h, keepNextComments(src, h, end))
			continue
		}
		// The entry's settings for the removed profile go with it.
		for _, l := range scanLines(src) {
			if l.header && len(l.path) == 4 && l.path[0] == "folder" && l.path[1] == path[1] && l.path[2] == "profile" && l.path[3] == name {
				src = removeLines(src, l.n, keepNextComments(src, l.n, blockEnd(src, l.n)))
				break
			}
		}
		n := keyLineIn(src, h, path, "profiles")
		if n == 0 || !strings.HasSuffix(strings.TrimSpace(stripComment(lines(src)[n-1])), "]") {
			return nil, ErrHandEdit
		}
		ls := lines(src)
		ls[n-1] = "profiles = " + tomlStrings(rest)
		src = []byte(strings.Join(ls, "\n"))
		if fe.Default == name {
			if d := keyLineIn(src, h, path, "default"); d != 0 {
				src = removeLines(src, d, d+1)
			}
		}
		if waits {
			src = setInTable(src, path, "removed", tomlStrings(append(without(fe.Removed, name), name)))
		}
	}
	// The profile's tables, last first.
	var heads []int
	for _, l := range scanLines(src) {
		if l.header && len(l.path) >= 2 && l.path[0] == "profile" && l.path[1] == name {
			heads = append(heads, l.n)
		}
	}
	for i := len(heads) - 1; i >= 0; i-- {
		src = removeLines(src, heads[i], keepNextComments(src, heads[i], blockEnd(src, heads[i])))
	}
	// A dotted or inline definition outside its own tables can't be removed by lines.
	for _, l := range scanLines(src) {
		if len(l.path) >= 2 && l.path[0] == "profile" && l.path[1] == name {
			return nil, ErrHandEdit
		}
	}
	if f.DefaultProfile == name {
		for _, l := range scanLines(src) {
			if !l.header && pathMatchExact(l.path, []string{"default_profile"}) {
				src = removeLines(src, l.n, l.n+1)
				break
			}
		}
	}
	return src, nil
}

// onlyChildren reports whether names are child profiles, at least one.
func onlyChildren(f *File, names []string) bool {
	for _, n := range names {
		if p := f.Profile[n]; p == nil || !p.IsChild() {
			return false
		}
	}
	return len(names) > 0
}

func containsStr(l []string, s string) bool {
	for _, x := range l {
		if x == s {
			return true
		}
	}
	return false
}

func without(l []string, s string) []string {
	var out []string
	for _, x := range l {
		if x != s {
			out = append(out, x)
		}
	}
	return out
}
