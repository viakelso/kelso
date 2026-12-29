package issued

import (
	"context"
	"encoding/json"
	"strconv"
	"strings"
	"unicode"
)

// File references (25 Files, Per connector; connectors/kit FileRef). An item read projects a file as {"op": "<the
// connector's download op>", "args": {…}}: calling op with args downloads the file. The arguments are the download
// op's input, built by the connector (a Telegram file_id, a Slack file id and its channel, a Linear upload URL, a
// file's own name when the download can't learn it), and the caller passes them back as they are: the op's input
// schema refuses a wrapped one (telegram.file.download's file_id is ^[A-Za-z0-9_-]+$).
//
// Like a sealed cursor, a file reference counts only by provenance, never by its shape: the kit records each one
// connector code builds on the call's record (MintRef: an op's output, a watch normaliser's events), and only an
// object of exactly that op and those arguments is one. A {op, args} object the service sent through a raw field
// is text like any other.
//
// Its arguments are not exempt from screening like the values the gateway issues: the screening layers treat them as
// they treat an unmapped string shorter than the long-string threshold. Rules still run on them (a rule hit is
// reported, and only then is the value marked), but their length alone doesn't make them untrusted free text. That
// holds only for an argument that reads as a token (idToken: no whitespace, no control character): provenance says
// connector code built the reference, not that each argument is an id, and a connector may copy a sender's text into
// one (a Telegram file_name). Such an argument is screened like any other string, by its length. A file's name is
// screened as free text where it is content: the download result's file.name.
const (
	// FileRefOp and FileRefArgsField are the keys of a file reference; it has no others.
	FileRefOp        = "op"
	FileRefArgsField = "args"
)

// MintRef records the file reference {op, args} as built by connector code on ctx's record (WithMinted); without a
// record it does nothing.
func MintRef(ctx context.Context, op string, args map[string]any) {
	m, _ := ctx.Value(mintedKey{}).(*Minted)
	if m == nil {
		return
	}
	k, ok := refKey(op, args)
	if !ok {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.refs == nil {
		m.refs = map[string]struct{}{}
	}
	m.refs[k] = struct{}{}
}

// refMinted reports whether ctx's record holds the file reference {op, args}.
func refMinted(ctx context.Context, op string, args map[string]any) bool {
	if ctx == nil {
		return false
	}
	m, _ := ctx.Value(mintedKey{}).(*Minted)
	if m == nil {
		return false
	}
	k, ok := refKey(op, args)
	if !ok {
		return false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	_, ok = m.refs[k]
	return ok
}

// refKey is a file reference's key in the record: the op and its arguments' JSON (encoding/json sorts map keys, so
// the arguments as built and as decoded from the output give the same key).
func refKey(op string, args map[string]any) (string, bool) {
	if op == "" {
		return "", false
	}
	b, err := json.Marshal(args)
	if err != nil {
		return "", false
	}
	return op + "\x00" + string(b), true
}

// FileRefArgs returns the concrete paths (screen/filter's syntax: "items[0].message.file.args.file_id") of the string
// arguments of the file references in a decoded op output (encoding/json's any) that ctx's record says connector
// code built in this call (MintRef): an object with exactly the keys op and args whose op and args the record holds.
// Only arguments that read as a token (idToken) are returned: text with spaces in a reference stays text. Nil when
// there is none.
func FileRefArgs(ctx context.Context, root any) map[string]bool {
	var out map[string]bool
	var walk func(v any, path string)
	walk = func(v any, path string) {
		switch x := v.(type) {
		case map[string]any:
			if args, ok := fileRef(ctx, x); ok {
				for k, a := range args {
					if s, ok := a.(string); ok && idToken(s) {
						if out == nil {
							out = map[string]bool{}
						}
						out[refChildKey(refChildKey(path, FileRefArgsField), k)] = true
					}
				}
				return
			}
			for k, c := range x {
				walk(c, refChildKey(path, k))
			}
		case []any:
			for i, c := range x {
				walk(c, path+"["+strconv.Itoa(i)+"]")
			}
		}
	}
	walk(root, "")
	return out
}

// idToken reports whether s reads as an id, a URL or another token rather than prose: no whitespace and no control
// character. Ids, file ids and escaped URLs are tokens; a sender's file name with spaces is not.
func idToken(s string) bool {
	return !strings.ContainsFunc(s, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) })
}

// fileRef returns a file reference's args when m is one the record holds.
func fileRef(ctx context.Context, m map[string]any) (map[string]any, bool) {
	if len(m) != 2 {
		return nil, false
	}
	op, _ := m[FileRefOp].(string)
	args, ok := m[FileRefArgsField].(map[string]any)
	if !ok || !refMinted(ctx, op, args) {
		return nil, false
	}
	return args, true
}

// refChildKey is the concrete path of key k under parent, in screen/filter's syntax: parent.k, or parent["k"] when k
// is empty or holds one of . [ ] = ".
func refChildKey(parent, k string) string {
	if k == "" || strings.ContainsAny(k, `.[]="`) {
		b, _ := json.Marshal(k)
		return parent + "[" + string(b) + "]"
	}
	if parent == "" {
		return k
	}
	return parent + "." + k
}
