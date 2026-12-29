package argv

// Items: the `key=value` fields of generated service commands (24 Generated service commands). The grammar is
// a contract (docs/design/36-contracts.md), with the table api/testvectors/cli-items.json.
//
//   - `key=value` is the text after the first `=`, always literal (a leading `@` is text), typed by the property's
//     schema: a property that allows a string takes the text; the bare word `null` is JSON null for a nullable
//     property; otherwise the text must parse as the one non-string type allowed (integers exact, as json.Number,
//     and checked against the schema's bounds), or it is a usage error that names `:=`;
//   - `key=` is the empty string; `key:=json` a raw JSON value; `key@=path` the text of a file, `key@=-` stdin;
//     `key:@=path` the JSON in a file (`key:@=-` from stdin);
//   - `a.b=value` sets a nested object property, typed by the nested schema;
//   - arrays take repeated keys, never split on commas, and refuse a `key=value` whose text is a JSON list or object
//     (`labels=["a"]`: the list goes with `:=`); objects, arrays of objects and `oneOf`/`anyOf` with object
//     members take `:=`;
//   - `key\=x=y` puts a literal `=` in a key;
//   - an unknown key is a usage error listing the valid keys and the closest one.
//
// Messages name keys, never values: a value may be a secret pasted by mistake.

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/big"
	"regexp"
	"slices"
	"strings"
)

// IsItem reports whether a command-line word is an item: it has an `=` and doesn't start with a dash.
func IsItem(arg string) bool {
	return !strings.HasPrefix(arg, "-") && strings.Contains(arg, "=")
}

// itemOp is how an item gives its value.
type itemOp int

const (
	opText     itemOp = iota // key=value
	opJSON                   // key:=json
	opFile                   // key@=path, key@=-
	opJSONFile               // key:@=path, key:@=-
)

func (o itemOp) String() string {
	return [...]string{"=", ":=", "@=", ":@="}[o]
}

// Item is one parsed item.
type Item struct {
	Path []string // the key's segments: "a.b" is ["a", "b"]
	Op   itemOp
	Raw  string // the text after the operator
}

// Key is the item's key as written (segments joined by dots).
func (it Item) Key() string { return strings.Join(it.Path, ".") }

var keySegment = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_-]{0,63}$`)

// SplitItem parses one item into its key, operator and value text.
func SplitItem(arg string) (Item, error) {
	var key strings.Builder
	i := 0
	for ; i < len(arg); i++ {
		c := arg[i]
		if c == '\\' && i+1 < len(arg) && arg[i+1] == '=' {
			key.WriteByte('=')
			i++
			continue
		}
		if c == '=' {
			break
		}
		key.WriteByte(c)
	}
	if i >= len(arg) {
		return Item{}, usage("%s is not a field: fields are key=value", keyName(key.String()))
	}
	k, val := key.String(), arg[i+1:]
	op := opText
	switch {
	case strings.HasSuffix(k, ":@"):
		op, k = opJSONFile, strings.TrimSuffix(k, ":@")
	case strings.HasSuffix(k, "@"):
		op, k = opFile, strings.TrimSuffix(k, "@")
	case strings.HasSuffix(k, ":"):
		op, k = opJSON, strings.TrimSuffix(k, ":")
	}
	if k == "" {
		return Item{}, usage("a field without a key (%s…): fields are key=value", op)
	}
	path := strings.Split(k, ".")
	for _, s := range path {
		if s == "" || (!keySegment.MatchString(s) && !strings.Contains(s, "=")) {
			return Item{}, usage("%s is not a valid field key", keyName(k))
		}
	}
	return Item{Path: path, Op: op, Raw: val}, nil
}

// Items is the outcome of ParseItems.
type Items struct {
	// Values is the input object the items build.
	Values map[string]any
	// Keys are the top-level keys the items set, in order of first appearance.
	Keys []string
	// dotted are the top-level keys whose objects only dotted items built, which merge into an --input object
	// instead of replacing it.
	dotted map[string]bool
}

// Dotted reports whether the top-level key's object was built from dotted items only.
func (out *Items) Dotted(key string) bool { return out.dotted[key] }

// ParseItems builds an input object from items, typed by the input schema (a JSON Schema object). Files and stdin
// are read through opt.
func ParseItems(schema map[string]any, items []string, opt Options) (*Items, error) {
	out := &Items{Values: map[string]any{}, dotted: map[string]bool{}}
	// state records how each path (segments joined by \x00) was set.
	state := map[string]string{}
	for _, a := range items {
		it, err := SplitItem(a)
		if err != nil {
			return nil, err
		}
		if err := out.add(schema, it, state, opt); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (out *Items) add(schema map[string]any, it Item, state map[string]string, opt Options) error {
	key := it.Key()
	parent := schema
	cur := out.Values
	for i, seg := range it.Path {
		p, err := property(parent, it.Path[:i+1])
		if err != nil {
			return err
		}
		if i == 0 && !slices.Contains(out.Keys, seg) {
			out.Keys = append(out.Keys, seg)
		}
		if i == len(it.Path)-1 {
			return setValue(cur, seg, p, it, state, opt)
		}
		// An intermediate segment: an object property with properties of its own.
		if !allowsObject(p) {
			return usage("%s: %s is not an object, so it has no fields", keyName(key), keyName(strings.Join(it.Path[:i+1], ".")))
		}
		joined := strings.Join(it.Path[:i+1], "\x00")
		if state[joined] == stateWhole || state[joined] == stateElems {
			return usage("%s: %s is given whole and by its fields", keyName(key), keyName(strings.Join(it.Path[:i+1], ".")))
		}
		state[joined] = stateFields
		next, ok := cur[seg].(map[string]any)
		if !ok {
			next = map[string]any{}
			cur[seg] = next
			if i == 0 {
				out.dotted[seg] = true
			}
		}
		cur, parent = next, p
	}
	return nil
}

// property returns the schema of the last segment of path under parent: a declared property, else the
// additionalProperties schema when it is one. An unknown key lists the valid ones and the closest.
func property(parent map[string]any, path []string) (map[string]any, error) {
	name := path[len(path)-1]
	props, _ := parent["properties"].(map[string]any)
	if p, ok := props[name]; ok {
		m, _ := p.(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		return m, nil
	}
	if ap, ok := parent["additionalProperties"].(map[string]any); ok {
		return ap, nil
	}
	if ap, ok := parent["additionalProperties"].(bool); ok && ap && len(props) == 0 {
		return map[string]any{}, nil
	}
	if _, set := parent["additionalProperties"]; !set && props == nil && parent["type"] == nil {
		return map[string]any{}, nil // a schema that declares nothing takes any key
	}
	valid := make([]string, 0, len(props))
	for k := range props {
		valid = append(valid, k)
	}
	slices.Sort(valid)
	where := ""
	if len(path) > 1 {
		where = " of " + keyName(strings.Join(path[:len(path)-1], "."))
	}
	msg := fmt.Sprintf("unknown field %s%s", keyName(name), where)
	if c := closest(name, valid); c != "" {
		msg += fmt.Sprintf("; did you mean %s?", c)
	}
	if len(valid) > 0 {
		msg += " Valid fields: " + strings.Join(valid, ", ")
	}
	return nil, usage("%s", msg)
}

// Path states, to refuse a key given twice and a key given both whole and by its fields or elements.
const (
	stateWhole  = "whole"  // a value set once
	stateElems  = "elems"  // array elements appended by repeated keys
	stateFields = "fields" // an object built by dotted keys
)

// setValue sets the last segment of an item in cur.
func setValue(cur map[string]any, seg string, p map[string]any, it Item, state map[string]string, opt Options) error {
	key := it.Key()
	joined := strings.Join(it.Path, "\x00")
	if state[joined] == stateFields {
		return usage("%s is given whole and by its fields", keyName(key))
	}
	types, _, complexType := typesOf(p)
	isArray := len(types) == 1 && types[0] == "array"
	var v any
	var err error
	if it.Op == opFile && StageField(p) { // `file@=path` stages the file; the field takes its reference
		if opt.Stage == nil {
			return usage("%s@= stages a file, which this command can't do; stage it with `kelso file stage` and pass %s:='{\"stage\": \"stg_…\"}'", keyName(key), keyName(key))
		}
		if state[joined] != "" && !isArray {
			return usage("%s is given twice", keyName(key))
		}
		ref, err := opt.Stage(key, it.Raw)
		if err != nil {
			return err
		}
		if isArray { // kit.FilesField: each files@=path stages one more file
			return appendElem(cur, seg, key, ref, state, joined)
		}
		state[joined] = stateWhole
		cur[seg] = ref
		return nil
	}
	switch it.Op {
	case opText, opFile:
		text := it.Raw
		if it.Op == opFile {
			b, err := readItemFile(key, it.Raw, opt)
			if err != nil {
				return err
			}
			text = string(b)
		}
		if isArray {
			// `labels=["board"]` means the list, but `=` is literal text: it would add the one element `["board"]`. Text that is
			// a JSON list or object is refused for an array; `[WIP]` and other text that isn't JSON stays an element.
			if it.Op == opText && jsonContainer(text) {
				return usage("%s is a list and %s=… is one element as text: give each element as %s=<value>, or the "+
					"whole list as JSON with %s:='[…]'", keyName(key), keyName(key), keyName(key), keyName(key))
			}
			elem, _ := p["items"].(map[string]any)
			if v, err = typeText(key, elem, text, it.Op == opFile); err != nil {
				return err
			}
			return appendElem(cur, seg, key, v, state, joined)
		}
		if complexType {
			return usage("%s takes JSON: use %s:='…'", keyName(key), keyName(key))
		}
		if v, err = typeText(key, p, text, it.Op == opFile); err != nil {
			return err
		}
	case opJSON, opJSONFile:
		raw := []byte(it.Raw)
		if it.Op == opJSONFile {
			if raw, err = readItemFile(key, it.Raw, opt); err != nil {
				return err
			}
		}
		if v, err = decodeJSON(raw); err != nil {
			return usage("%s%s takes one JSON value", keyName(key), it.Op)
		}
		// A JSON value that isn't a list is one element of an array, except null for a nullable array: that is
		// the array's own null, not [null].
		if _, isList := v.([]any); isArray && !isList && (v != nil || !nullableSchema(p)) {
			return appendElem(cur, seg, key, v, state, joined)
		}
	}
	switch state[joined] {
	case stateElems:
		return usage("%s is given whole and by elements", keyName(key))
	case stateWhole:
		return usage("%s is given twice (an array takes repeated keys; other fields take one)", keyName(key))
	}
	state[joined] = stateWhole
	cur[seg] = v
	return nil
}

func appendElem(cur map[string]any, seg, key string, v any, state map[string]string, joined string) error {
	if state[joined] == stateWhole {
		return usage("%s is given whole and by elements", keyName(key))
	}
	state[joined] = stateElems
	list, _ := cur[seg].([]any)
	cur[seg] = append(list, v)
	return nil
}

func readItemFile(key, path string, opt Options) ([]byte, error) {
	if path == "-" {
		return opt.Stdin.Read(key + "@=-")
	}
	return opt.readFile(key+"@=", path)
}

func decodeJSON(raw []byte) (any, error) {
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return nil, err
	}
	if _, err := d.Token(); err == nil {
		return nil, fmt.Errorf("trailing data")
	}
	return v, nil
}

// typesOf returns the JSON types a schema allows (without null), whether it allows null, and whether it needs `:=`
// (an object, an array of objects, or oneOf/anyOf with an object or array member). A schema without "type" whose
// oneOf/anyOf members are all scalars allows their types.
func typesOf(p map[string]any) (types []string, nullable, complexType bool) {
	if p == nil {
		return nil, false, false
	}
	add := func(t string) {
		if t == "null" {
			nullable = true
			return
		}
		if !slices.Contains(types, t) {
			types = append(types, t)
		}
	}
	switch t := p["type"].(type) {
	case string:
		add(t)
	case []any:
		for _, x := range t {
			if s, ok := x.(string); ok {
				add(s)
			}
		}
	}
	if p["type"] == nil {
		for _, k := range []string{"oneOf", "anyOf"} {
			members, _ := p[k].([]any)
			for _, m := range members {
				mm, _ := m.(map[string]any)
				mt, mn, mc := typesOf(mm)
				if mc || len(mt) == 0 && !mn {
					complexType = true
				}
				nullable = nullable || mn
				for _, t := range mt {
					add(t)
				}
			}
		}
		if p["type"] == nil && len(types) == 0 && p["properties"] != nil {
			add("object")
		}
	}
	for _, t := range types {
		if t == "object" {
			complexType = true
		}
	}
	if len(types) == 1 && types[0] == "array" {
		items, _ := p["items"].(map[string]any)
		it, _, ic := typesOf(items)
		if ic || slices.Contains(it, "array") {
			complexType = true
		}
	}
	return types, nullable, complexType
}

func nullableSchema(p map[string]any) bool {
	_, nullable, _ := typesOf(p)
	return nullable
}

func allowsObject(p map[string]any) bool {
	types, _, _ := typesOf(p)
	return slices.Contains(types, "object") || (p["type"] == nil && p["properties"] != nil)
}

// typeText types the text of a `key=value` (or `key@=path`) item by its property's schema.
func typeText(key string, p map[string]any, text string, fromFile bool) (any, error) {
	types, nullable, complexType := typesOf(p)
	if complexType {
		return nil, usage("%s takes JSON: use %s:='…'", keyName(key), keyName(key))
	}
	if nullable && text == "null" && !fromFile {
		return nil, nil
	}
	if len(types) == 0 || slices.Contains(types, "string") {
		return text, nil
	}
	if fromFile {
		text = strings.TrimSpace(text)
	}
	t := types[0]
	if len(types) == 2 && slices.Contains(types, "integer") && slices.Contains(types, "number") {
		t = "number"
	} else if len(types) > 1 {
		return nil, usage("%s can be %s: give it as JSON with %s:=…", keyName(key), strings.Join(types, " or "), keyName(key))
	}
	switch t {
	case "integer":
		if !integerText.MatchString(text) {
			return nil, usage("%s takes a whole number (use %s:=… for JSON)", keyName(key), keyName(key))
		}
		n := json.Number(strings.TrimPrefix(text, "+"))
		if err := checkBounds(key, p, string(n)); err != nil {
			return nil, err
		}
		return n, nil
	case "number":
		if !numberText.MatchString(text) {
			return nil, usage("%s takes a number (use %s:=… for JSON)", keyName(key), keyName(key))
		}
		if err := checkBounds(key, p, text); err != nil {
			return nil, err
		}
		return json.Number(text), nil
	case "boolean":
		switch text {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
		return nil, usage("%s takes true or false", keyName(key))
	case "null":
		return nil, usage("%s takes null", keyName(key))
	}
	return nil, usage("%s takes JSON: use %s:='…'", keyName(key), keyName(key))
}

var (
	integerText = regexp.MustCompile(`^-?(0|[1-9][0-9]*)$`)
	numberText  = regexp.MustCompile(`^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?$`)
)

// checkBounds checks a number's text against minimum, maximum, exclusiveMinimum and exclusiveMaximum, exactly.
func checkBounds(key string, p map[string]any, text string) error {
	v, ok := new(big.Rat).SetString(text)
	if !ok {
		return usage("%s takes a number", keyName(key))
	}
	bound := func(name string) (*big.Rat, bool) {
		var s string
		switch b := p[name].(type) {
		case float64:
			s = fmt.Sprint(b)
		case json.Number:
			s = b.String()
		case int:
			s = fmt.Sprint(b)
		case int64:
			s = fmt.Sprint(b)
		default:
			return nil, false
		}
		r, ok := new(big.Rat).SetString(s)
		return r, ok
	}
	if b, ok := bound("minimum"); ok && v.Cmp(b) < 0 {
		return usage("%s is below its minimum %s", keyName(key), b.RatString())
	}
	if b, ok := bound("maximum"); ok && v.Cmp(b) > 0 {
		return usage("%s is above its maximum %s", keyName(key), b.RatString())
	}
	if b, ok := bound("exclusiveMinimum"); ok && v.Cmp(b) <= 0 {
		return usage("%s must be above %s", keyName(key), b.RatString())
	}
	if b, ok := bound("exclusiveMaximum"); ok && v.Cmp(b) >= 0 {
		return usage("%s must be below %s", keyName(key), b.RatString())
	}
	return nil
}

// keyName keeps a key printable and short in messages.
func keyName(s string) string {
	if len(s) > 64 {
		s = s[:8] + "…"
	}
	for _, r := range s {
		if r != '-' && r != '_' && r != '.' && r != '=' && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && r != '…' {
			return "(unprintable key)"
		}
	}
	return s
}

// closest returns the valid key nearest to name by edit distance, when it is near enough to be a typo.
func closest(name string, valid []string) string {
	best, bestD := "", 0
	for _, v := range valid {
		d := Distance(name, v)
		if best == "" || d < bestD {
			best, bestD = v, d
		}
	}
	if best == "" || bestD > max(2, len(name)/2) {
		return ""
	}
	return best
}

// Distance is the Levenshtein distance between a and b (bytes).
func Distance(a, b string) int {
	prev := make([]int, len(b)+1)
	cur := make([]int, len(b)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(a); i++ {
		cur[0] = i
		for j := 1; j <= len(b); j++ {
			cost := 1
			if a[i-1] == b[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
		}
		prev, cur = cur, prev
	}
	return prev[len(b)]
}

// SchemaShape returns what items a property's schema takes: its JSON types (without null), whether it is nullable,
// and whether it takes only JSON (`:=`): an object, an array of objects, or oneOf/anyOf with such members.
func SchemaShape(p map[string]any) (types []string, nullable, jsonOnly bool) { return typesOf(p) }

// jsonContainer reports whether text is a JSON array or object.
func jsonContainer(text string) bool {
	t := strings.TrimSpace(text)
	if t == "" || t[0] != '[' && t[0] != '{' {
		return false
	}
	_, err := decodeJSON([]byte(t))
	return err == nil
}

// StageField reports whether a property's schema is a staged-file reference (x-kelso: [stage], kit.FileField).
func StageField(p map[string]any) bool {
	tags, _ := p["x-kelso"].([]any)
	for _, t := range tags {
		if t == "stage" {
			return true
		}
	}
	return false
}
