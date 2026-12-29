package kit

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// This file builds a model of an op's input or output Go type from its struct tags. The model drives the JSON
// Schema (schema.go), input validation (validate.go), summaries, targets, redaction and projection. Models are
// built once per type and cached.
//
// Field tags (09 Operation definition):
//
//	json:"name,omitempty"   wire name; a field without omitempty and not a pointer is required
//	doc:"…"                 the field's description; required on every input field
//	kelso:"…"               comma-separated: summary, summary_trim=N, summary_safe, sensitive, target, free_text,
//	                        view=standard|full (output fields: the smallest fields preset that shows them),
//	                        alias_of=name (input fields: another name for the field name; see fieldTags.aliasOf),
//	                        wire=name (input fields: the name the service's request carries the field under)
//	jsonschema:"…"          comma-separated constraints: minLength=, maxLength=, minItems=, maxItems=, minimum=,
//	                        maximum=, pattern=, enum=a|b|c, format=
//
// On a slice field, string and number constraints apply to the items. pattern is a Go RE2 expression, published
// as the schema's pattern; keep patterns to the subset RE2 and ECMA-262 read alike (classes, anchors, quantifiers,
// no look-around or backreferences), since clients validate with ECMA-262. format is published as an annotation
// only (as JSON Schema 2020-12 does by default) and is not validated, except that time.Time fields must be RFC 3339.
// summary, summary_safe and summary_trim are allowed only on scalars and lists of scalars.

type kind uint8

const (
	kString kind = iota + 1
	kBool
	kInt
	kUint
	kFloat
	kArray
	kMap
	kObject
	kAny
	kTime
	kBytes
)

// node is the model of one Go type.
type node struct {
	kind     kind
	rt       reflect.Type // the type without pointer indirection
	nullable bool         // the Go type is a pointer (or an interface): null decodes to nil
	elem     *node        // kArray, kMap
	fields   []*field     // kObject, in declaration order (embedded structs flattened)
	byName   map[string]*field
}

// field is one member of an object.
type field struct {
	name      string
	goName    string
	index     []int
	omitempty bool
	required  bool
	doc       string
	tags      fieldTags
	cons      constraints
	t         *node
}

// fieldTags are the kelso:"…" tokens of a field.
type fieldTags struct {
	summary     bool
	summaryTrim int // 0 if not set
	summarySafe bool
	sensitive   bool
	target      bool
	freeText    bool
	stage       bool   // an upload op's staged file (kit.FileField): the CLI stages file@=path into it
	view        Fields // "" (always shown), FieldsStandard or FieldsFull
	// aliasOf (alias_of=name) makes an input field another name for the field name: decoding folds it into that
	// field before anything reads the input (foldAliases), so targets, the arguments, the summary, the descriptor
	// hash, approvals and audit only ever see the canonical name. Sending both is invalid_input, and one of them
	// is required.
	aliasOf string
	// wire (wire=name) is the name the service's request carries the field under when it differs from the input's
	// (Confluence's body member spaceId for the input's space). A manifest's bind may name it for a target field:
	// the approval statement binds what the request carries, so bind names the wire name.
	wire string
}

// summaryable reports whether the field may appear in a summary at all.
func (t fieldTags) summaryable() bool { return t.summary || t.summarySafe || t.summaryTrim > 0 }

// list returns the tags as schema annotations ("x-kelso"), sorted.
func (t fieldTags) list() []string {
	var out []string
	if t.freeText {
		out = append(out, "free_text")
	}
	if t.sensitive {
		out = append(out, "sensitive")
	}
	if t.stage {
		out = append(out, "stage")
	}
	if t.summary || t.summarySafe || t.summaryTrim > 0 {
		out = append(out, "summary")
	}
	if t.target {
		out = append(out, "target")
	}
	return out
}

// constraints are the jsonschema:"…" values of a field.
type constraints struct {
	minLength, maxLength *int
	minItems, maxItems   *int
	minimum, maximum     *float64
	pattern              string
	re                   *regexp.Regexp
	enum                 []string
	format               string
}

func (c constraints) stringish() bool {
	return c.minLength != nil || c.maxLength != nil || c.pattern != "" || len(c.enum) > 0 || c.format != ""
}

func (c constraints) numeric() bool { return c.minimum != nil || c.maximum != nil }

var (
	rawMessageType = reflect.TypeFor[json.RawMessage]()
	timeType       = reflect.TypeFor[time.Time]()
	bytesType      = reflect.TypeFor[[]byte]()
	unmarshalerT   = reflect.TypeFor[json.Unmarshaler]()
	textUnmarshalT = reflect.TypeFor[encoding.TextUnmarshaler]()
)

var modelCache sync.Map // reflect.Type → modelResult

type modelResult struct {
	n   *node
	err error
}

// modelOf returns the cached model of t.
func modelOf(t reflect.Type) (*node, error) {
	if v, ok := modelCache.Load(t); ok {
		r := v.(modelResult)
		return r.n, r.err
	}
	n, err := build(t, map[reflect.Type]bool{})
	modelCache.Store(t, modelResult{n, err})
	return n, err
}

func build(t reflect.Type, visiting map[reflect.Type]bool) (*node, error) {
	nullable := false
	for t.Kind() == reflect.Pointer {
		nullable = true
		t = t.Elem()
	}
	n := &node{rt: t, nullable: nullable}
	switch {
	case t == rawMessageType:
		n.kind, n.nullable = kAny, true
		return n, nil
	case t == timeType:
		n.kind = kTime
		return n, nil
	case t == bytesType:
		n.kind = kBytes
		return n, nil
	case reflect.PointerTo(t).Implements(unmarshalerT) || reflect.PointerTo(t).Implements(textUnmarshalT):
		return nil, fmt.Errorf("type %s has its own JSON decoding; its schema can't be derived", t)
	}
	switch t.Kind() {
	case reflect.String:
		n.kind = kString
	case reflect.Bool:
		n.kind = kBool
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n.kind = kInt
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n.kind = kUint
	case reflect.Float32, reflect.Float64:
		n.kind = kFloat
	case reflect.Interface:
		if t.NumMethod() != 0 {
			return nil, fmt.Errorf("interface type %s is not supported", t)
		}
		n.kind, n.nullable = kAny, true
	case reflect.Slice, reflect.Array:
		e, err := build(t.Elem(), visiting)
		if err != nil {
			return nil, err
		}
		n.kind, n.elem = kArray, e
	case reflect.Map:
		if t.Key().Kind() != reflect.String {
			return nil, fmt.Errorf("map %s: keys must be strings", t)
		}
		e, err := build(t.Elem(), visiting)
		if err != nil {
			return nil, err
		}
		n.kind, n.elem = kMap, e
	case reflect.Struct:
		if visiting[t] {
			return nil, fmt.Errorf("type %s is recursive; recursive types are not supported", t)
		}
		visiting[t] = true
		defer delete(visiting, t)
		n.kind, n.byName = kObject, map[string]*field{}
		if err := collectFields(n, t, nil, visiting); err != nil {
			return nil, err
		}
		if err := checkAliases(n, t); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("type %s (%s) is not supported", t, t.Kind())
	}
	return n, nil
}

func collectFields(n *node, t reflect.Type, prefix []int, visiting map[reflect.Type]bool) error {
	for i := range t.NumField() {
		sf := t.Field(i)
		idx := append(slices.Clone(prefix), i)
		tag := sf.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, opts, _ := strings.Cut(tag, ",")
		if sf.Anonymous && name == "" {
			ft := sf.Type
			if ft.Kind() == reflect.Pointer {
				return fmt.Errorf("%s: embedded pointer %s is not supported", t, ft)
			}
			if ft.Kind() == reflect.Struct {
				if err := collectFields(n, ft, idx, visiting); err != nil {
					return err
				}
				continue
			}
		}
		if !sf.IsExported() {
			continue
		}
		if name == "" {
			name = sf.Name
		}
		f := &field{name: name, goName: sf.Name, index: idx, doc: strings.TrimSpace(sf.Tag.Get("doc"))}
		for o := range strings.SplitSeq(opts, ",") {
			switch o {
			case "omitempty", "omitzero":
				f.omitempty = true
			case "string":
				return fmt.Errorf("%s.%s: the json string option is not supported", t, sf.Name)
			}
		}
		ft, err := build(sf.Type, visiting)
		if err != nil {
			return fmt.Errorf("%s.%s: %w", t, sf.Name, err)
		}
		f.t = ft
		f.required = !f.omitempty && !ft.nullable
		if f.tags, err = parseKelsoTag(sf.Tag.Get("kelso")); err != nil {
			return fmt.Errorf("%s.%s: %w", t, sf.Name, err)
		}
		if f.cons, err = parseSchemaTag(sf.Tag.Get("jsonschema")); err != nil {
			return fmt.Errorf("%s.%s: %w", t, sf.Name, err)
		}
		if t == pageInputType {
			pageInputDefaults(f)
		}
		if err := checkConstraintsFit(f); err != nil {
			return fmt.Errorf("%s.%s: %w", t, sf.Name, err)
		}
		if f.tags.summaryable() && !scalarish(f.t) {
			// A summary renders the whole value; an object could carry a nested sensitive field into approval
			// cards and the audit log.
			return fmt.Errorf("%s.%s: summary tags are allowed only on scalars and lists of scalars", t, sf.Name)
		}
		if _, dup := n.byName[name]; dup {
			return fmt.Errorf("%s: duplicate JSON field name %q", t, name)
		}
		n.byName[name] = f
		n.fields = append(n.fields, f)
	}
	return nil
}

func parseKelsoTag(tag string) (fieldTags, error) {
	var t fieldTags
	if tag == "" {
		return t, nil
	}
	for tok := range strings.SplitSeq(tag, ",") {
		k, v, hasV := strings.Cut(strings.TrimSpace(tok), "=")
		switch {
		case k == "summary" && !hasV:
			t.summary = true
		case k == "summary_safe" && !hasV:
			t.summarySafe = true
		case k == "sensitive" && !hasV:
			t.sensitive = true
		case k == "target" && !hasV:
			t.target = true
		case k == "free_text" && !hasV:
			t.freeText = true
		case k == "stage" && !hasV:
			t.stage = true
		case k == "summary_trim" && hasV:
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > MaxSummaryTrim {
				return t, fmt.Errorf("kelso tag summary_trim=%s: must be 1..%d", v, MaxSummaryTrim)
			}
			t.summaryTrim = n
		case k == "alias_of" && hasV:
			if !aliasNameRE.MatchString(v) {
				return t, fmt.Errorf("kelso tag alias_of=%s: must name a field", v)
			}
			t.aliasOf = v
		case k == "wire" && hasV:
			if !wireNameRE.MatchString(v) {
				return t, fmt.Errorf("kelso tag wire=%s: must be a field name", v)
			}
			t.wire = v
		case k == "view" && hasV:
			switch Fields(v) {
			case FieldsStandard, FieldsFull:
				t.view = Fields(v)
			case FieldsMinimal:
				// the default
			default:
				return t, fmt.Errorf("kelso tag view=%s: must be minimal, standard or full", v)
			}
		default:
			return t, fmt.Errorf("unknown kelso tag %q", tok)
		}
	}
	if t.sensitive && t.summaryable() {
		return t, errors.New("a field can't be both summary and sensitive")
	}
	if t.aliasOf != "" && (t.summaryable() || t.sensitive || t.target || t.freeText || t.view != "") {
		return t, errors.New("an alias_of field takes its canonical field's tags; it can't have its own")
	}
	return t, nil
}

func parseSchemaTag(tag string) (constraints, error) {
	var c constraints
	if tag == "" {
		return c, nil
	}
	for tok := range strings.SplitSeq(tag, ",") {
		k, v, ok := strings.Cut(strings.TrimSpace(tok), "=")
		if !ok {
			return c, fmt.Errorf("jsonschema tag %q: want key=value", tok)
		}
		var err error
		switch k {
		case "minLength":
			c.minLength, err = nonNegInt(v)
		case "maxLength":
			c.maxLength, err = nonNegInt(v)
		case "minItems":
			c.minItems, err = nonNegInt(v)
		case "maxItems":
			c.maxItems, err = nonNegInt(v)
		case "minimum":
			c.minimum, err = float(v)
		case "maximum":
			c.maximum, err = float(v)
		case "pattern":
			c.pattern = v
			c.re, err = regexp.Compile(v)
		case "enum":
			c.enum = strings.Split(v, "|")
		case "format":
			c.format = v
		default:
			err = errors.New("unknown key")
		}
		if err != nil {
			return c, fmt.Errorf("jsonschema tag %q: %w", tok, err)
		}
	}
	return c, nil
}

func nonNegInt(s string) (*int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return nil, errors.New("want a non-negative integer")
	}
	return &n, nil
}

func float(s string) (*float64, error) {
	f, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return nil, errors.New("want a number")
	}
	return &f, nil
}

// itemNode is the node string and number constraints apply to: the field's type, or its items for an array.
func (f *field) itemNode() *node {
	if f.t.kind == kArray {
		return f.t.elem
	}
	return f.t
}

func checkConstraintsFit(f *field) error {
	c := f.cons
	if (c.minItems != nil || c.maxItems != nil) && f.t.kind != kArray {
		return errors.New("minItems/maxItems on a field that is not a list")
	}
	it := f.itemNode()
	if c.stringish() && it.kind != kString {
		return errors.New("string constraints on a field that is not a string")
	}
	if c.numeric() && it.kind != kInt && it.kind != kUint && it.kind != kFloat {
		return errors.New("minimum/maximum on a field that is not a number")
	}
	if c.minLength != nil && c.maxLength != nil && *c.minLength > *c.maxLength {
		return errors.New("minLength > maxLength")
	}
	if c.minimum != nil && c.maximum != nil && *c.minimum > *c.maximum {
		return errors.New("minimum > maximum")
	}
	return nil
}

var pageInputType = reflect.TypeFor[PageInput]()

// pageInputDefaults gives the fields of the frozen PageInput type their descriptions and bounds.
func pageInputDefaults(f *field) {
	switch f.name {
	case "limit":
		if f.doc == "" {
			f.doc = "Items per page; the op picks a default and a maximum."
		}
		zero := 0.0
		f.cons.minimum = &zero
	case "cursor":
		if f.doc == "" {
			f.doc = "The next value of the previous page; omit for the first page."
		}
		maxLen := MaxCursorLen
		f.cons.maxLength = &maxLen
	}
}

// aliasNameRE is a field name an alias_of tag may name.
var aliasNameRE = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)

// wireNameRE is a service's name for a field (wire=): it may be camel case.
var wireNameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_]*$`)

// wireTarget reports whether name is the wire name (wire=) of one of n's target fields.
func (n *node) wireTarget(name string) bool {
	for _, f := range n.fields {
		if f.tags.target && f.tags.wire == name {
			return true
		}
	}
	return false
}

// deepAliases reports alias_of fields where decoding doesn't fold them: anywhere below n, and in n itself unless
// root (the input object).
func deepAliases(path string, n *node, root bool) []string {
	if n == nil {
		return nil
	}
	var out []string
	for _, f := range n.fields {
		if f.tags.aliasOf != "" && !root {
			out = append(out, fmt.Sprintf("%s.%s: alias_of is for fields of the input object itself; nothing folds it here",
				path, f.name))
		}
		out = append(out, deepAliases(path+"."+f.name, f.t, false)...)
	}
	return append(out, deepAliases(path+"[]", n.elem, false)...)
}

// checkAliases checks a struct's alias_of fields: each names another field of the struct that is no alias itself,
// both are optional (one of them is required at decoding) and of the same kind.
func checkAliases(n *node, t reflect.Type) error {
	for _, f := range n.fields {
		if f.tags.aliasOf == "" {
			continue
		}
		c, ok := n.byName[f.tags.aliasOf]
		switch {
		case !ok || c == f:
			return fmt.Errorf("%s.%s: alias_of=%s names no other field", t, f.goName, f.tags.aliasOf)
		case c.tags.aliasOf != "":
			return fmt.Errorf("%s.%s: alias_of=%s names an alias", t, f.goName, f.tags.aliasOf)
		case f.required || c.required:
			return fmt.Errorf("%s.%s: an alias and its field are optional (omitempty); decoding requires one", t, f.goName)
		case f.t.kind != c.t.kind:
			return fmt.Errorf("%s.%s: alias_of=%s has another type", t, f.goName, f.tags.aliasOf)
		}
	}
	return nil
}
