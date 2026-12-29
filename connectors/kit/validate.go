package kit

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"viakelso.com/kelso/api/problem"
)

// Input limits. An op input is untrusted (it comes from an agent), so it is checked before it is decoded.
const (
	MaxInputBytes = 1 << 20 // whole JSON document
	MaxInputDepth = 32      // nesting of objects and arrays
)

// Input is a validated op input: the typed value and its generic JSON form (objects as map[string]any, numbers as
// json.Number), which summaries, targets, args and the cursor binding read.
type input[In any] struct {
	value   In
	generic map[string]any
}

// decodeInput checks raw against the model of In and decodes it. Errors are *CallError with code invalid_input;
// their reasons name the field path and the broken rule, never the value.
func decodeInput[In any](n *node, raw json.RawMessage) (input[In], error) {
	var zero input[In]
	if len(bytes.TrimSpace(raw)) == 0 {
		raw = json.RawMessage("{}")
	}
	if err := scanJSON(raw); err != nil {
		return zero, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var g any
	if err := dec.Decode(&g); err != nil {
		return zero, invalidInput("input is not valid JSON")
	}
	obj, ok := g.(map[string]any)
	if !ok {
		return zero, invalidInput("input must be a JSON object")
	}
	if err := n.check("input", obj); err != nil {
		return zero, err
	}
	folded, err := n.foldAliases(obj)
	if err != nil {
		return zero, err
	}
	if folded {
		if raw, err = json.Marshal(obj); err != nil {
			return zero, invalidInput("input can't be re-encoded")
		}
	}
	td := json.NewDecoder(bytes.NewReader(raw))
	td.DisallowUnknownFields()
	var v In
	if err := td.Decode(&v); err != nil {
		// The generic check above accepts only what the typed decoder accepts; this is a defence.
		return zero, invalidInput("input does not match the op's input type")
	}
	return input[In]{value: v, generic: obj}, nil
}

// foldAliases moves each alias_of field of the input object into its canonical field, in place: both sent is
// invalid_input, and so is neither (one of them is required). It reports whether it changed obj.
func (n *node) foldAliases(obj map[string]any) (bool, error) {
	if n.kind != kObject {
		return false, nil
	}
	folded := false
	for _, f := range n.fields {
		c := f.tags.aliasOf
		if c == "" {
			continue
		}
		v, has := obj[f.name]
		if _, both := obj[c]; has && both {
			return false, invalidInput("input." + f.name + " and input." + c + " name the same value: send one")
		}
		if has {
			obj[c] = v
			delete(obj, f.name)
			folded = true
		}
	}
	for _, f := range n.fields {
		if c := f.tags.aliasOf; c != "" {
			if _, ok := obj[c]; !ok {
				return false, invalidInput("input." + c + ": is required (or input." + f.name + ")")
			}
		}
	}
	return folded, nil
}

// aliases maps the input object's alias_of fields to the fields they name; nil when there is none.
func (n *node) aliases() map[string]string {
	if n.kind != kObject {
		return nil
	}
	var out map[string]string
	for _, f := range n.fields {
		if c := f.tags.aliasOf; c != "" {
			if out == nil {
				out = map[string]string{}
			}
			out[f.name] = c
		}
	}
	return out
}

// hasAliases reports whether the input object has an alias_of field.
func (n *node) hasAliases() bool {
	return n.kind == kObject && slices.ContainsFunc(n.fields, func(f *field) bool { return f.tags.aliasOf != "" })
}

func invalidInput(reason string) *CallError {
	return &CallError{Code: problem.InvalidInput, Reason: reason}
}

// scanJSON checks the raw document before any decoding: size, UTF-8, one top-level object, nesting depth and
// duplicate object keys (a duplicate key would make the value the audit log shows differ from the one acted on).
func scanJSON(raw []byte) error {
	if len(raw) > MaxInputBytes {
		return invalidInput("input is larger than " + strconv.Itoa(MaxInputBytes) + " bytes")
	}
	if !utf8.Valid(raw) {
		return invalidInput("input is not valid UTF-8")
	}
	type frame struct {
		obj     bool
		keyNext bool
		keys    map[string]struct{}
	}
	var stack []frame
	tops := 0
	valueDone := func() {
		if n := len(stack); n > 0 {
			if stack[n-1].obj {
				stack[n-1].keyNext = true
			}
		} else {
			tops++
		}
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	first := true
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return invalidInput("input is not valid JSON")
		}
		if first {
			if d, ok := tok.(json.Delim); !ok || d != '{' {
				return invalidInput("input must be a JSON object")
			}
			first = false
		}
		if n := len(stack); n > 0 && stack[n-1].obj && stack[n-1].keyNext {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			k, ok := tok.(string)
			if !ok {
				return invalidInput("input is not valid JSON")
			}
			if _, dup := stack[n-1].keys[k]; dup {
				return invalidInput("input has a duplicate object key")
			}
			stack[n-1].keys[k] = struct{}{}
			stack[n-1].keyNext = false
			continue
		}
		switch tok {
		case json.Delim('{'), json.Delim('['):
			if len(stack) >= MaxInputDepth {
				return invalidInput("input is nested deeper than " + strconv.Itoa(MaxInputDepth))
			}
			obj := tok == json.Delim('{')
			stack = append(stack, frame{obj: obj, keyNext: obj, keys: map[string]struct{}{}})
		case json.Delim(']'), json.Delim('}'):
			stack = stack[:len(stack)-1]
			valueDone()
		default:
			valueDone()
		}
	}
	if tops > 1 {
		return invalidInput("input has more than one JSON value")
	}
	if tops != 1 {
		return invalidInput("input is not valid JSON")
	}
	return nil
}

// check validates a generic JSON value v against the node. path names the place for error reasons.
func (n *node) check(path string, v any) error {
	if v == nil {
		if n.nullable || n.kind == kAny {
			return nil
		}
		return invalidInput(path + ": must not be null")
	}
	switch n.kind {
	case kAny:
		return nil
	case kString:
		if _, ok := v.(string); !ok {
			return invalidInput(path + ": must be a string")
		}
	case kTime:
		s, ok := v.(string)
		if !ok {
			return invalidInput(path + ": must be a date-time string")
		}
		if _, err := time.Parse(time.RFC3339Nano, s); err != nil {
			return invalidInput(path + ": must be an RFC 3339 date-time")
		}
	case kBytes:
		s, ok := v.(string)
		if !ok {
			return invalidInput(path + ": must be a base64 string")
		}
		if _, err := base64.StdEncoding.DecodeString(s); err != nil {
			return invalidInput(path + ": must be standard base64")
		}
	case kBool:
		if _, ok := v.(bool); !ok {
			return invalidInput(path + ": must be a boolean")
		}
	case kInt, kUint, kFloat:
		num, ok := v.(json.Number)
		if !ok {
			return invalidInput(path + ": must be a number")
		}
		return n.checkNumber(path, num)
	case kArray:
		arr, ok := v.([]any)
		if !ok {
			return invalidInput(path + ": must be a list")
		}
		if n.rt.Kind() == reflect.Array && len(arr) > n.rt.Len() {
			return invalidInput(path + ": has too many items")
		}
		for i, e := range arr {
			if err := n.elem.check(path+"["+strconv.Itoa(i)+"]", e); err != nil {
				return err
			}
		}
	case kMap:
		m, ok := v.(map[string]any)
		if !ok {
			return invalidInput(path + ": must be an object")
		}
		for _, k := range sortedKeys(m) {
			// Map keys are input data; they never appear in reasons.
			if err := n.elem.check(path+"[…]", m[k]); err != nil {
				return err
			}
		}
	case kObject:
		m, ok := v.(map[string]any)
		if !ok {
			return invalidInput(path + ": must be an object")
		}
		for _, k := range sortedKeys(m) {
			if _, known := n.byName[k]; !known {
				// The unknown name is input data and may be anything; it is not echoed.
				return invalidInput(path + ": has an unknown field")
			}
		}
		for _, f := range n.fields {
			fv, present := m[f.name]
			p := path + "." + f.name
			if !present {
				if f.required {
					return invalidInput(p + ": is required")
				}
				continue
			}
			if err := f.t.check(p, fv); err != nil {
				return err
			}
			if err := f.checkConstraints(p, fv); err != nil {
				return err
			}
		}
	}
	return nil
}

func (n *node) checkNumber(path string, num json.Number) error {
	s := num.String()
	switch n.kind {
	case kInt:
		if _, err := strconv.ParseInt(s, 10, n.rt.Bits()); err != nil {
			return invalidInput(path + ": must be an integer in range")
		}
	case kUint:
		if _, err := strconv.ParseUint(s, 10, n.rt.Bits()); err != nil {
			return invalidInput(path + ": must be a non-negative integer in range")
		}
	case kFloat:
		f, err := strconv.ParseFloat(s, n.rt.Bits())
		if err != nil || math.IsInf(f, 0) {
			return invalidInput(path + ": must be a finite number")
		}
	}
	return nil
}

// checkConstraints applies the jsonschema tag of a field to its (already type-checked) value.
func (f *field) checkConstraints(path string, v any) error {
	c := f.cons
	if v == nil {
		return nil
	}
	if f.t.kind == kArray {
		arr, _ := v.([]any)
		if c.minItems != nil && len(arr) < *c.minItems {
			return invalidInput(path + ": needs at least " + strconv.Itoa(*c.minItems) + " items")
		}
		if c.maxItems != nil && len(arr) > *c.maxItems {
			return invalidInput(path + ": allows at most " + strconv.Itoa(*c.maxItems) + " items")
		}
		for i, e := range arr {
			if err := c.checkScalar(path+"["+strconv.Itoa(i)+"]", e); err != nil {
				return err
			}
		}
		return nil
	}
	return c.checkScalar(path, v)
}

func (c constraints) checkScalar(path string, v any) error {
	switch x := v.(type) {
	case string:
		n := utf8.RuneCountInString(x)
		if c.minLength != nil && n < *c.minLength {
			return invalidInput(path + ": shorter than " + strconv.Itoa(*c.minLength) + " characters")
		}
		if c.maxLength != nil && n > *c.maxLength {
			return invalidInput(path + ": longer than " + strconv.Itoa(*c.maxLength) + " characters")
		}
		if len(c.enum) > 0 && !slices.Contains(c.enum, x) {
			return invalidInput(path + ": must be one of " + strings.Join(c.enum, ", "))
		}
		if c.re != nil && !c.re.MatchString(x) {
			return invalidInput(path + ": does not match the pattern " + c.pattern)
		}
	case json.Number:
		f, err := strconv.ParseFloat(x.String(), 64)
		if err != nil {
			return invalidInput(path + ": must be a number")
		}
		if c.minimum != nil && f < *c.minimum {
			return invalidInput(path + ": below the minimum " + strconv.FormatFloat(*c.minimum, 'g', -1, 64))
		}
		if c.maximum != nil && f > *c.maximum {
			return invalidInput(path + ": above the maximum " + strconv.FormatFloat(*c.maximum, 'g', -1, 64))
		}
	}
	return nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
