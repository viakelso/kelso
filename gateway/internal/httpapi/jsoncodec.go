package httpapi

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"reflect"
	"strconv"
	"strings"

	"github.com/oapi-codegen/runtime"
)

// Request bodies keep their numbers as written (json.Number), never as float64: an op's input, a vendor tool's
// arguments, GraphQL variables and a raw JSON body go on exactly as the caller sent them, and an integer a float64
// can't hold is refused by the hash (jcs) with a message saying to send it as a string, never rounded. The
// generated server decodes bodies through oapi-codegen's process-wide codec; the gateway is the only program that
// links this package, so it sets the codec once here.
func init() { runtime.SetJSONCodec(numberCodec{}) }

// numberCodec is encoding/json with UseNumber on decode; encoding is unchanged (json.Number writes its digits).
type numberCodec struct{}

func (numberCodec) Marshal(v any) ([]byte, error) { return json.Marshal(v) }

func (numberCodec) Unmarshal(data []byte, v any) error {
	if err := exactKeys(data, v); err != nil {
		return err
	}
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); !errors.Is(err, io.EOF) {
		return errors.New("json: data after the value")
	}
	return nil
}

func (numberCodec) MarshalWrite(w io.Writer, v any) error { return json.NewEncoder(w).Encode(v) }

func (c numberCodec) UnmarshalRead(r io.Reader, v any) error {
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return c.Unmarshal(data, v)
}

// exactKeys refuses a body with an object key that encoding/json would decode into a field it isn't byte-equal to:
// encoding/json matches names case-insensitively, with Unicode folds (ſ for s, K for k), and the last of two such keys
// wins, while a step-up's statement and a change set's diff read keys exactly. So
// {"scopes":["read"],"ſcopes":["admin"]} would show read and apply admin. Checked at every depth the target type
// fixes: only a struct's fields fold, so a map's or an interface's keys, and those under a type that decodes
// itself, are left as they came. A key no field matches is left as encoding/json leaves it (ignored); a step-up
// body refuses it too (authn).
func exactKeys(data []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	var tree any
	if err := d.Decode(&tree); err != nil {
		return nil // the decode proper reports it
	}
	return keysFor(tree, reflect.TypeOf(v), "")
}

var unmarshaler = reflect.TypeFor[json.Unmarshaler]()

func keysFor(v any, t reflect.Type, at string) error {
	for t != nil && t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == nil || reflect.PointerTo(t).Implements(unmarshaler) || t.Implements(unmarshaler) || t.Kind() == reflect.Interface {
		// A type that decodes itself, or a value kept as it came (an op's input, a raw body): its keys are matched
		// exactly or not at all, so "Status" beside "status" is two keys, the caller's own.
		return nil
	}
	switch t.Kind() {
	case reflect.Struct:
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		fields := jsonFields(t)
		for k, x := range obj {
			if ft, ok := fields[k]; ok {
				if err := keysFor(x, ft, at+"."+k); err != nil {
					return err
				}
				continue
			}
			for name := range fields {
				if strings.EqualFold(name, k) {
					return fmt.Errorf("json: %s%s: the key %q is not spelled as the field %q", "body", at, k, name)
				}
			}
		}
	case reflect.Map:
		obj, ok := v.(map[string]any)
		if !ok {
			return nil
		}
		for k, x := range obj {
			if err := keysFor(x, t.Elem(), at+"."+k); err != nil {
				return err
			}
		}
	case reflect.Slice, reflect.Array:
		arr, ok := v.([]any)
		if !ok {
			return nil
		}
		for i, x := range arr {
			if err := keysFor(x, t.Elem(), at+"["+strconv.Itoa(i)+"]"); err != nil {
				return err
			}
		}
	}
	return nil
}

// jsonFields are the names encoding/json gives a struct's fields, with their types (embedded structs flattened).
func jsonFields(t reflect.Type) map[string]reflect.Type {
	out := map[string]reflect.Type{}
	for i := range t.NumField() {
		f := t.Field(i)
		tag := f.Tag.Get("json")
		if tag == "-" {
			continue
		}
		name, _, _ := strings.Cut(tag, ",")
		if f.Anonymous && name == "" {
			ft := f.Type
			if ft.Kind() == reflect.Pointer {
				ft = ft.Elem()
			}
			if ft.Kind() == reflect.Struct {
				for k, v := range jsonFields(ft) {
					if _, dup := out[k]; !dup {
						out[k] = v
					}
				}
				continue
			}
		}
		if !f.IsExported() {
			continue
		}
		if name == "" {
			name = f.Name
		}
		out[name] = f.Type
	}
	return out
}
