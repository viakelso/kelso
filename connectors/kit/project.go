package kit

import "reflect"

// Projections (09 Operation definition): outputs are small, stable views, with fields presets. An input that has
// a top-level field "fields" of type Fields (embed View) gets its output projected automatically: an output field
// tagged kelso:"view=standard" appears in the standard and full presets, one tagged view=full only in full, and an
// untagged field always. Hidden fields are set to their zero value, so they must be omitempty (Check enforces it),
// and an object's truncated (Truncated) drops the hidden fields' cuts.
//
// 09's `raw: true` (the service's full object, still masked and screened) is not provided by the kit: an op
// that needs it declares its own raw field and fills it in Run.

// Fields is a projection preset.
type Fields string

// Presets.
const (
	FieldsMinimal  Fields = "minimal"
	FieldsStandard Fields = "standard" // the default
	FieldsFull     Fields = "full"
)

// View is the projection input an op embeds in its input struct.
type View struct {
	Fields Fields `json:"fields,omitempty" jsonschema:"enum=minimal|standard|full" doc:"How much of each object to return: minimal, standard (default) or full."`
}

func (f Fields) level() int {
	switch f {
	case FieldsMinimal:
		return 0
	case FieldsFull:
		return 2
	default:
		return 1
	}
}

// Project hides the fields of *v (a pointer to an output) above the preset. Nested structs, slices, arrays, maps
// and pointers are walked. Other values are left alone.
func Project(v any, preset Fields) {
	rv := reflect.ValueOf(v)
	if rv.Kind() != reflect.Pointer || rv.IsNil() {
		return
	}
	n, err := modelOf(rv.Elem().Type())
	if err != nil {
		return
	}
	project(rv.Elem(), n, preset.level())
}

func project(v reflect.Value, n *node, level int) {
	for v.Kind() == reflect.Pointer || v.Kind() == reflect.Interface {
		if v.IsNil() {
			return
		}
		v = v.Elem()
	}
	switch n.kind {
	case kObject:
		if v.Kind() != reflect.Struct {
			return
		}
		var hidden []string
		var cut reflect.Value
		for _, f := range n.fields {
			fv := v.FieldByIndex(f.index)
			if f.tags.view != "" && f.tags.view.level() > level {
				if fv.CanSet() {
					fv.SetZero()
				}
				hidden = append(hidden, f.name)
				continue
			}
			if f.t.rt == truncatedType {
				cut = fv
				continue
			}
			project(fv, f.t, level)
		}
		// A cut of a hidden field isn't shown either: truncated names only fields the view shows, and an object
		// whose cuts are all hidden has none.
		if cut.IsValid() && cut.Len() > 0 && len(hidden) > 0 {
			for _, name := range hidden {
				cut.SetMapIndex(reflect.ValueOf(name), reflect.Value{})
			}
			if cut.Len() == 0 && cut.CanSet() {
				cut.SetZero()
			}
		}
	case kArray:
		if v.Kind() != reflect.Slice && v.Kind() != reflect.Array {
			return
		}
		for i := range v.Len() {
			project(v.Index(i), n.elem, level)
		}
	case kMap:
		if v.Kind() != reflect.Map || n.elem.kind != kObject && n.elem.kind != kArray {
			return
		}
		// Map values aren't addressable: copy, project, store back.
		iter := v.MapRange()
		for iter.Next() {
			cp := reflect.New(iter.Value().Type()).Elem()
			cp.Set(iter.Value())
			project(cp, n.elem, level)
			v.SetMapIndex(iter.Key(), cp)
		}
	}
}
