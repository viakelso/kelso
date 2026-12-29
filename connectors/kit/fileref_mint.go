package kit

import (
	"context"
	"encoding/json"
	"reflect"

	"viakelso.com/kelso/pkg/issued"
)

// MintRefs records every file reference (FileRef, *FileRef) in v on ctx's record of the values connector code built
// in this call (pkg/issued MintRef), so screening treats their arguments as the download op's input, by provenance,
// never by shape. Op.Invoke records an op's output itself; a watch normaliser calls it (or EventItem) on each item
// before encoding it. Without a record on ctx it does nothing.
func MintRefs(ctx context.Context, v any) {
	if ctx == nil {
		return
	}
	mintRefs(ctx, reflect.ValueOf(v), 0)
}

// EventItem encodes a watch event's item (Event.Item) and records its file references (MintRefs).
func EventItem(ctx context.Context, v any) ([]byte, error) {
	MintRefs(ctx, v)
	return json.Marshal(v)
}

var fileRefType = reflect.TypeFor[FileRef]()

// maxRefDepth bounds the walk; projected outputs are trees far shallower than this.
const maxRefDepth = 32

func mintRefs(ctx context.Context, v reflect.Value, depth int) {
	if !v.IsValid() || depth > maxRefDepth {
		return
	}
	switch v.Kind() {
	case reflect.Pointer, reflect.Interface:
		if !v.IsNil() {
			mintRefs(ctx, v.Elem(), depth+1)
		}
	case reflect.Struct:
		if v.Type() == fileRefType {
			r := v.Interface().(FileRef)
			issued.MintRef(ctx, r.Op, r.Args)
			return
		}
		for i := range v.NumField() {
			if v.Type().Field(i).IsExported() {
				mintRefs(ctx, v.Field(i), depth+1)
			}
		}
	case reflect.Slice, reflect.Array:
		if v.Kind() == reflect.Slice && v.Type().Elem().Kind() == reflect.Uint8 {
			return // bytes (json.RawMessage) hold no typed reference
		}
		for i := range v.Len() {
			mintRefs(ctx, v.Index(i), depth+1)
		}
	case reflect.Map:
		it := v.MapRange()
		for it.Next() {
			mintRefs(ctx, it.Value(), depth+1)
		}
	}
}
