package pipeline

import (
	"context"
	"encoding/json"

	"viakelso.com/kelso/screen"
)

// The implementation of the delimiter hook is taint.Delimiter (gateway/internal/taint), which wraps the fields the
// injection layer (taint.Filter) reports at base or high.

// Delimiter wraps free-text fields of a screened result in untrusted delimiters (10 Markers, untrusted
// delimiters) after screening, on the bytes the caller will see. The delimiters are model hygiene, not a control.
// ScreenItems calls it last; nil leaves the result as screened.
type Delimiter interface {
	Delimit(ctx context.Context, sc *screen.Screening, out json.RawMessage) (json.RawMessage, error)
}
