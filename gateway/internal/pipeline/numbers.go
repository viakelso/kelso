package pipeline

import (
	"bytes"
	"encoding/json"
	"errors"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/grant/jcs"
)

// decodeNumbers decodes JSON into v with numbers kept as written (json.Number), so a stored input or a tool's
// arguments read back holds exactly what the caller sent.
func decodeNumbers(b []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	return d.Decode(v)
}

// hashRefusal is the invalid_input of an input the descriptor or arguments hash can't take. An integer a float64
// can't hold exactly (beyond ±(2^53 − 1)) is refused rather than rounded (RFC 8785 hashes numbers as float64), with
// what to do instead: send it as a string.
func hashRefusal(field string, err error) error {
	var je *jcs.Error
	if errors.As(err, &je) && je.Reason == jcs.ReasonInexactInteger {
		return kelso.New(problem.InvalidInput, field+": an integer beyond 2^53 can't be hashed exactly; send it as a string")
	}
	return kelso.New(problem.InvalidInput, field+": not canonical JSON")
}
