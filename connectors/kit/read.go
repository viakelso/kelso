package kit

import (
	"encoding/json"

	"viakelso.com/kelso/api/problem"
)

// Declared reads. Ctx.Do sends the requests of the op's own routes: before the policy decision
// (Describe, the canonicalisers) and while a write is held (the preview) it sends nothing. Op code that needs to
// read the service at those times (an alias to a stable id, the current state for the approver, a check before a
// write) sends a declared read instead:
//
//	var repo ghRepo
//	err := kit.Read(ctx, "github.repo.get", ctx.Request("GET", "/repos/{owner}/{name}", kit.Path(owner, name)), &repo)
//
// The first argument names a read op of the same manifest that the calling op lists in its manifest `reads`; the
// request must be one of that read op's routes. The gateway runs each declared read as a separate, audited
// execution of the read op: under the caller's connection and chain, within the connection's ceiling and the
// caller's scopes, rate limited, and never as part of the call's execution plan, so the request hash an approver
// signs for a wire: single op is the write's. A declared read never sends a write route: the gateway and the
// broker both check it as the read op. Its result goes back to op code only (the canonicaliser, the preview, the
// check); a preview reaches the approver through the content pipeline.
//
// A declared read comes in two forms. Read sends one request of the read op's routes and returns the service's
// answer: for lookups (an alias to an id) and checks in Run. ReadOp runs the read op itself on an input, as a call of
// that op would (its requests are declared reads too), and returns its projected output; in a preview the gateway
// screens that output as the read op's output (its field map and the connection's data rules), so an approver never
// sees through a preview what a read of the op would withhold. Use ReadOp for anything a preview shows from service
// content, and Read for identifiers and state op code decides on.
//
// The gateway also decides every declared read by policy as a call of the read op by the caller (rules, modes, the
// taint gate, the masking guard): a read that policy would deny or hold is refused. Read is decided on the input
// made of the request's path parameters, named as the route's placeholders, and the request must be exactly the
// one the read op's own code builds for that input (no other query, header or body); a read that needs more is
// made with ReadOp. A preview reads content only with ReadOp: a Read in a preview is refused.
//
// A canonical target resolved by a lookup must be what Run acts on: Run resolves the alias again the same way (or
// sends the resolved id), and the gateway refuses an approved call whose targets resolve differently at execution.
//
// A failed declared read fails closed: in a canonicaliser the call is refused with target_unresolved, in a
// preview with a fixed error, and in Run the error is the op's.

// Reader is implemented by a Ctx that can send declared reads. Read checks that readOp is declared by the calling
// op and that req is one of its routes, sends it and returns the response as Ctx.DoRaw does (non-2xx statuses are
// not errors; Read decodes them). Connector code calls the package function Read, not this method.
type Reader interface {
	Read(readOp string, req *Request) (*Response, error)
}

// OpReader is implemented by a Ctx that can run declared reads as ops (ReadOp): it checks that readOp is declared by
// the calling op, runs it on input (JSON) and returns its projected output (JSON), screened when the read is for a
// preview. Connector code calls the package function ReadOp.
type OpReader interface {
	ReadOp(readOp string, input json.RawMessage) (json.RawMessage, error)
}

// OnePage is implemented by the Ctx of a read op that runs as a declared read: its page can't be read on from, so it is given
// without a cursor and isn't complete when there is more.
type OnePage interface {
	OnePage()
}

// ReadBudget is implemented by a Ctx that bounds the declared reads one op run sends (the gateway's per-run limit):
// ReadsLeft is how many more requests it will send as declared reads in this run. Connector code calls the package
// function ReadsLeft.
type ReadBudget interface {
	ReadsLeft() int
}

// ReadsLeft reports how many more declared-read requests ctx sends in this run, so op code that reads optional
// details (names for a preview) stops before the runtime's limit instead of failing at it; ok is false when ctx
// sets no bound. Each request of a read op counts.
func ReadsLeft(ctx Ctx) (n int, ok bool) {
	b, ok := ctx.(ReadBudget)
	if !ok {
		return 0, false
	}
	return max(b.ReadsLeft(), 0), true
}

// CanRead reports whether ctx sends n more declared-read requests in this run (true when it sets no bound).
func CanRead(ctx Ctx, n int) bool {
	left, ok := ReadsLeft(ctx)
	return !ok || left >= n
}

// ErrNoReader: a declared read on a Ctx that can't send them (a test Ctx, or a runtime without an audit log). The
// call fails closed with target_unresolved.
var ErrNoReader = &CallError{Code: problem.TargetUnresolved, Reason: "this runtime sends no declared reads"}

// Read sends req as a declared read of readOp (see Reader) and decodes a 2xx JSON answer into out (nil discards
// it), as Ctx.Do does: a non-2xx status is an *Error with its class. It fails with ErrNoReader when ctx is not a
// Reader.
func Read(ctx Ctx, readOp string, req *Request, out any) error {
	resp, err := ReadRaw(ctx, readOp, req)
	if err != nil {
		return err
	}
	return Decode(ctx, resp, out)
}

// ReadRaw is Read without decoding, for op code that reads headers; Decode turns the response into out.
func ReadRaw(ctx Ctx, readOp string, req *Request) (*Response, error) {
	r, ok := ctx.(Reader)
	if !ok {
		return nil, ErrNoReader
	}
	return r.Read(readOp, req)
}

// ReadOp runs the read op readOp, declared by the calling op, on in (encoded as JSON, like a call's input) and
// decodes its output into out (the read op's output type; nil discards it). Errors are the read op's own (an *Error
// from the service, a *CallError from the kit) or the runtime's refusal; it fails with ErrNoReader when ctx is not an
// OpReader. Of a read op that paginates it returns the first page only, without the cursor (OnePage).
func ReadOp(ctx Ctx, readOp string, in, out any) error {
	r, ok := ctx.(OpReader)
	if !ok {
		return ErrNoReader
	}
	input, err := json.Marshal(in)
	if err != nil {
		return &CallError{Code: problem.Internal, Reason: "declared read input can't be encoded"}
	}
	b, err := r.ReadOp(readOp, input)
	if err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(b, out); err != nil {
		return &CallError{Code: problem.Internal, Reason: "declared read output can't be decoded"}
	}
	return nil
}
