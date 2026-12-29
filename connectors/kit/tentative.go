package kit

import (
	"encoding/json"

	"viakelso.com/kelso/api/problem"
)

// Tentative records (slack 1.23.0; pkg/manifest keep.go; 09 Items kelso keeps alive), before
// op code asks the service to make an item the gateway keeps alive, how to find that item if the answer never
// comes back, so every item kelso makes is kept or gone even when the gateway stops or its audit transaction fails
// after the service made it (an outbox). fields are renew-op input fields: for a call of a keep op (a draft being
// saved) they are the whole input of a tentative item the keeper reconciles through the renew op until it is found
// or is absent twice; for a renewal they are merged into the input of the item being renewed (the copy it is about
// to make). The gateway commits them in a transaction of their own before Tentative returns; an error means
// nothing was recorded, and op code must not make the item. A keep op whose request the service refused with an
// answer (it made nothing) calls Retract; a lost answer never does: the record stays for the keeper, which drops a
// tentative item only after finding it absent twice, minutes apart.
//
// A Ctx that keeps nothing (a connector test) records nothing and returns nil.
func Tentative(ctx Ctx, fields map[string]any) error {
	t, ok := ctx.(Tentativer)
	if !ok {
		return nil
	}
	b, err := json.Marshal(fields)
	if err != nil {
		return &CallError{Code: problem.Internal, Reason: "tentative fields can't be encoded"}
	}
	return t.Tentative(b)
}

// Retract says the item Tentative recorded for this call was not made: the service refused the request with an
// answer. The gateway drops the tentative item at once (a renewal's pended fields are left: harmless). Only a
// refusal proves it; never call it after a lost answer.
func Retract(ctx Ctx) error {
	if t, ok := ctx.(Tentativer); ok {
		return t.Retract()
	}
	return nil
}

// Tentativer is the capability of a Ctx that records tentative items (Tentative, Retract). The gateway's run Ctx
// has it.
type Tentativer interface {
	Tentative(fields json.RawMessage) error
	Retract() error
}
