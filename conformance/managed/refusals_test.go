package managed

import (
	"net/http"
	"slices"
	"testing"
)

// A product can be shown every refusal in the form and with the status it has at a gateway, also those nothing in the
// fake leads to. A code of a later version has neither here, and is given all the same.
func TestEveryRefusalCanBeOrdered(t *testing.T) {
	contract, err := LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	dpop, err := NewKey("", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	nonces := map[string]string{}
	target := newFake(t, "https://app.test/connected")
	shown := func(name string, ask func(r *run)) {
		for _, f := range runCases(t.Context(), []Case{{name, ask}}, func(r *run) {
			r.Target, r.contract, r.dpop, r.nonces = target, contract, dpop, nonces
		}) {
			t.Error(f)
		}
	}
	for code, row := range Refusals {
		if row.Error != "" {
			shown(code+" at the token endpoint", func(r *run) {
				ws := r.workspace()
				r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserToken, Code: code}})
				a := r.refused(r.exchange(r.App, ws, "u1", "ops:read"), code, "")
				r.check(slices.Contains(WithHistory, code) == (a.text("history") != ""), "history %q", a.text("history"))
			})
		}
		if row.Status != 0 {
			shown(code+" of a request", func(r *run) {
				ws := r.workspace()
				r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: "getManagedWorkspace", Code: code}})
				a := r.refused(r.manage(get, "/"+ws, nil), code, "")
				r.check(slices.Contains(WithHistory, code) == (a.text("history") != ""), "history %q", a.text("history"))
				r.is(r.manage(get, "/"+ws, nil), http.StatusOK)
			})
		}
	}
	if _, err := target.Operator(Order{Do: NextAnswer, Answer: &Answer{Operation: "getWorkspaces", Code: "internal"}}); err == nil {
		t.Error("an answer for an operation that doesn't exist is taken, and would never be given")
	}
	shown("a later code", func(r *run) {
		ws := r.workspace()
		r.lenient = true
		r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserToken, Code: "a_later_code"}})
		a := r.exchange(r.App, ws, "u1", "ops:read")
		r.check(a.status == http.StatusBadRequest && a.text("code") == "a_later_code", "status %d %v", a.status, a.body)
	})
}
