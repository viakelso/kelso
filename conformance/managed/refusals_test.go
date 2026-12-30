package managed

import (
	"net/http"
	"net/url"
	"slices"
	"strings"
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
	for _, a := range []Answer{{}, {Code: "internal", Lost: true}, {Raw: &Raw{Body: "x"}}, {Code: "internal", User: "u1"},
		{Raw: &Raw{Status: http.StatusBadGateway}, Workspace: "wsp_x", User: "u1"}} {
		a.Operation = UserToken
		if _, err := target.Operator(Order{Do: NextAnswer, Answer: &a}); err == nil {
			t.Errorf("%+v is taken", a)
		}
	}
	shown("for one user", func(r *run) {
		one, two := r.workspace(), r.workspace()
		tokens := []string{r.acting(two, "u1"), r.acting(one, "u2"), r.acting(one, "u1")}
		r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserRequest, Code: "internal", Workspace: one, User: "u1"}})
		for _, other := range tokens[:2] {
			r.is(r.api(other, get, "/v1/connections", nil), http.StatusOK)
		}
		r.refused(r.api(tokens[2], get, "/v1/connections", nil), "internal", "")
	})
	shown("a later code", func(r *run) {
		ws := r.workspace()
		r.lenient = true
		r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserToken, Code: "a_later_code"}})
		a := r.exchange(r.App, ws, "u1", "ops:read")
		r.check(a.status == http.StatusBadRequest && a.text("code") == "a_later_code", "status %d %v", a.status, a.body)
	})
}

// An ordered answer replaces what the live check would say, never the checks of what the request carries: otherwise a
// product that uses a signature twice, or sends a bad assertion, would pass here and fail at a gateway.
func TestOrderedAnswerComesAfterTheChecks(t *testing.T) {
	contract, err := LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	dpop, err := NewKey("", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	target := newFake(t, "https://app.test/connected")
	for _, f := range runCases(t.Context(), []Case{{"ordered answers", func(r *run) {
		ws := r.workspace()
		u := r.url("/oauth2/token")
		assertion := func() string { return r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", nil) }
		form := func(assertion string) url.Values { return r.userForm(r.App, r.App.Act, assertion) }
		proof := func() string { return r.proofFor(r.dpop, post, u, "", r.nonces["token"], nil) }
		send := func(what string, f url.Values, proof string) answer {
			return r.send(what, "oauthToken", post, u, func(string) (http.Header, []byte) {
				return http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Dpop": {proof}}, []byte(f.Encode())
			})
		}
		used, usedProof := form(assertion()), proof()
		r.is(send("a good request", used, usedProof), http.StatusOK)

		for _, ordered := range []Answer{{Code: "check_unavailable"}, {Lost: true}} {
			ordered.Operation = UserToken
			r.order(Order{Do: NextAnswer, Answer: &ordered})
			sameClient := form(assertion())
			sameClient.Set("client_assertion", used.Get("client_assertion"))
			r.refused(send("client assertion used twice", sameClient, proof()), "invalid_client", "")
			a := send("proof used twice", form(assertion()), usedProof)
			r.check(a.text("error") == "invalid_dpop_proof", "a proof used twice: status %d %v", a.status, a.body)
			missing := form("")
			missing.Del("assertion")
			r.refused(send("no assertion", missing, proof()), "assertion_invalid", "")
			r.refused(send("another audience", form(r.assertion(r.App, r.App.Act, ws, "u1", "ops:read", func(_, c map[string]any) {
				c["aud"] = "https://other.test"
			})), proof()), "assertion_invalid", "aud")
			r.refused(send("assertion used twice", form(used.Get("assertion")), proof()), "assertion_invalid", "jti")

			// The order is still there for the first good request, and that one's signatures are spent too.
			good := form(assertion())
			if ordered.Lost {
				req, err := http.NewRequestWithContext(r.ctx, post, u.String(), strings.NewReader(good.Encode()))
				r.must(err, "request")
				req.Header = http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Dpop": {proof()}}
				res, err := r.HTTP.Do(req)
				if err == nil {
					_ = res.Body.Close()
				}
				r.check(err != nil, "the answer isn't lost")
			} else {
				r.refused(send("the ordered answer", good, proof()), ordered.Code, "")
			}
			r.refused(send("the assertion of an answered request", form(good.Get("assertion")), proof()), "assertion_invalid", "jti")
		}

		// Raw comes from in front of the gateway: the same signatures are good afterwards.
		r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserToken, Raw: &Raw{Status: http.StatusBadGateway, Body: "<h1>Bad gateway</h1>"}}})
		f, p := form(assertion()), proof()
		r.lenient = true
		r.is(send("raw", f, p), http.StatusBadGateway)
		r.lenient = false
		r.is(send("the same after raw", f, p), http.StatusOK)
	}}}, func(r *run) {
		r.Target, r.contract, r.dpop, r.nonces = target, contract, dpop, map[string]string{}
	}) {
		t.Error(f)
	}
}

// A product serves several people at once: what each of them was refused has to be told apart, also when the refusal is
// an ordered one and when two workspaces use the same subject.
func TestLogCountsForEachUser(t *testing.T) {
	contract, err := LoadContract()
	if err != nil {
		t.Fatal(err)
	}
	dpop, err := NewKey("", "ES256")
	if err != nil {
		t.Fatal(err)
	}
	target := newFake(t, "https://app.test/connected")
	for _, f := range runCases(t.Context(), []Case{{"counts", func(r *run) {
		one, two := r.workspace(), r.workspace()
		tokens := []string{r.acting(one, "u1"), r.acting(one, "u2"), r.acting(two, "u1")}
		r.operatorLog()
		r.order(Order{Do: NextAnswer, Answer: &Answer{Operation: UserRequest, Code: "unauthenticated", Times: 4}})
		for _, i := range []int{0, 1, 0, 2} {
			r.refused(r.api(tokens[i], get, "/v1/connections", nil), "unauthenticated", "")
		}
		r.is(r.api(tokens[0], get, "/v1/connections", nil), http.StatusOK)
		reply := r.order(Order{Do: ReadLog})
		want := []Count{{one, "u1", "listConnections", 3}, {one, "u2", "listConnections", 1}, {two, "u1", "listConnections", 1}}
		r.check(slices.Equal(reply.Counts, want) && len(reply.Log) == 5, "%d entries, counts %v, want %v", len(reply.Log), reply.Counts, want)
	}}}, func(r *run) {
		r.Target, r.contract, r.dpop, r.nonces = target, contract, dpop, map[string]string{}
	}) {
		t.Error(f)
	}
}
