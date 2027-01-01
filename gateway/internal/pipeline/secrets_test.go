package pipeline_test

import (
	"context"
	"encoding/json"
	"errors"
	"runtime"
	"strings"
	"testing"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit/canary"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/pipeline"
)

func TestSecretCheck(t *testing.T) {
	c := pipeline.SecretCheck{}
	for in, want := range map[string]string{
		`{"body":"kelso_rt_abc"}`:                            "input.body",
		`{"a":{"b":["ok","x kelso_pat_1 y"]}}`:               "input.a.b[1]",
		`{"kelso_join_abc_def":1}`:                           "input.<member>",
		`{"a":{"x kelso_pat_1":1}}`:                          "input.a.<member>",
		`{"body":"\u006belso_rt_abc"}`:                       "input.body",
		`{"body":"kelso_pat_abc"}`:                           "input.body",
		`{"url":"wss://x?token=kelso_cdp_abc"}`:              "input.url",
		`{"a":"kelso_rt_","b":"kelso_rt_<id>","c":"x"}`:      "",
		`{"secret":"whsec_abc","pem":"-----BEGIN KEY-----"}`: "",
		`{"n":12}`: "",
	} {
		err := c.CheckOutbound(context.Background(), core.Descriptor{}, json.RawMessage(in))
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: %v", in, err)
		case want != "" && (kelso.CodeOf(err) != problem.InvalidInput ||
			err.Error() == "" || !containsPath(err, want)):
			t.Errorf("%s: %v, want a refusal at %s", in, err, want)
		}
	}
}

// An access token of this gateway is refused wherever it stands in the input, another issuer's passes. Where the gateway's
// issuer isn't known, every access token is refused.
func TestSecretCheckAccessToken(t *testing.T) {
	const gw = "https://gw.example"
	own, theirs := canary.JWT("own", "at+jwt", gw), canary.JWT("theirs", "at+jwt", "https://idp.example")
	for _, c := range []struct{ issuer, in, want string }{
		{gw, `{"body":"use ` + own + ` now"}`, "input.body"},
		{gw, `{"headers":{"authorization":"Bearer ` + own + `"}}`, "input.headers.authorization"},
		{gw, `{"` + own + `":1}`, "input.<member>"},
		{gw, `{"body":"` + strings.Replace(own, ".", `\u002e`, 1) + `"}`, "input.body"},
		{gw, `{"body":"` + theirs + `"}`, ""},
		{"", `{"body":"` + theirs + `"}`, "input.body"},
		{"", `{"body":"` + canary.JWT("theirs", "JWT", "https://idp.example") + `"}`, ""},
	} {
		err := pipeline.SecretCheck{Issuer: c.issuer}.CheckOutbound(t.Context(), core.Descriptor{}, json.RawMessage(c.in))
		if c.want == "" && err != nil || c.want != "" && (kelso.CodeOf(err) != problem.InvalidInput || !containsPath(err, c.want)) {
			t.Errorf("issuer %q, %s: %v, want a refusal at %q", c.issuer, c.in, err, c.want)
		}
	}
}

// The member names in a raw request's body are the caller's content, so a refusal names only the body.
func TestSecretCheckNamesNoMemberOfARawBody(t *testing.T) {
	for in, want := range map[string]string{
		`{"body":{"ann@example.test owes 5":["kelso_pat_abc"]}}`: "input.body",
		`{"body":[{"kelso_pat_abc":1}]}`:                         "input.body",
		`{"variables":{"note":"kelso_pat_abc"}}`:                 "input.variables.note",
	} {
		for _, tier := range []core.Tier{core.TierHTTP, core.TierGraphQL} {
			err := pipeline.SecretCheck{}.CheckOutbound(t.Context(), core.Descriptor{Tier: tier}, json.RawMessage(in))
			if !containsPath(err, want) {
				t.Errorf("%s %s: %v, want a refusal at %s", tier, in, err, want)
			}
		}
	}
}

// What the check allocates grows with the input's size, not with its depth times its size.
func TestSecretCheckOfDeepInput(t *testing.T) {
	const depth = 4000
	name := strings.Repeat("n", 60)
	in := json.RawMessage(strings.Repeat(`{"`+name+`":`, depth) + `".eyJ"` + strings.Repeat("}", depth))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	err := pipeline.SecretCheck{}.CheckOutbound(t.Context(), core.Descriptor{}, in)
	runtime.ReadMemStats(&after)
	if err != nil {
		t.Fatal(err)
	}
	if n := after.TotalAlloc - before.TotalAlloc; n > 50<<20 {
		t.Fatalf("%d MiB allocated for an input of %d KiB", n>>20, len(in)>>10)
	}
}

func containsPath(err error, path string) bool {
	var e *kelso.Error
	if !errors.As(err, &e) {
		return false
	}
	return e.Detail == path+" carries a kelso token; kelso never sends its own secrets"
}
