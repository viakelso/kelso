package managed

import (
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// newFake is set by managed_test.go: the fake imports this package.
var newFake func(t *testing.T, returnURL string) Target

// NewFakeForTest sets it.
func NewFakeForTest(f func(t *testing.T, returnURL string) Target) { newFake = f }

// wrongs are the mistakes the suite has to notice: in which case, and what it has to say. Another case may notice one too.
var wrongs = map[string]Failure{
	"no state check":          {"a link sent to somebody else", "didn't begin"},
	"any code":                {"a return address sent to somebody else", "didn't begin"},
	"user from the address":   {"another person signs in meanwhile", "isn't signed in any more"},
	"completes and drops":     {"another person signs in meanwhile", "isn't signed in any more"},
	"every refusal ends":      {"refusals that end nothing", "kept=false"},
	"can_pass ends":           {"refusals that end nothing", "kept=false"},
	"no history":              {"an end without the current history", "kept=false"},
	"any history":             {"an end without the current history", "kept=false"},
	"no reconciling":          {"a restore", "kept=false"},
	"adopts at once":          {"an end without the current history", "kept=false"},
	"forgets deletions":       {"its own deletions after a restore", "doesn't repeat its own deleteManagedWorkspace"},
	"repeats half":            {"its own deletions after a restore", "doesn't repeat its own deleteManagedWorkspace"},
	"repeats the other half":  {"its own deletions after a restore", "doesn't repeat its own deleteManagedUser"},
	"deletes the lost":        {"its own deletions after a restore", "hadn't deleted before"},
	"deletes the unconnected": {"its own deletions after a restore", "hadn't deleted before: deleteManagedWorkspace"},
	"removes the unconnected": {"its own deletions after a restore", "hadn't deleted before: deleteManagedUser"},
	"disconnects the kept":    {"a restore", "next call answers 502"},
	"suspends the kept":       {"a restore", "next call answers 502"},
	"never stops":             {"unauthenticated", "sent 5 times"},
	"never stops, with token": {"unauthenticated", "sent 5 times"},
	"old token":               {"unauthenticated", "without a new assertion"},
	"asks without end":        {"unauthenticated", "asked for 5 times"},
	"assertions without end":  {"unauthenticated", "assertions for"},
	"says it ran":             {"unauthenticated", "refused each time"},
	"new key":                 {"a lost answer", "ran 2 times"},
	"ends without an answer":  {"a lost answer", "kept=false"},
	"drops without an answer": {"a lost answer", "0 connections"},
	"sends it again later":    {"a lost answer", "ran 2 writes"},
	"looks up without end":    {"a lost answer", "asked for 200 times"},
	"writes for everybody":    {"refusals that end nothing", "nobody ordered"},
	"writes for another":      {"a lost answer", "nobody ordered"},
	"names work badly":        {"a restore", "next call answers 502"},
}

// choices are other ways to be right. The first is a product that does everything once and leaves the rest to a person.
// "keeps its token" does too, with a token from before. "serves others" has customers the suite doesn't know, who connect,
// write and delete before and after what the suite's people do, and all have the same name in workspaces of their own.
var choices = []string{"never repeats", "keeps its token", "asks for the outcome", "deletes again", "deletes the user too",
	"serves others", "names no work"}

// productRuns runs the suite against one product and one fake, once for each ceiling.
func productRuns(t *testing.T, wrong string, limits ...*Ceiling) (found []Failure) {
	t.Helper()
	var p *product
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { p.ServeHTTP(w, r) })) // the same certificate as the fake's, so one client trusts both
	t.Cleanup(s.Close)
	tg := newFake(t, s.URL+"/connected")
	p, err := newProduct(tg, wrong, func() map[string]any { return object{"title": "x"} })
	if err != nil {
		t.Fatal(err)
	}
	// On a connection that was used before, Go sends a POST with an Idempotency-Key again by itself. The product would then
	// see the refusal of a proof used twice and never a lost answer.
	fresh := tg.HTTP.Transport.(*http.Transport).Clone()
	fresh.DisableKeepAlives = true
	fresh.TLSClientConfig.ClientSessionCache = tls.NewLRUClientSessionCache(0) // or the handshakes take most of the time
	p.r.HTTP = &http.Client{Transport: fresh}
	for _, c := range limits {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		f, err := Product(ctx, ProductTarget{Driver: s.URL, GatewayURL: tg.URL, HTTP: tg.HTTP, Operator: tg.Operator, Ceiling: c})
		cancel()
		if err != nil {
			t.Fatal(err)
		}
		found = append(found, f...)
	}
	return found
}

// A product that does what design 37 asks passes, also a second time and under a ceiling of its own.
func TestProductSuite(t *testing.T) {
	own, err := ProductCeiling(`{"permissions": {"outward": "allow"}}`)
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range productRuns(t, "", nil, own) {
		t.Error(f)
	}
}

// A suite that asks for one of several correct behaviours makes its product worse.
func TestProductSuiteLeavesChoices(t *testing.T) {
	for _, choice := range choices {
		t.Run(choice, func(t *testing.T) {
			t.Parallel()
			runs := []*Ceiling{nil, nil}
			if choice == "serves others" { // the slowest one; that a product can be tested again, the rest show
				runs = runs[:1]
			}
			for _, f := range productRuns(t, choice, runs...) {
				t.Error(f)
			}
		})
	}
}

// The product's ceiling reaches the gateway, and one that would make the cases fail is an error and not a finding.
func TestProductCeiling(t *testing.T) {
	c, err := ProductCeiling(`{"permissions": {"outward": "allow"}}`)
	if err != nil {
		t.Fatal(err)
	}
	want := ceiling()
	if want.Permissions["outward"] != "ask" {
		t.Error("the default doesn't ask for outward actions")
	}
	want.Permissions["outward"] = "allow"
	if !reflect.DeepEqual(c, want) {
		t.Errorf("%+v, want only outward changed", c)
	}
	var ordered []*Ceiling
	_, err = Product(context.Background(), ProductTarget{Driver: "http://127.0.0.1:0", GatewayURL: "https://127.0.0.1:0", HTTP: http.DefaultClient, Ceiling: c,
		Operator: func(o Order) (Reply, error) {
			if o.Do == SetCeiling {
				ordered = append(ordered, o.Ceiling)
			}
			return Reply{}, nil
		}})
	if err != nil || len(ordered) != len(ProductCases) || ordered[0] != c {
		t.Errorf("%d cases of %d got a ceiling: %v", len(ordered), len(ProductCases), err)
	}
	for _, bad := range []string{`{"permissions": {"write": "ask"}}`, `{"connectors": []}`, `{"scopes": ["ops:read"]}`, `{"users": 1}`, `{"destructions": 1}`,
		`{"permissions": {"outwards": "allow"}}`, `{"permissions": {"outward": "yes"}}`, `{"outward": "allow"}`, `{} {}`, `outward`} {
		if _, err := ProductCeiling(bad); err == nil {
			t.Errorf("%s is taken", bad)
		}
	}
	if _, err := Product(context.Background(), ProductTarget{Driver: "x", GatewayURL: "x", HTTP: http.DefaultClient, Ceiling: &Ceiling{},
		Operator: func(Order) (Reply, error) { return Reply{}, nil }}); err == nil {
		t.Error("the suite runs under a ceiling that allows nothing")
	}
}

// Each mistake a product can make is noticed, for the reason it is one: connecting for the wrong person, ending an access
// on a refusal that ends nothing, repeating without end.
func TestProductSuiteNoticesMistakes(t *testing.T) {
	for wrong, want := range wrongs {
		t.Run(wrong, func(t *testing.T) {
			t.Parallel()
			f := productRuns(t, wrong, nil)
			if !slices.ContainsFunc(f, func(f Failure) bool { return f.Case == want.Case && strings.Contains(f.Text, want.Text) }) {
				t.Errorf("found %q, want %q", f, want)
			}
		})
	}
}
