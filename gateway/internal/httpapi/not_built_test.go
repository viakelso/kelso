package httpapi_test

import (
	"errors"
	"net/http"
	"reflect"
	"strings"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
)

// An operation that is contract only answers 501 not_implemented with a token and without one, and nobody is signed in
// and the body isn't interpreted before that: a client must not take it for a wrong path, a refusal of the
// caller or a success. The checks every request passes first aren't part of this. The server has no handler for it, and one
// for every other operation.
func TestNotBuiltOperations(t *testing.T) {
	w := newWorld(t)
	w.authn.Func = func(r *http.Request) (core.Principal, error) {
		t.Errorf("%s %s signs the caller in", r.Method, r.URL.Path)
		return core.Principal{}, errors.New("not here")
	}
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	handlers := reflect.TypeFor[gen.StrictServerInterface]()
	n := 0
	for _, o := range ops {
		_, served := handlers.MethodByName(strings.ToUpper(o.ID[:1]) + o.ID[1:])
		if served == o.NotBuilt {
			t.Errorf("%s: a handler %v, x-kelso-not-built %v", o.ID, served, o.NotBuilt)
		}
		if !o.NotBuilt {
			continue
		}
		n++
		path := strings.NewReplacer("{ws}", "x", "{external_id}", "x", "{session}", "x", "{connection}", "x", "{kid}", "x").Replace(o.Route)
		for name, headers := range map[string][]string{
			"without a token":  {"Kelso-Client", "test"},
			"with a bad token": {"Authorization", "DPoP nonsense"},
		} {
			if r := w.do(o.Method, path, "{", headers...); r.code != http.StatusNotImplemented || !strings.Contains(string(r.body), `"not_implemented"`) {
				t.Errorf("%s %s %s: %d %s", o.Method, path, name, r.code, r.body)
			}
		}
	}
	if n == 0 {
		t.Fatal("no operation is marked x-kelso-not-built")
	}
}
