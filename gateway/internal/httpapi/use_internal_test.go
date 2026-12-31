package httpapi

import (
	"slices"
	"testing"

	"viakelso.com/kelso/api/openapi"
	"viakelso.com/kelso/gateway/internal/accessuse"
)

// Whoever adds an operation says whether it counts as use of an access. Without that an access that is only used by it would
// end, or a poll with nothing behind it would keep one alive.
func TestEveryOperationSaysWhetherItIsUse(t *testing.T) {
	ops, err := openapi.Operations(openapi.Spec)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range ops {
		names = append(names, handlerName(o.ID))
		if accessuse.Routes[handlerName(o.ID)] == 0 {
			t.Errorf("%s isn't in accessuse.Routes, or twice", o.ID)
		}
		if _, open := authOf[handlerName(o.ID)]; open && accessuse.Routes[handlerName(o.ID)] != accessuse.Never {
			t.Errorf("%s has no caller whose access it could use", o.ID)
		}
	}
	for name := range accessuse.Routes {
		if !slices.Contains(names, name) {
			t.Errorf("%s is in accessuse.Routes and not in the API", name)
		}
	}
}
