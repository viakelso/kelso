package fakegw

import (
	"errors"
	"net/http"
	"testing"

	"viakelso.com/kelso/sdk/go/view"
)

func TestRequestView(t *testing.T) {
	if _, err := (Request{Header: http.Header{}}).View(); !errors.Is(err, view.ErrNoView) {
		t.Fatalf("no view: %v", err)
	}
	h, err := view.View{Profile: "home"}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	v, err := (Request{Header: http.Header{view.Header: {h}}}).View()
	if err != nil || v.Profile != "home" {
		t.Fatalf("view %+v %v", v, err)
	}
}
