package problem

import "testing"

func TestRegistryComplete(t *testing.T) {
	for _, c := range Codes() {
		i, ok := Lookup(c)
		if !ok || i.Status < 400 || i.Status > 599 || i.Title == "" || i.ExitCode < 1 || i.ExitCode > 7 {
			t.Errorf("%s: bad entry %+v", c, i)
		}
	}
	if _, ok := Lookup("nope"); ok {
		t.Fatal("unknown code found")
	}
}
