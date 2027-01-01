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

// A malformed or mismatched assertion cannot pass unchanged; omitting the boolean breaks the managed refusal contract.
func TestAssertionRefusalsCannotPass(t *testing.T) {
	for _, code := range []Code{AssertionInvalid, KeysDiffer} {
		if can := CanPass(code); can == nil || *can {
			t.Errorf("%s needs can_pass:false", code)
		}
	}
}

func TestConnectCodeCannotPassUnchanged(t *testing.T) {
	if can := CanPass(ConnectCodeInvalid); can == nil || *can {
		t.Fatal("connect_code_invalid needs can_pass:false")
	}
}
