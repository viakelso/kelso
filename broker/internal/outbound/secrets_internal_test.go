package outbound

import (
	"bytes"
	"testing"
)

// A destroyed credential must not stay readable in the broker's memory until its connection is used again, which may be never.
func TestForgetClearsAConnectionsSecrets(t *testing.T) {
	o := &Outbound{}
	gone, stays := []byte("canary-of-the-destroyed"), []byte("canary-of-another")
	o.secrets.keep("con_a\x00default", &cachedSlot{vals: [][]byte{gone}}, o.secrets.reading())
	o.secrets.keep("con_b\x00default", &cachedSlot{vals: [][]byte{stays}}, o.secrets.reading())
	before := o.secrets.reading() // a call that has read the credential and hasn't kept it yet
	o.Forget("con_a")
	if len(o.secrets.slots) != 1 || !bytes.Equal(gone, make([]byte, len(gone))) {
		t.Fatalf("%d slots kept, the value %q", len(o.secrets.slots), gone)
	}
	if string(stays) != "canary-of-another" {
		t.Fatal("another connection's value went")
	}
	late := []byte("canary-of-the-destroyed")
	o.secrets.keep("con_a\x00default", &cachedSlot{vals: [][]byte{late}}, before)
	if len(o.secrets.slots) != 1 || !bytes.Equal(late, make([]byte, len(late))) {
		t.Fatal("a call that began before put the value back")
	}
}
