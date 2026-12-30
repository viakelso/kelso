package conformance

import (
	"reflect"
	"testing"

	"viakelso.com/kelso/connectors/kit"
)

// Usable returns the events of a normaliser's answer that say something and how many items it reported as unusable
// (kit.UnusableItem), whose mark must be all they carry: the gateway reads nothing else of them.
func Usable(t testing.TB, evs []kit.Event) (usable []kit.Event, unusable int) {
	t.Helper()
	for _, e := range evs {
		if !e.Unusable {
			usable = append(usable, e)
			continue
		}
		unusable++
		if !reflect.DeepEqual(e, kit.UnusableItem()) {
			t.Errorf("an unusable item with content: %+v", e)
		}
	}
	return usable, unusable
}
