package events

import (
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

// Event is one delivered event (api/schemas/event.v1.json): a service event or one of kelso's system events. The
// common fields are decoded; Raw is the event exactly as the gateway sent it, for Decode or for the caller's own
// types.
type Event struct {
	// ID is the event id: stable per item version for service events (pkg/eventref), random for system events.
	// Redeliveries and overlapping watches carry the same id.
	ID string
	// Type is the event type ("issue.updated", "approval.requested", …).
	Type string
	// Version is the version of the item a service event is about (subject.version), as the service gives it, a time in RFC 3339 form: how two
	// of one item compare depends on the item type (docs/design/23-events-and-watches.md, Item versions). Empty for
	// system events.
	Version string
	// Time is the service's change time (system events: when kelso emitted it).
	Time time.Time
	// Taint is the event's taint for this subscriber ("none", "base", "high"; empty when absent).
	Taint string
	// Raw is the whole event as JSON.
	Raw json.RawMessage
}

// Decode unmarshals the whole event into v.
func (e Event) Decode(v any) error { return json.Unmarshal(e.Raw, v) }

// eventID is the id form of event.v1.json.
var eventID = regexp.MustCompile(`^evt_[a-z2-7]{26}$`)

// errBadEvent is returned for an event that is not an object with a valid id and a type.
var errBadEvent = errors.New("events: the gateway sent an event without a valid id or type")

// parseEvent decodes the common fields of one event. The rest of the event is not interpreted.
func parseEvent(raw []byte) (Event, error) {
	var head struct {
		ID    string          `json:"id"`
		Type  string          `json:"type"`
		Time  json.RawMessage `json:"time"`
		Taint string          `json:"taint"`
		// A service event's subject is an object, a system event's an id.
		Subject json.RawMessage `json:"subject"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return Event{}, errBadEvent
	}
	if !eventID.MatchString(head.ID) || head.Type == "" || len(head.Type) > 128 {
		return Event{}, errBadEvent
	}
	e := Event{ID: head.ID, Type: head.Type, Taint: head.Taint, Raw: append(json.RawMessage(nil), raw...)}
	if len(head.Time) > 0 {
		var t time.Time
		if json.Unmarshal(head.Time, &t) == nil {
			e.Time = t
		}
	}
	var subject struct {
		Version string `json:"version"`
	}
	if json.Unmarshal(head.Subject, &subject) == nil {
		e.Version = subject.Version
	}
	return e, nil
}
