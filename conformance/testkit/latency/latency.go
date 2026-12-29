// Package latency is the conformance kit's latency probe (23 Latency classes and caps):
// it measures, on the fake clock, the time from a scripted change at a fake service to the commit of its event in a
// subscription's queue, and compares it with the cap of the event's type read from api/schemas/latency-classes.json
// — never with the source's own cadence, so a scheduler that polls too slowly fails here even if it keeps its own
// promises.
//
// Usage: record each scripted change with Changed (its key is what the test can see in the event, such as the
// fake's change id) and each committed event with Committed, then call Check.
package latency

import (
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"viakelso.com/kelso/api/schemas"
)

// Table is the parsed latency-classes.json.
type Table struct {
	MarginS    int               `json:"margin_s"`
	Classes    map[string]int    `json:"classes"`     // class → cap in seconds
	EventTypes map[string]string `json:"event_types"` // service event type → class
}

// LoadTable parses the embedded latency-classes.json.
func LoadTable() (Table, error) {
	var t Table
	if err := json.Unmarshal(schemas.LatencyClasses, &t); err != nil {
		return Table{}, fmt.Errorf("latency: latency-classes.json: %w", err)
	}
	return t, nil
}

// Cap returns an event type's cap, or false for a type outside the vocabulary.
func (t Table) Cap(eventType string) (time.Duration, bool) {
	c, ok := t.EventTypes[eventType]
	if !ok {
		return 0, false
	}
	s, ok := t.Classes[c]
	return time.Duration(s) * time.Second, ok
}

// Measure is one change's measured latency.
type Measure struct {
	Key       string
	EventType string
	Latency   time.Duration // commit − change; 0 when not committed
	Cap       time.Duration
	Committed bool
}

// Over reports whether the measure breaks its cap (or the event never committed).
func (m Measure) Over() bool { return !m.Committed || m.Latency > m.Cap }

// Probe records changes and commits. It is safe for concurrent use.
type Probe struct {
	table Table

	mu      sync.Mutex
	changes map[string]time.Time
	commits map[string]commit
	tighter map[string]time.Duration
	errs    []string
}

type commit struct {
	at  time.Time
	typ string
}

// New returns a probe on the embedded table.
func New() (*Probe, error) {
	t, err := LoadTable()
	if err != nil {
		return nil, err
	}
	return &Probe{table: t, changes: map[string]time.Time{}, commits: map[string]commit{},
		tighter: map[string]time.Duration{}}, nil
}

// Tighten applies a manifest's tighter cap for an event type (capS seconds). A looser one is ignored: a manifest
// may only tighten.
func (p *Probe) Tighten(eventType string, capS uint32) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if c, ok := p.table.Cap(eventType); ok && time.Duration(capS)*time.Second < c {
		p.tighter[eventType] = time.Duration(capS) * time.Second
	}
}

// Changed records that the change key happened at at (the fake clock's time of the scripted change).
func (p *Probe) Changed(key string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, dup := p.changes[key]; dup {
		p.errs = append(p.errs, fmt.Sprintf("change %q recorded twice", key))
		return
	}
	p.changes[key] = at
}

// Committed records that the event of change key, of type eventType, committed at at. Only the first commit counts
// (a redelivery is not a new event).
func (p *Probe) Committed(key, eventType string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.table.Cap(eventType); !ok {
		p.errs = append(p.errs, fmt.Sprintf("event type %q is not in latency-classes.json", eventType))
		return
	}
	if _, dup := p.commits[key]; !dup {
		p.commits[key] = commit{at: at, typ: eventType}
	}
}

// Results returns a measure per recorded change, sorted by key, and the recording errors (an unknown event type,
// a commit with no change, a commit before its change).
func (p *Probe) Results() ([]Measure, []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	errs := slices.Clone(p.errs)
	var out []Measure
	for k, at := range p.changes {
		m := Measure{Key: k}
		if c, ok := p.commits[k]; ok {
			m.Committed, m.EventType, m.Latency = true, c.typ, c.at.Sub(at)
			m.Cap, _ = p.table.Cap(c.typ)
			if t, ok := p.tighter[c.typ]; ok {
				m.Cap = t
			}
			if m.Latency < 0 {
				errs = append(errs, fmt.Sprintf("change %q committed before it happened", k))
			}
		}
		out = append(out, m)
	}
	for k := range p.commits {
		if _, ok := p.changes[k]; !ok {
			errs = append(errs, fmt.Sprintf("event %q committed for no recorded change", k))
		}
	}
	slices.SortFunc(out, func(a, b Measure) int {
		switch {
		case a.Key < b.Key:
			return -1
		case a.Key > b.Key:
			return 1
		}
		return 0
	})
	slices.Sort(errs)
	return out, errs
}

// Check fails t for every recording error, every change whose event never committed, and every latency over its
// event type's cap.
func (p *Probe) Check(t testing.TB) {
	t.Helper()
	ms, errs := p.Results()
	for _, e := range errs {
		t.Error("latency probe: " + e)
	}
	for _, m := range ms {
		switch {
		case !m.Committed:
			t.Errorf("latency probe: change %q never reached the queue", m.Key)
		case m.Latency > m.Cap:
			t.Errorf("latency probe: change %q (%s) took %v, cap %v", m.Key, m.EventType, m.Latency, m.Cap)
		}
	}
}
