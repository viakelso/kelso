package latency

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"testing"
	"time"
)

var update = flag.Bool("update-vectors", false, "rewrite api/schemas/latency-classes.json from this package")

const tableFile = "../../api/schemas/latency-classes.json"

type tableT struct {
	Description string            `json:"description"`
	MarginS     int               `json:"margin_s"`
	Classes     map[Class]int     `json:"classes"`      // class => cap in seconds when polled
	EventTypes  map[string]Class  `json:"event_types"`  // service event type => default class
	SystemTypes []string          `json:"system_types"` // kelso's own event types, no class
	Rules       map[string]string `json:"rules"`
}

func table() tableT {
	t := tableT{
		Description: "Latency classes of events and the event type vocabulary (pkg/latency; " +
			"docs/design/23-events-and-watches.md, Latency classes and caps). Read by the broker, the gateway and the conformance kit.",
		MarginS: int(Margin / time.Second), Classes: map[Class]int{}, EventTypes: map[string]Class{}, SystemTypes: SystemTypes(),
		Rules: map[string]string{
			"tighten_only": "a manifest may tighten a class's cap for an event type (a tighter class or cap_s), never loosen it",
			"source_cap":   "a source's cap is the smallest cap of the event types its watches ask for",
			"interval":     "the scheduler keeps every poll interval at most cap - recent poll duration - margin_s, also when idle",
			"stream_down":  "a stream source whose stream slot is empty or whose stream is down is polled at its cap",
		},
	}
	for _, c := range Classes {
		d, _ := Cap(c)
		t.Classes[c] = int(d / time.Second)
	}
	for _, et := range ServiceTypes() {
		c, _ := ClassOf(et)
		t.EventTypes[et] = c
	}
	return t
}

func TestTableFile(t *testing.T) {
	b, err := json.MarshalIndent(table(), "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	b = append(b, '\n')
	if *update {
		if err := os.WriteFile(tableFile, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	got, err := os.ReadFile(tableFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, b) {
		t.Fatal("api/schemas/latency-classes.json differs from pkg/latency; change both (go test ./latency -update-vectors)")
	}
}

func TestCaps(t *testing.T) {
	want := map[Class]time.Duration{Chat: 30 * time.Second, Comment: time.Minute, Mail: time.Minute,
		Activity: 5 * time.Minute, Document: 15 * time.Minute}
	for c, d := range want {
		if got, ok := Cap(c); !ok || got != d {
			t.Errorf("Cap(%s) = %v", c, got)
		}
	}
	if _, ok := Cap("instant"); ok {
		t.Error("unknown class has a cap")
	}
	for i := 1; i < len(Classes); i++ {
		a, _ := Cap(Classes[i-1])
		b, _ := Cap(Classes[i])
		if a > b {
			t.Errorf("Classes not ordered by cap at %s", Classes[i])
		}
	}
}

func TestEffective(t *testing.T) {
	for _, c := range []struct {
		typ   string
		class Class
		capS  uint32
		want  time.Duration
		err   error
	}{
		{"issue.updated", Activity, 0, 5 * time.Minute, nil},
		{"issue.updated", Comment, 0, time.Minute, nil},        // a tighter class
		{"issue.updated", Activity, 120, 2 * time.Minute, nil}, // a tighter cap
		{"issue.commented", Activity, 0, 0, ErrLooser},         // a looser class
		{"message.created", Chat, 45, 0, ErrLooser},            // a looser cap
		{"page.updated", Document, 0, 15 * time.Minute, nil},   //
		{"issue.vanished", Activity, 0, 0, ErrUnknownType},     // not in the vocabulary
		{"approval.requested", Activity, 0, 0, ErrUnknownType}, // a system type has no class
		{"issue.updated", "instant", 0, 0, ErrUnknownType},     // not a class
	} {
		got, err := Effective(c.typ, c.class, c.capS)
		if !errors.Is(err, c.err) || got != c.want {
			t.Errorf("Effective(%s, %s, %d) = %v, %v", c.typ, c.class, c.capS, got, err)
		}
	}
}

func TestIntervalsAndSourceCap(t *testing.T) {
	if MaxInterval(time.Minute, 3*time.Second) != 52*time.Second {
		t.Error("MaxInterval")
	}
	if MaxInterval(10*time.Second, 9*time.Second) != 0 {
		t.Error("MaxInterval must not go negative")
	}
	if SourceCap([]time.Duration{5 * time.Minute, time.Minute}) != time.Minute || SourceCap(nil) != 0 {
		t.Error("SourceCap")
	}
	for _, s := range SystemTypes() {
		if _, err := ClassOf(s); err == nil || !IsSystemType(s) {
			t.Errorf("system type %s", s)
		}
	}
}

// TestSourcePollRate: a source polls at its cap's room unless its cadence max is tighter; admission counts that.
func TestSourcePollRate(t *testing.T) {
	for _, c := range []struct {
		rpp       int
		capD, max time.Duration
		want      float64
	}{
		{6, 30 * time.Second, 22 * time.Second, 6.0 / 22},   // the room (30 − 3 − 5) is max_s
		{6, 90 * time.Second, 82 * time.Second, 6.0 / 82},   // a looser cap, max_s relaxed with it
		{6, 90 * time.Second, 22 * time.Second, 6.0 / 22},   // a looser cap with the kind's max_s: polled every 22 s
		{1, 30 * time.Second, 0, 1.0 / 24.5},                // no max_s: PollRate
		{1, 30 * time.Second, 60 * time.Second, 1.0 / 24.5}, // a max_s past the room doesn't slow it
	} {
		if got := SourcePollRate(c.rpp, c.capD, c.max); got < c.want-1e-12 || got > c.want+1e-12 {
			t.Errorf("SourcePollRate(%d, %v, %v) = %v, want %v", c.rpp, c.capD, c.max, got, c.want)
		}
	}
	if SourcePollRate(1, 30*time.Second, 0) != PollRate(1, 30*time.Second) {
		t.Error("without max_s it is PollRate")
	}
}
