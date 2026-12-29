package latency

import (
	"testing"
	"time"

	pkglatency "viakelso.com/kelso/pkg/latency"
)

var t0 = time.Date(2026, 1, 15, 9, 30, 0, 0, time.UTC)

// The probe's table is the JSON file, and it agrees with pkg/latency for every service type.
func TestTableMatchesPackage(t *testing.T) {
	tab, err := LoadTable()
	if err != nil {
		t.Fatal(err)
	}
	types := pkglatency.ServiceTypes()
	if len(types) != len(tab.EventTypes) {
		t.Fatalf("%d types in the package, %d in the file", len(types), len(tab.EventTypes))
	}
	for _, typ := range types {
		c, _ := pkglatency.ClassOf(typ)
		want, _ := pkglatency.Cap(c)
		if got, ok := tab.Cap(typ); !ok || got != want {
			t.Errorf("%s: %v, want %v", typ, got, want)
		}
	}
}

// fakeTB records failures.
type fakeTB struct {
	testing.TB
	errs []string
}

func (f *fakeTB) Helper()               {}
func (f *fakeTB) Error(args ...any)     { f.errs = append(f.errs, args[0].(string)) }
func (f *fakeTB) Errorf(string, ...any) { f.errs = append(f.errs, "x") }

func TestProbe(t *testing.T) {
	chatType := ""
	for _, typ := range pkglatency.ServiceTypes() {
		if c, _ := pkglatency.ClassOf(typ); c == pkglatency.Chat {
			chatType = typ
			break
		}
	}
	if chatType == "" {
		t.Skip("no chat event type in the vocabulary")
	}
	for _, tc := range []struct {
		name  string
		after time.Duration
		cap   uint32
		fails int
	}{
		{"within the class cap", 30 * time.Second, 0, 0},
		{"over the class cap", 31 * time.Second, 0, 1},
		{"over a tighter manifest cap", 20 * time.Second, 15, 1},
		{"a looser manifest cap is ignored", 40 * time.Second, 60, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			p, err := New()
			if err != nil {
				t.Fatal(err)
			}
			if tc.cap > 0 {
				p.Tighten(chatType, tc.cap)
			}
			p.Changed("c1", t0)
			p.Committed("c1", chatType, t0.Add(tc.after))
			p.Committed("c1", chatType, t0.Add(time.Hour)) // a redelivery doesn't count
			f := &fakeTB{}
			p.Check(f)
			if len(f.errs) != tc.fails {
				t.Fatalf("failures %v", f.errs)
			}
		})
	}
	p, _ := New()
	p.Changed("never", t0)
	p.Changed("never", t0)
	p.Committed("orphan", chatType, t0)
	p.Committed("x", "no.such.type", t0)
	p.Changed("early", t0)
	p.Committed("early", chatType, t0.Add(-time.Second))
	f := &fakeTB{}
	p.Check(f)
	// twice recorded, unknown type, orphan commit, committed early, never committed.
	if len(f.errs) != 5 {
		t.Fatalf("failures %v", f.errs)
	}
}
