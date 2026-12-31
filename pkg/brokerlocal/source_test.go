package brokerlocal

import (
	"bytes"
	"errors"
	"testing"
)

func baseSource() SourceRecord {
	args, err := Marshal(map[string]any{"project": 42})
	if err != nil {
		panic(err)
	}
	return SourceRecord{V: 1, ID: "src_abc", Con: "con_gitlab", Kind: "gitlab.issue.changed", Args: args,
		Cadence: Cadence{MinS: 30, MaxS: 60}, CapS: 60, Root: "usr_a", Exp: 1_800_000_000}
}

func TestSourceRoundTrip(t *testing.T) {
	s := baseSource()
	b, err := Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	got, err := DecodeSource(b)
	if err != nil {
		t.Fatalf("DecodeSource: %v", err)
	}
	again, _ := Marshal(got)
	if !bytes.Equal(again, b) {
		t.Fatal("round trip changed the encoding")
	}
	d, err := SourceDigest(got)
	if err != nil || d.Kind != KindSource || d.ID != s.ID {
		t.Fatalf("SourceDigest = %+v, %v", d, err)
	}
	if got.Key() != s.Key() {
		t.Error("key changed in the round trip")
	}
	// exp is not in the digest: a renewal changes no digest.
	renewed := got
	renewed.Exp++
	if d2, _ := SourceDigest(renewed); d2 != d {
		t.Error("the digest depends on exp")
	}
	moved := got
	moved.CapS--
	if d3, _ := SourceDigest(moved); d3 == d {
		t.Error("the digest ignores cap_s")
	}
	other := s
	other.Root = "usr_b"
	if other.Key() == s.Key() {
		t.Error("two roots share a source key")
	}
	other = s
	other.Consumer = "app_a"
	if other.Key() == s.Key() {
		t.Error("an app shares the workspace's source key")
	}
}

func TestSourceRemoval(t *testing.T) {
	rm := SourceRecord{V: 1, ID: "src_abc", Con: "con_gitlab"}
	if !rm.Removal() || ValidateSource(rm) != nil {
		t.Fatal("a removal with only v, id and con is refused")
	}
}

func TestValidateSourceRefuses(t *testing.T) {
	notMap, _ := Marshal([]int{1})
	for name, m := range map[string]func(*SourceRecord){
		"version":        func(s *SourceRecord) { s.V = 2 },
		"id prefix":      func(s *SourceRecord) { s.ID = "con_abc" },
		"no app":         func(s *SourceRecord) { s.Consumer = "planner" },
		"con":            func(s *SourceRecord) { s.Con = "gitlab" },
		"kind two parts": func(s *SourceRecord) { s.Kind = "gitlab.issue" },
		"kind bad":       func(s *SourceRecord) { s.Kind = "GitLab.issue.changed" },
		"args empty":     func(s *SourceRecord) { s.Args = nil },
		"args not a map": func(s *SourceRecord) { s.Args = notMap },
		"args too large": func(s *SourceRecord) { s.Args = append([]byte{0xa0}, make([]byte, MaxSourceArgsBytes)...) },
		"cap below chat": func(s *SourceRecord) { s.CapS = 29; s.Cadence = Cadence{MinS: 10, MaxS: 20} },
		"cap above doc":  func(s *SourceRecord) { s.CapS = 901 },
		"min zero":       func(s *SourceRecord) { s.Cadence.MinS = 0 },
		"min above max":  func(s *SourceRecord) { s.Cadence = Cadence{MinS: 50, MaxS: 40} },
		"max above cap":  func(s *SourceRecord) { s.Cadence.MaxS = 61 },
		"root a device":  func(s *SourceRecord) { s.Root = "dev_x" },
		"root a service": func(s *SourceRecord) { s.Root = "svc_x" },
		"root a broker":  func(s *SourceRecord) { s.Root = "brk_x" },
		"no root":        func(s *SourceRecord) { s.Root = "" },
		"root no id":     func(s *SourceRecord) { s.Root = "agt_" },
	} {
		s := baseSource()
		m(&s)
		if err := ValidateSource(s); !errors.Is(err, ErrInvalidObject) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// A broker keeps its rules for years: one that refused these would break the watches of a later gateway.
func TestARootIsAUserAnAgentOrAnApp(t *testing.T) {
	for root, ok := range map[string]bool{"usr_x": true, "agt_x": true, "app_x": true, "dev_x": false, "svc_x": false, "brk_x": false, "x": false} {
		s := baseSource()
		s.Root = root
		b, err := Marshal(s)
		if err != nil {
			t.Fatal(err)
		}
		if got, err := DecodeSource(b); (err == nil) != ok || ok && got.Root != root {
			t.Errorf("a source of %s: %+v %v", root, got, err)
		}
		c := Ceiling{Access: AccessRead, Raw: TierDeny, MCP: TierDeny, RootPrincipals: []string{"usr_a", root}, Rate: Rate{RPS: 1, Burst: 1, Concurrency: 1}}
		if err := ValidateCeiling(c); (err == nil) != ok {
			t.Errorf("root_principals with %s: %v", root, err)
		}
	}
}

func TestDecodeSourceStrict(t *testing.T) {
	b, _ := Marshal(baseSource())
	type extra struct {
		SourceRecord
		X int `cbor:"x"`
	}
	withExtra, _ := Marshal(extra{SourceRecord: baseSource(), X: 1})
	for name, in := range map[string][]byte{
		"truncated":     b[:len(b)-1],
		"trailing":      append(bytes.Clone(b), 0),
		"unknown field": withExtra,
		"oversize":      make([]byte, MaxObjectBytes+1),
	} {
		if _, err := DecodeSource(in); !errors.Is(err, ErrInvalidObject) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestClampSourceExp(t *testing.T) {
	const now = 1_000
	if got := ClampSourceExp(now+10, now); got != now+10 {
		t.Errorf("short exp changed: %d", got)
	}
	if got := ClampSourceExp(now+10*MaxSourceLifetime, now); got != now+MaxSourceLifetime {
		t.Errorf("long exp not clamped: %d", got)
	}
}

// FuzzDecodeSource: no input panics, and whatever decodes re-encodes to the same bytes and validates.
func FuzzDecodeSource(f *testing.F) {
	b, _ := Marshal(baseSource())
	f.Add(b)
	rm, _ := Marshal(SourceRecord{V: 1, ID: "src_abc", Con: "con_gitlab"})
	f.Add(rm)
	f.Add([]byte{0xa0})
	f.Fuzz(func(t *testing.T, in []byte) {
		s, err := DecodeSource(in)
		if err != nil {
			return
		}
		again, err := Marshal(s)
		if err != nil || !bytes.Equal(again, in) {
			t.Fatal("a decoded source does not re-encode to its input")
		}
		if ValidateSource(s) != nil {
			t.Fatal("a decoded source does not validate")
		}
	})
}
