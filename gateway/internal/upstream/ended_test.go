package upstream

import (
	"testing"

	"viakelso.com/kelso/gateway/internal/core"
)

// A notification on EndedChannel drops the named user's cached recheck only in the workspace it names; "" drops all.
func TestEndedNamesTheWorkspace(t *testing.T) {
	s := &Service{checks: map[core.UserID]checked{"u1": {}, "u2": {}}}
	s.cfg.Workspace = "w1"
	s.Ended("w2:u1")
	if _, ok := s.checks["u1"]; !ok {
		t.Fatal("another workspace's notification dropped u1")
	}
	s.Ended("u1")
	if _, ok := s.checks["u1"]; !ok {
		t.Fatal("a payload without a workspace dropped u1")
	}
	s.Ended("w1:u1")
	if _, ok := s.checks["u1"]; ok {
		t.Fatal("w1:u1 kept u1")
	}
	if _, ok := s.checks["u2"]; !ok {
		t.Fatal("w1:u1 dropped u2")
	}
	s.Ended("")
	if len(s.checks) != 0 {
		t.Fatal(`"" kept checks`)
	}
}
