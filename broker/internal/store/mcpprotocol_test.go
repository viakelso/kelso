package store_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"

	"viakelso.com/kelso/broker/internal/store"
)

// A learned protocol survives a restart, stays with its connection and server, and never follows a changed endpoint.
func TestMCPProtocolFollowsTheConnectionEndpoint(t *testing.T) {
	s, dir := open(t)
	for _, con := range []string{con1, con2} {
		if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con)) }); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.PutMCPProtocol(con1, "mail", "https://mcp.example/mail", "2026-07-28"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMCPProtocol(con1, "calendar", "https://mcp.example/calendar", "2025-11-25"); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	for _, c := range []struct{ con, server, endpoint, want string }{
		{con1, "mail", "https://mcp.example/mail", "2026-07-28"},
		{con1, "calendar", "https://mcp.example/calendar", "2025-11-25"},
		{con2, "mail", "https://mcp.example/mail", ""},
		{con1, "mail", "https://other.example/mail", ""},
		{con1, "mail", "https://mcp.example/other", ""},
		{con1, "unknown", "https://mcp.example/mail", ""},
	} {
		if got, err := s.MCPProtocol(c.con, c.server, c.endpoint); err != nil || got != c.want {
			t.Errorf("%s/%s: %q, %v; want %q", c.con, c.server, got, err, c.want)
		}
	}
	if err := s.Update(func(tx *store.Tx) error { return tx.DeleteRecord(con1) }); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MCPProtocol(con1, "mail", "https://mcp.example/mail"); err != nil || got != "" {
		t.Fatalf("deleted connection: %q, %v", got, err)
	}
	if err := s.PutMCPProtocol(con1, "mail", "https://mcp.example/mail", "2026-07-28"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("orphan: %v", err)
	}
}

// A malformed version cannot replace what was learned, and an endpoint change replaces only its own server entry.
func TestMCPProtocolReplacementIsBoundedToItsServer(t *testing.T) {
	s, _ := open(t)
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMCPProtocol(con1, "", "https://mcp.example/a", "2025-06-18"); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMCPProtocol(con1, "", "https://mcp.example/a", "not a version"); !errors.Is(err, store.ErrInvalid) {
		t.Fatalf("bad version: %v", err)
	}
	if got, err := s.MCPProtocol(con1, "", "https://mcp.example/a"); err != nil || got != "2025-06-18" {
		t.Fatalf("changed by invalid version: %q, %v", got, err)
	}
	if err := s.PutMCPProtocol(con1, "", "https://mcp.example/b", "2026-07-28"); err != nil {
		t.Fatal(err)
	}
	if got, err := s.MCPProtocol(con1, "", "https://mcp.example/a"); err != nil || got != "" {
		t.Fatalf("old endpoint: %q, %v", got, err)
	}
	if got, err := s.MCPProtocol(con1, "", "https://mcp.example/b"); err != nil || got != "2026-07-28" {
		t.Fatalf("new endpoint: %q, %v", got, err)
	}
}
