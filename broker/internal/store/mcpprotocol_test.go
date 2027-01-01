package store_test

import (
	"context"
	"errors"
	bolt "go.etcd.io/bbolt"
	"path/filepath"
	"testing"
	"time"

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

// A cache is advisory: damaged metadata is a miss, so it cannot make a supported connection permanently unusable.
func TestUnreadableMCPProtocolIsACacheMiss(t *testing.T) {
	s, _ := open(t)
	if err := s.Damage(false, func(tx *bolt.Tx) error {
		return tx.Bucket([]byte("mcp_protocols")).Put([]byte(con1+"\x00mail"), []byte{0xff})
	}); err != nil {
		t.Fatal(err)
	}
	got, err := s.MCPProtocol(con1, "mail", "https://mcp.example/mail")
	if err != nil || got != "" {
		t.Fatalf("damaged cache: %q, %v", got, err)
	}
}

// Legacy endpoints are probed again after a bounded interval, so gaining modern support needs no manual reset.
func TestLegacyMCPProtocolEventuallyProbesAgain(t *testing.T) {
	clock := time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)
	dir := t.TempDir()
	s, err := store.Open(context.Background(), store.Options{Path: filepath.Join(dir, "state.db"), KeyWrapper: keyring(t, dir), Workspace: workspace, BrokerGroup: group, Now: func() time.Time { return clock }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	if err := s.Update(func(tx *store.Tx) error { return tx.PutRecord(record(con1)) }); err != nil {
		t.Fatal(err)
	}
	if err := s.PutMCPProtocol(con1, "mail", "https://mcp.example/mail", "2025-06-18"); err != nil {
		t.Fatal(err)
	}
	clock = clock.Add(24 * time.Hour)
	got, err := s.MCPProtocol(con1, "mail", "https://mcp.example/mail")
	if err != nil || got != "" {
		t.Fatalf("legacy cache did not age out: %q, %v", got, err)
	}
}
