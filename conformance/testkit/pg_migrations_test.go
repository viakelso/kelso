package testkit

import (
	"strings"
	"testing"
)

// A service fixture must not run a migration that the production runner refuses for lacking a real Up marker.
func TestMigrationFixtureRequiresAnUpSection(t *testing.T) {
	for _, sql := range []string{"CREATE TABLE x ();", "-- This file mentions -- +goose Up but has no section.\nCREATE TABLE x ();"} {
		if _, err := upSection(sql); err == nil {
			t.Fatal("accepted an unmarked migration")
		}
	}
	up, err := upSection("-- header\n-- +goose Up\nCREATE TABLE x ();\n-- +goose Down\nDROP TABLE x ();")
	if err != nil || !strings.Contains(up, "CREATE TABLE") || strings.Contains(up, "DROP TABLE") {
		t.Fatalf("wrong section: %q, %v", up, err)
	}
}
