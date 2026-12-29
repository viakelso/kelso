package testkit

import (
	"slices"
	"testing"
)

// Migrations apply in the gateway runner's numeric order, not lexical order.
func TestSortMigrations(t *testing.T) {
	names := []string{"00010_b.sql", "0005_a.sql", "0001_init.sql", "0005_0.sql", "x.sql"}
	sortMigrations(names)
	want := []string{"0001_init.sql", "0005_0.sql", "0005_a.sql", "00010_b.sql", "x.sql"}
	if !slices.Equal(names, want) {
		t.Fatalf("got %v, want %v", names, want)
	}
}
