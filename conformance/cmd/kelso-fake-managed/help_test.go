package main

import (
	"context"
	"strings"
	"testing"
)

func TestManagedCommandHelpSucceedsAndBadInputStillFails(t *testing.T) {
	for _, tc := range []struct {
		name    string
		args    []string
		problem string
	}{
		{"root long", []string{"--help"}, ""},
		{"root short", []string{"-h"}, ""},
		{"serve", []string{"serve", "--help"}, ""},
		{"check", []string{"check", "-h"}, ""},
		{"no command", nil, "usage:"},
		{"unknown command", []string{"absent"}, "no command"},
		{"unknown flag", []string{"serve", "--absent"}, "flag provided but not defined"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := run(context.Background(), tc.args)
			if tc.problem == "" {
				if err != nil {
					t.Fatalf("help must complete without an error: %v", err)
				}
			} else if err == nil || !strings.Contains(err.Error(), tc.problem) {
				t.Fatalf("invalid input: got %v, want %q", err, tc.problem)
			}
		})
	}
}
