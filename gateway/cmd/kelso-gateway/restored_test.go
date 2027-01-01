package main

import (
	"bytes"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A root-only owner credential must be read before the command becomes the state owner.
func TestRestoredReadsTheOwnerCredentialBeforeDroppingPrivileges(t *testing.T) {
	home, _, _ := newSides(t)
	credential := filepath.Join(t.TempDir(), "owner")
	if err := os.WriteFile(credential, []byte(home.db.OwnerDSN), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", "")
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", credential)
	original := dropToOwner
	t.Cleanup(func() { dropToOwner = original })
	dropped := false
	dropToOwner = func(_ string, _ io.Writer) error { dropped = true; return os.Remove(credential) }
	var out bytes.Buffer
	if err := cmdRestored(context.Background(), nil, time.Now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !dropped || !strings.Contains(out.String(), "Managed restore complete:") {
		t.Fatalf("command did not finish as the state owner: %s", out.String())
	}
	if strings.Contains(out.String(), home.db.OwnerDSN) {
		t.Fatal("command printed the owner credential")
	}
	if !opensFilesFirst([]string{"admin", "restored"}) {
		t.Fatal("dispatcher dropped privileges before opening the owner credential")
	}
}

func TestRestoredNeedsAnExplicitOwnerCredential(t *testing.T) {
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", "")
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	var out bytes.Buffer
	err := cmdRestored(context.Background(), nil, time.Now, &out, &out)
	if err == nil || !strings.Contains(err.Error(), "needs KELSO_MIGRATE_DATABASE_URL") {
		t.Fatalf("missing owner: %v", err)
	}
	if err := cmdRestored(context.Background(), []string{"extra"}, time.Now, &out, &out); err == nil {
		t.Fatal("accepted a positional argument")
	}
}

func TestRestoredClockCorrectionIsExplicitAndPrintsItsTime(t *testing.T) {
	home, _, _ := newSides(t)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL", home.db.OwnerDSN)
	t.Setenv("KELSO_MIGRATE_DATABASE_URL_FILE", "")
	var out bytes.Buffer
	at := time.Now().UTC().Truncate(time.Microsecond)
	if err := cmdRestored(t.Context(), nil, func() time.Time { return at }, &out, &out); err != nil {
		t.Fatal(err)
	}
	earlier := at.Add(-30 * time.Second)
	now := func() time.Time { return earlier }
	out.Reset()
	if err := cmdRestored(t.Context(), nil, now, &out, &out); err == nil || !strings.Contains(err.Error(), at.Format(time.RFC3339Nano)) || !strings.Contains(err.Error(), earlier.Format(time.RFC3339Nano)) {
		t.Fatalf("missing actionable clock refusal: %v", err)
	}
	if out.Len() != 0 {
		t.Fatal("a refused reset printed success")
	}
	if err := cmdRestored(t.Context(), []string{"--earlier-time-was-wrong"}, now, &out, &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "cutoff "+earlier.Format(time.RFC3339Nano)) {
		t.Fatalf("missing effective cutoff: %s", out.String())
	}
	out.Reset()
	_ = cmdRestored(t.Context(), []string{"--help"}, now, &out, &out)
	if !strings.Contains(out.String(), "previously refused signatures may work") {
		t.Fatal("the override's help hides what it gives up")
	}
}
