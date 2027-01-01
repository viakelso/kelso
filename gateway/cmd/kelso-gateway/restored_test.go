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
	if err := cmdRestored(context.Background(), nil, time.Now(), &out, &out); err != nil {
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
	err := cmdRestored(context.Background(), nil, time.Now(), &out, &out)
	if err == nil || !strings.Contains(err.Error(), "needs KELSO_MIGRATE_DATABASE_URL") {
		t.Fatalf("missing owner: %v", err)
	}
	if err := cmdRestored(context.Background(), []string{"extra"}, time.Now(), &out, &out); err == nil {
		t.Fatal("accepted a positional argument")
	}
}
