package skill

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The skill as installed, golden (KELSO_UPDATE_GOLDEN=1 updates it): a change to the text shows as a diff.
func TestSkillGolden(t *testing.T) {
	got := []byte(Versioned("0.0.0-test"))
	path := filepath.Join("testdata", "SKILL.md.golden")
	if os.Getenv("KELSO_UPDATE_GOLDEN") == "1" {
		if err := os.WriteFile(path, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("SKILL.md differs from the golden (KELSO_UPDATE_GOLDEN=1 updates it)\n%s", got)
	}
}

func TestSkillFormatAndSize(t *testing.T) {
	head, _, ok := strings.Cut(strings.TrimPrefix(Text(), "---\n"), "\n---\n")
	if !strings.HasPrefix(Text(), "---\n") || !ok || !strings.Contains(head, "name: kelso\n") || !strings.Contains(head, "description: ") {
		t.Fatalf("front matter %q", head)
	}
	if n := EstimateTokens(Body()); n > 1500 {
		t.Fatalf("the body is about %d tokens, over 1,500", n)
	}
	if v := Versioned("1.2.3"); !strings.Contains(v, "metadata:\n  kelso-version: \"1.2.3\"\n---\n") || !strings.HasSuffix(v, Body()) {
		t.Fatalf("versioned:\n%s", v)
	}
}

func TestInstallAndWorkTrees(t *testing.T) {
	dir := t.TempDir()
	root, err := Install(dir, Files{"SKILL.md": "x", "references/catalog.md": "y"})
	if err != nil || root != filepath.Join(dir, "kelso") {
		t.Fatal(root, err)
	}
	if b, _ := os.ReadFile(filepath.Join(root, "references", "catalog.md")); string(b) != "y" {
		t.Fatalf("%q", b)
	}
	if _, err := Install("rel", Files{"SKILL.md": "x"}); err == nil {
		t.Fatal("a relative directory was accepted")
	}
	repo := t.TempDir()
	if err := os.Mkdir(filepath.Join(repo, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	if !InWorkTree(filepath.Join(repo, "a", "b")) || InWorkTree(dir) {
		t.Fatal("work tree detection")
	}
	// A directory linked into the repository is inside it.
	if err := os.MkdirAll(filepath.Join(repo, ".claude", "skills"), 0o700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "skills")
	if err := os.Symlink(filepath.Join(repo, ".claude", "skills"), link); err != nil {
		t.Fatal(err)
	}
	if !InWorkTree(link) || !InWorkTree(filepath.Join(link, "new")) {
		t.Fatal("a symlink into a work tree")
	}
}
