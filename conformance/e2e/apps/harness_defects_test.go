package apps

import "testing"

// Known defects that are still open, by name. A test that meets one
// skips with its name and description, so the gate stays green without weakening the test; remove the entry when
// the fix lands, and the test runs again unchanged.
var knownDefects = map[string]string{}

// known reports whether the defect named is still known. Every check of a defect goes through it (or skipDefect),
// so removing an entry from knownDefects is all a fix needs.
func known(name string) bool {
	_, ok := knownDefects[name]
	return ok
}

// watchBroken returns the known defect that stops s's watch, if one is still known.
func watchBroken(s Service) (string, bool) {
	name, ok := watchDefects[s.Name]
	return name, ok && known(name)
}

// heldWriteDefects are the defects that stop a service's held writes, while knownDefects lists them.
var heldWriteDefects = map[string]string{
	"jira":   "jira-held-preview",
	"linear": "linear-held-reads",
	"notion": "notion-held-reads",
}

// watchDefects are the defects that stop a service's watch, while knownDefects lists them.
var watchDefects = map[string]string{
	"slack":  "slack-watch-args",
	"gitlab": "gitlab-hints",
}

// skipDefect skips t when the defect named is still known.
func skipDefect(t testing.TB, name string) {
	t.Helper()
	if d, ok := knownDefects[name]; ok {
		t.Skipf("known defect %s (reported, fix pending): %s", name, d)
	}
}

// skipWatchDefect skips t when a known defect stops the service's watch.
func skipWatchDefect(t testing.TB, s Service) {
	t.Helper()
	if name, ok := watchBroken(s); ok {
		skipDefect(t, name)
	}
}
