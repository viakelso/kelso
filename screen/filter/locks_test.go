package filter_test

import (
	"testing"

	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/screen"
	"viakelso.com/kelso/screen/filter"
)

// mailboxLocks are the locks the Gmail connector's manifest suggests (defaults.locks), as the policy has them once
// the connection is added: these tests screen a locked mailbox.
func mailboxLocks(connection string) []screen.Lock {
	return filter.DefaultLocks(&manifest.Defaults{Locks: []manifest.DefaultLock{{Scope: map[string]string{"mailbox": "*"},
		NeverPass: []string{screen.KindOTP, screen.KindAuthLink, screen.ItemAuthMail}}}}, connection)
}

// TestDefaultLocks: a manifest's default locks become locks naming the connection; none without defaults.
func TestDefaultLocks(t *testing.T) {
	if l := filter.DefaultLocks(nil, "m"); l != nil {
		t.Fatalf("without defaults: %v", l)
	}
	l := mailboxLocks("work-mail")
	if len(l) != 1 || l[0].Connection != "work-mail" || l[0].Scope["mailbox"] != "*" || len(l[0].NeverPass) != 3 {
		t.Fatalf("locks %+v", l)
	}
}
