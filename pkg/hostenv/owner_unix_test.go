//go:build unix

package hostenv

import (
	"os"
	"os/user"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// A root caller acts as the owner of the state; the owner itself and root-owned or missing state change nothing;
// any other user is told whose state it is and how to run the command. The real drop needs root, so the ids are
// recorded instead of set.
func TestBecomeOwner(t *testing.T) {
	me := os.Getuid()
	if me == 0 {
		t.Skip("needs a non-root test user to own the state")
	}
	dir := t.TempDir() // owned by the test user, standing in for the service's user
	name := strconv.Itoa(me)
	if u, err := user.LookupId(name); err == nil {
		name = u.Username
	}
	var got [][2]int
	var gotGroups []int
	set := func(uid, gid int, groups []int) error {
		got = append(got, [2]int{uid, gid})
		gotGroups = groups
		return nil
	}

	who, err := becomeOwner(dir, 0, set)
	if err != nil || who != name || len(got) != 1 || got[0][0] != me {
		t.Fatalf("root: %q %v %v", who, err, got)
	}
	// The owner's groups come along, as systemd's User= gives them to the service.
	if u, err := user.LookupId(strconv.Itoa(me)); err == nil {
		if ids, err := u.GroupIds(); err == nil {
			var want []int
			for _, s := range ids {
				if g, err := strconv.Atoi(s); err == nil {
					want = append(want, g)
				}
			}
			if !slices.Equal(gotGroups, want) {
				t.Fatalf("groups: %v, want %v", gotGroups, want)
			}
		}
	}
	got = nil
	for _, c := range []struct {
		dir  string
		euid int
	}{{dir, me}, {"/", 0}, {"/", 4242}, {dir + "/missing", 0}} {
		if who, err := becomeOwner(c.dir, c.euid, set); err != nil || who != "" || len(got) != 0 {
			t.Errorf("%s as %d: %q %v %v", c.dir, c.euid, who, err, got)
		}
	}
	_, err = becomeOwner(dir, 4242, set)
	if err == nil || !strings.Contains(err.Error(), "belongs to "+name+", not this user") ||
		!strings.Contains(err.Error(), "as root (sudo)") || !strings.Contains(err.Error(), "sudo -u "+name) || len(got) != 0 {
		t.Fatalf("another user: %v %v", err, got)
	}
}
