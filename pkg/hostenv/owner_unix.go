//go:build unix

package hostenv

import (
	"fmt"
	"os"
	"os/user"
	"strconv"
	"syscall"
)

// BecomeOwner makes a root caller the owner of a service's state directory before it touches it. On a root install
// the state belongs to the service's user (the gateway's keyring and the broker's store accept only that uid), so a
// host command run as root would otherwise fail; root drops to that user (groups, then gid, then uid) and acts as
// it. It returns the user it became, "" when it stayed: not root, no state yet, or the state is root's. A caller
// that is neither root nor the owner gets an error naming the owner and how to run the command instead.
func BecomeOwner(dir string) (string, error) {
	return becomeOwner(dir, os.Geteuid(), setIDs)
}

// setIDs drops this process (every thread) to uid, gid and the supplementary groups. Groups first, then the gid,
// then the uid: once the uid is dropped the others can't be changed.
func setIDs(uid, gid int, groups []int) error {
	if err := syscall.Setgroups(groups); err != nil {
		return err
	}
	if err := syscall.Setgid(gid); err != nil {
		return err
	}
	return syscall.Setuid(uid)
}

func becomeOwner(dir string, euid int, set func(uid, gid int, groups []int) error) (string, error) {
	fi, err := os.Stat(dir)
	if err != nil {
		return "", nil //nolint:nilerr // no state yet: nothing to become
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return "", nil
	}
	uid, gid := int(st.Uid), int(st.Gid)
	if uid == 0 || uid == euid {
		return "", nil
	}
	// The user's primary and supplementary groups, as systemd's User= gives the service (initgroups): a group the
	// operator added it to (ssl-cert, say) reaches the same files from a host command. An unknown uid keeps the
	// directory's group and no others.
	name := "uid " + strconv.Itoa(uid)
	var groups []int
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
		if g, err := strconv.Atoi(u.Gid); err == nil {
			gid = g
		}
		if ids, err := u.GroupIds(); err == nil {
			for _, s := range ids {
				if g, err := strconv.Atoi(s); err == nil {
					groups = append(groups, g)
				}
			}
		}
	}
	if euid != 0 {
		return "", fmt.Errorf("the state in %s belongs to %s, not this user: run the command as root (sudo), which acts as %s, "+
			"or as %s (sudo -u %s)", dir, name, name, name, name)
	}
	if err := set(uid, gid, groups); err != nil {
		return "", fmt.Errorf("cannot drop to %s, the owner of %s: %w", name, dir, err)
	}
	return name, nil
}
