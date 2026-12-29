package manifest

import "fmt"

// Defaults are a connector's suggestions for a new connection, written into the workspace's policy document when the
// connection is added, as ordinary entries the owner sees and may change or remove like any other (removing a lock
// is a loosening, confirmed as one). Nothing here applies on its own: the policy document is the only source of what
// applies. A connection added before a default existed doesn't get it.
type Defaults struct {
	// Locks are never_pass locks (10 Data rules: locks) for the new connection: the policy's masking.locks gets one
	// entry per lock, naming the connection by its label.
	Locks []DefaultLock `json:"locks,omitempty"`
}

// DefaultLock is one never_pass lock of Defaults.
type DefaultLock struct {
	Scope     map[string]string `json:"scope,omitempty"` // partition → glob, e.g. {"mailbox": "*"}
	NeverPass []string          `json:"never_pass"`      // otp, auth_link, auth_mail
}

// LockClasses are the classes a lock may name (the policy's masking.locks never_pass).
var LockClasses = []string{"otp", "auth_link", "auth_mail"}

func (l *linter) defaults() {
	d := l.m.Defaults
	if d == nil {
		return
	}
	for i, lk := range d.Locks {
		p := fmt.Sprintf("defaults.locks[%d]", i)
		if len(lk.NeverPass) == 0 {
			l.add(p+".never_pass", "defaults_invalid", "a lock names at least one class")
		}
		for _, c := range lk.NeverPass {
			known := false
			for _, k := range LockClasses {
				known = known || c == k
			}
			if !known {
				l.add(p+".never_pass", "defaults_invalid", "%q is not a lock class (otp, auth_link, auth_mail)", c)
			}
		}
		for k, v := range lk.Scope {
			if !validIdent(k) || v == "" {
				l.add(p+".scope", "defaults_invalid", "a scope maps a partition name to a glob")
			}
		}
	}
}
