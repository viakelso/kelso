package localfile

import "context"

// LockPath is the file Lock takes, next to the keyring file at path. It holds nothing and is never removed.
func LockPath(path string) string { return path + ".lock" }

// Lock takes the writer lock of the keyring file at path: an exclusive lock on LockPath(path), held until unlock is
// called or the process exits. Every process that changes a keyring outside a running service (a key rotation, a
// prune, init) takes it before New reads the file and keeps it until its last change is written. Without it two such
// processes would each read the same keyring, and the second to write would drop the first one's new version.
//
// A process that only reads the keyring, or a service that changes nothing in it, doesn't take it. When another
// process holds the lock, waiting is called once and Lock keeps trying until ctx ends.
func Lock(ctx context.Context, path string, waiting func()) (unlock func(), err error) {
	return lock(ctx, LockPath(path), waiting)
}
