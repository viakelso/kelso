package localfile

import "os"

// SetBeforeRename installs a hook that runs after the new keyring is written and verified, before the rename.
func SetBeforeRename(k *Keyring, f func() error) { k.beforeRename = f }

// SetWrite replaces the write call used for the new keyring.
func SetWrite(k *Keyring, f func(*os.File, []byte) (int, error)) { k.write = f }
