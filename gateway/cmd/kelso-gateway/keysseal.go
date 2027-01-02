package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"time"

	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// keyringRole is what the gateway's sealed keyring is bound to in the key service, so that it opens as no other program's.
const keyringRole = "gateway"

// How long a request to the key service is repeated: by a command somebody waits for, and by serve at its start, where a
// service manager would otherwise start it again and again.
const (
	commandPatience = 15 * time.Second
	servePatience   = 2 * time.Minute
)

const kmsKeyUsage = "the ARN of a symmetric AWS KMS key (arn:aws:kms:REGION:ACCOUNT:key/ID) that seals the keyring file. " +
	"It protects copies of the disk and backups, not a machine that somebody else controls"

// sealProtects is said wherever somebody seals: nobody may take it for more.
const sealProtects = "What it protects: copies of the state directory, on a lost disk, in a snapshot or a backup.\n" +
	"What it doesn't: this machine while it runs. Whoever controls it has the keys, sealed or not."

// sealer finds the key that a sealed keyring names (localfile.FindSealer).
func (s state) sealer(backend, keyID string) (localfile.Sealer, error) {
	if backend != awskms.Backend {
		return nil, fmt.Errorf("unknown key service %q", backend)
	}
	o := s.kms
	if o.Patience == 0 {
		o.Patience = commandPatience
	}
	return awskms.New(keyID, o)
}

// sealerFor is sealer for a --kms-key, nil for none.
func (s state) sealerFor(kmsKey string) (localfile.Sealer, error) {
	if kmsKey == "" {
		return nil, nil
	}
	return s.sealer(awskms.Backend, kmsKey)
}

// cmdKeysSeal runs `keys seal` and `keys unseal`: the keyring file moves under a KMS key, under another one, or back to a
// plain file. The keys in it stay the same, so a gateway that runs goes on, and reads the new file at its next start.
func cmdKeysSeal(ctx context.Context, sub string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	kmsKey, without := "", false
	if sub == "seal" {
		fs.StringVar(&kmsKey, "kms-key", "", kmsKeyUsage)
		fs.BoolVar(&without, "without-recovery-copy", false, "seal although no keyring export has the keys in use: if the KMS key is lost, "+
			"so is every secret in the database")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if sub == "seal" && kmsKey == "" {
		return errors.New("keys seal needs --kms-key, " + kmsKeyUsage)
	}
	st := state{dir: *dir}
	by, err := st.sealerFor(kmsKey)
	if err != nil {
		return err
	}
	kr, unlock, err := st.lockedKeyring(ctx, stderr)
	if err != nil {
		return err
	}
	defer unlock()
	_, was, sealed := kr.SealedBy()
	if sub == "unseal" {
		if !sealed {
			fmt.Fprintln(stdout, "the keyring is a plain file already")
			return nil
		}
		if err := kr.Unseal(); err != nil {
			return err
		}
		fmt.Fprintf(stdout, "the keyring is a plain file again; the gateway no longer needs %s to start.\n"+
			"Whoever can copy the state directory now has its keys.\n", was)
		return nil
	}
	if made, err := sayRecoveryCopy(ctx, st, kr, stdout); err != nil {
		return err
	} else if !made && !without {
		return errors.New("nothing was sealed: make the recovery copy first, or go without one with --without-recovery-copy")
	}
	fmt.Fprintln(stdout)
	if err := kr.Seal(ctx, keyringRole, by); err != nil {
		return fmt.Errorf("nothing was sealed, and the keyring is as it was: %w", err)
	}
	fmt.Fprintf(stdout, "the keyring is sealed by %s: from now on the gateway and its host commands start only while that key answers.\n%s\n", kmsKey, sealProtects)
	if sealed && was != kmsKey {
		fmt.Fprintf(stdout, "Backups of the keyring file from before still need %s: keep that key until none is left.\n", was)
	}
	if !sealed {
		fmt.Fprintln(stdout, "Older copies of the plain file, in backups or freed disk blocks, still hold the same keys. So that they don't open\n"+
			"later copies of the database: stop the gateway, run keys rotate-root and identity rotate --yes, and start it again.\n"+
			"Then make a new keyring export (keys export): an older one doesn't have the new keys.\n"+
			"With a database copy from before they open what was in it, and the workspaces' keys: delete such backups, or rotate\n"+
			"those keys too (docs/security/host-compromise.md) if somebody else may have both.")
	}
	return nil
}
