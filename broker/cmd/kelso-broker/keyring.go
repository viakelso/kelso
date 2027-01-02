package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// This file is `kelso-broker keys`, and how the other commands open the keyring, which a KMS key may seal (ADR-0069).

// keyringRole is what a sealed keyring of a broker or a pool is bound to in the key service.
const keyringRole = "broker"

// How long a request to the key service is repeated: by a command somebody waits for, and by run at its start, where a
// service manager would otherwise start it again and again.
const (
	commandPatience = 15 * time.Second
	runPatience     = 2 * time.Minute
)

const kmsKeyUsage = "the ARN of a symmetric AWS KMS key (arn:aws:kms:REGION:ACCOUNT:key/ID) that seals the keyring file. " +
	"It protects copies of the disk and backups, not a machine that somebody else controls"

// sealProtects and noCopy are said wherever somebody seals: nobody may take it for more, or learn the price when the key is gone.
const (
	sealProtects = "What it protects: copies of this folder, on a lost disk, in a snapshot or a backup.\n" +
		"What it doesn't: this machine while it runs. Whoever controls it has the credentials, sealed or not."
	noCopy = "Recovery copy: THERE IS NONE, and a broker can't make one. If the KMS key is lost, every account on it has to be\n" +
		"connected again. Before you give up the KMS key, run keys unseal, or keys seal with another key."
)

func sealer(patience time.Duration, log *slog.Logger) localfile.FindSealer {
	return func(backend, keyID string) (localfile.Sealer, error) {
		if backend != awskms.Backend {
			return nil, fmt.Errorf("unknown key service %q", backend)
		}
		o := awskms.Options{Patience: max(patience, commandPatience)}
		if log != nil {
			o.Waiting = func(err error) {
				log.Warn("waiting for the key service that seals the keyring", "err", err.Error())
			}
		}
		return awskms.New(keyID, o)
	}
}

// openKeyring opens the keyring of a broker's or a pool's folder, sealed or not.
func openKeyring(ctx context.Context, dir string, opts options) (*localfile.Keyring, error) {
	kr, err := localfile.Open(ctx, filepath.Join(dir, keyringFile), keyringRole, sealer(opts.keyPatience, opts.log))
	if err != nil {
		return nil, fmt.Errorf("keyring: %w", err)
	}
	return kr, nil
}

// sealedFromTheStart makes the keyring that a join with --kms-key asks for, before the join token is used: what is wrong with
// the key shows then. A join that is repeated finds its own keyring.
func sealedFromTheStart(ctx context.Context, dir, kmsKey string, stdout io.Writer) error {
	path := filepath.Join(dir, keyringFile)
	by, err := sealer(0, nil)(awskms.Backend, kmsKey)
	if err != nil {
		return err
	}
	if _, err := os.Lstat(path); errors.Is(err, os.ErrNotExist) {
		if exists(filepath.Join(dir, storeFile)) || exists(filepath.Join(dir, registerFile)) {
			return errors.New("this folder has stored credentials but no keyring: bring the keyring back from the same backup")
		}
		if err := localfile.CreateFrom(ctx, path, nil, keyringRole, by); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "The keyring is sealed by %s.\n%s\n%s\n\n", kmsKey, sealProtects, noCopy)
		return err
	}
	if _, key, err := localfile.Inspect(path); err != nil {
		return err
	} else if key != kmsKey {
		return errors.New("this folder has a keyring already, and that KMS key doesn't seal it: join without --kms-key, then run " +
			"kelso-broker keys seal --kms-key")
	}
	return nil
}

// sealKeyring runs `keys seal` (kmsKey isn't ""; withoutCopy is its --without-recovery-copy) and `keys unseal`. The broker or pool must not run: it would write the file
// again as it opened it.
func sealKeyring(ctx context.Context, dir, kmsKey string, withoutCopy bool, opts options, stdout io.Writer) error {
	if exists(filepath.Join(dir, storeEnrolment)) {
		return errors.New("this folder is a store of a broker pool: the pool's keyring holds its keys, so name the pool's folder with --state-dir")
	}
	cfg, _, err := loadBroker(dir)
	if err != nil {
		return err
	}
	stopped := func(err error) error {
		if errors.Is(err, errDaemonRunning) {
			return fmt.Errorf("%w. Stop it, then run this command again", err)
		}
		return err
	}
	if cfg.Pool {
		unlock, err := lockPool(ctx, dir, poolLog(opts))
		if err != nil {
			return stopped(err)
		}
		defer unlock()
	} else {
		a, err := openApp(ctx, dir, opts) // it holds the lock of the store
		if err != nil {
			return stopped(err)
		}
		defer a.close()
	}
	kr, err := openKeyring(ctx, dir, opts) // as it is under the lock
	if err != nil {
		return err
	}
	_, was, sealed := kr.SealedBy()
	if kmsKey == "" {
		if !sealed {
			_, err := fmt.Fprintln(stdout, "The keyring is a plain file already.")
			return err
		}
		if err := kr.Unseal(); err != nil {
			return err
		}
		_, err := fmt.Fprintf(stdout, "The keyring is a plain file again, and %s is no longer needed to start.\n"+
			"Whoever can copy this folder can now open the stored credentials.\n", was)
		return err
	}
	by, err := sealer(0, nil)(awskms.Backend, kmsKey)
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(stdout, "%s\n\n", noCopy); err != nil {
		return err
	}
	if !withoutCopy { // this folder has credentials that the KMS key would then be the only way to
		return errors.New("nothing was sealed: say that you go without a recovery copy, with --without-recovery-copy")
	}
	if err := kr.Seal(ctx, keyringRole, by); err != nil {
		return fmt.Errorf("nothing was sealed, and the keyring is as it was: %w", err)
	}
	_, _ = fmt.Fprintf(stdout, "The keyring is sealed by %s: from now on this folder works only while that key answers.\n%s\n", kmsKey, sealProtects)
	if sealed && was != kmsKey {
		_, _ = fmt.Fprintf(stdout, "Backups of this folder from before still need %s: keep that key until none is left.\n", was)
	}
	if !sealed {
		_, _ = fmt.Fprintln(stdout, "Older copies of the plain file, in backups or freed disk blocks, still open the credentials stored until now:\n"+
			"delete them. If somebody else may have one, end those credentials at their services and connect the accounts again.")
	}
	_, err = fmt.Fprintln(stdout, "The broker's identity isn't sealed: after a disk or a backup is lost, still revoke the broker.")
	return err
}
