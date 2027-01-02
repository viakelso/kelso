package main

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	iofs "io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/termout"
)

// The recovery key (ADR-0045; 16 Backup and restore): an X25519 key pair whose public half the state directory keeps
// (recovery.pub). `keys export --to-recovery-key` seals the keyring to it (HPKE, pkg/hpke), and only the private
// half opens that export again (`keys restore`), so a keyring backup kept next to a database backup is useless
// without it. The private half is never written to the host or a log: the web admin generates the pair in the
// browser after the owner enrols and hands the key over there (copy, download, "I saved it"), then sends only the
// public half (PUT /v1/admin/recovery-key, once). `recovery-key new` is the host's equivalent: it prints the key
// alone, and only to a terminal.

const (
	recoveryPrefix = "kelso-recovery-v1-"
	recoveryPub    = "recovery.pub"
	exportVersion  = 1
)

var recoveryEnc = base32.StdEncoding.WithPadding(base32.NoPadding)

// The HPKE binding of a keyring export (pkg/hpke Info): fixed strings, so an export never opens as anything else.
const (
	exportWsp  = "kelso-gateway"
	exportBrk  = "recovery"
	exportCon  = "keyring"
	exportSlot = "v1"
)

// errNoRecoveryKey is the error of a command that needs the recovery key's public half when none is set.
var errNoRecoveryKey = errors.New("this gateway has no recovery key yet: the owner sets one in the web admin (Account, " +
	"Recovery key), or run kelso-gateway recovery-key new in a terminal on this host")

// encodeRecoveryKey is the text form of a recovery key's private half: kelso-recovery-v1- and lowercase base32.
func encodeRecoveryKey(k *ecdh.PrivateKey) string {
	return recoveryPrefix + strings.ToLower(recoveryEnc.EncodeToString(k.Bytes()))
}

// recoveryFingerprint names a recovery key's public half for people: lowercase base32 of the first 10 bytes of its
// SHA-256, in four groups of four (the web admin, its download and the API show the same).
func recoveryFingerprint(pub []byte) string {
	h := sha256.Sum256(pub)
	s := strings.ToLower(recoveryEnc.EncodeToString(h[:10]))
	return s[0:4] + "-" + s[4:8] + "-" + s[8:12] + "-" + s[12:16]
}

// readRecoveryPub reads the recovery key's public half and when it was written; ok is false when none is set.
func readRecoveryPub(st state) (pub []byte, at time.Time, ok bool, err error) {
	p := st.path(recoveryPub)
	text, err := os.ReadFile(p) //nolint:gosec // G304: under the state directory
	if errors.Is(err, os.ErrNotExist) {
		return nil, time.Time{}, false, nil
	} else if err != nil {
		return nil, time.Time{}, false, err
	}
	pub, err = base64.RawURLEncoding.DecodeString(strings.TrimSpace(string(text)))
	if err != nil || len(pub) != 32 {
		return nil, time.Time{}, false, fmt.Errorf("%s is malformed", p)
	}
	fi, err := os.Stat(p)
	if err != nil {
		return nil, time.Time{}, false, err
	}
	return pub, fi.ModTime(), true, nil
}

// errRecoverySet is writeRecoveryPub's refusal to replace a set key without replace.
var errRecoverySet = errors.New("a recovery key is set")

// writeRecoveryPub stores a recovery key's public half: only when none is set, unless replace (then atomically).
func writeRecoveryPub(st state, pub []byte, replace bool) error {
	p := st.path(recoveryPub)
	text := base64.RawURLEncoding.EncodeToString(pub) + "\n"
	if !replace {
		f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: under the state directory
		if errors.Is(err, os.ErrExist) {
			return errRecoverySet
		} else if err != nil {
			return err
		}
		if _, err := f.WriteString(text); err != nil {
			_ = f.Close()
			_ = os.Remove(p)
			return err
		}
		return f.Close()
	}
	tmp := p + ".new"
	if err := os.WriteFile(tmp, []byte(text), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// auditRecoverySet records recovery_key.set: who set it, its fingerprint, where (web or host) and whether it
// replaced one.
func auditRecoverySet(ctx context.Context, db *store.Store, alog *audit.Log, ws core.WorkspaceID, by core.PrincipalID,
	fp, via string, replaced bool) error {
	return db.WithWorkspace(ctx, ws, func(q *store.Queries) error {
		return alog.Append(ctx, q, core.AuditEntry{Workspace: ws, Kind: core.AuditAdmin, Event: "recovery_key.set", Time: time.Now(),
			Fields: map[string]any{"actor": string(by), "fingerprint": fp, "via": via, "replaced": replaced}})
	})
}

// recoveryKeys is the API's port (httpapi.RecoveryKeys) over the state directory: the web admin sets the public
// half once; replacing it is the host's.
type recoveryKeys struct {
	st   state
	db   *store.Store
	alog *audit.Log
	ws   core.WorkspaceID
}

func (r recoveryKeys) Status(context.Context) (core.RecoveryKey, error) {
	pub, at, ok, err := readRecoveryPub(r.st)
	if err != nil || !ok {
		return core.RecoveryKey{}, err
	}
	return core.RecoveryKey{Set: true, Fingerprint: recoveryFingerprint(pub), SetAt: at}, nil
}

func (r recoveryKeys) Set(ctx context.Context, by core.Principal, pub []byte) (core.RecoveryKey, error) {
	if !usableRecoveryPub(pub) {
		return core.RecoveryKey{}, kelso.New(problem.InvalidInput, "public_key")
	}
	if err := writeRecoveryPub(r.st, pub, false); errors.Is(err, errRecoverySet) {
		return core.RecoveryKey{}, kelso.New(problem.Conflict,
			"a recovery key is set; replace it on the gateway's host: kelso-gateway recovery-key new --replace")
	} else if err != nil {
		return core.RecoveryKey{}, err
	}
	fp := recoveryFingerprint(pub)
	if err := auditRecoverySet(ctx, r.db, r.alog, r.ws, by.Root(), fp, "web", false); err != nil {
		// Not recorded, so not set: the owner tries again.
		_ = os.Remove(r.st.path(recoveryPub))
		return core.RecoveryKey{}, err
	}
	return r.Status(ctx)
}

// usableRecoveryPub reports whether pub is an X25519 public key exports can be sealed to: 32 bytes and not a
// low-order point (all zeros, for one), whose shared secret is all zeros, so that every later keys export would
// fail and only the host could replace it.
func usableRecoveryPub(pub []byte) bool {
	k, err := ecdh.X25519().NewPublicKey(pub)
	if err != nil {
		return false
	}
	e, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return false
	}
	_, err = e.ECDH(k)
	return err == nil
}

// cmdRecoveryKey runs `recovery-key new [--replace]` and `recovery-key show`.
func cmdRecoveryKey(ctx context.Context, sub string, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("recovery-key "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	switch sub {
	case "show":
		asJSON := fs.Bool("json", false, "print JSON for scripts")
		if err := fs.Parse(args); err != nil {
			return err
		}
		pub, at, ok, err := readRecoveryPub(state{dir: *dir})
		if err != nil {
			return err
		}
		if *asJSON {
			out := map[string]any{"set": ok}
			if ok {
				out["fingerprint"], out["set_at"] = recoveryFingerprint(pub), at.UTC().Format(time.RFC3339)
			}
			return printJSON(stdout, out)
		}
		p := termout.New(stdout)
		p.Section("Recovery key")
		if !ok {
			p.Line("Not set.")
			p.Note("The owner sets it in the web admin (Account, Recovery key), or: kelso-gateway recovery-key new")
			return p.Err()
		}
		p.Fields("fingerprint", recoveryFingerprint(pub), "set", at.UTC().Format("2006-01-02 15:04 MST"))
		p.Note("Only the public half is on this host. The key itself was handed over once and is never shown again.")
		return p.Err()
	case "new":
		replace := fs.Bool("replace", false, "replace a recovery key that is set (exports sealed to the old one still need the old one)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		// The key goes only to a person: never into a pipe, a file or a log.
		if !termout.IsTerminal(stdout) {
			return errors.New("recovery-key new prints the key only to a terminal: run it in an interactive shell, " +
				"not through a pipe, a redirect or a log (or set the key in the web admin: Account, Recovery key)")
		}
		st := state{dir: *dir}
		old, _, had, err := readRecoveryPub(st)
		if err != nil {
			return err
		}
		if had && !*replace {
			return errors.New("a recovery key is set (kelso-gateway recovery-key show); --replace makes a new one")
		}
		h, err := openHost(ctx, *dir)
		if err != nil {
			return err
		}
		defer h.close()
		k, err := hpke.GenerateKey()
		if err != nil {
			return err
		}
		pub := k.PublicKey().Bytes()
		fp := recoveryFingerprint(pub)
		// The key is set first and recorded second; a failed record puts the old state back (as the web admin's
		// Set does), so the audit log never names a key that isn't the one on the host.
		if err := writeRecoveryPub(st, pub, had); err != nil {
			return err
		}
		if err := auditRecoverySet(ctx, h.db, h.alog, h.cfg.Workspace, core.PrincipalID(h.cfg.Owner), fp, "host", had); err != nil {
			if had {
				if rerr := writeRecoveryPub(st, old, true); rerr != nil {
					return fmt.Errorf("%w; and the old recovery key could not be put back: %w", err, rerr)
				}
			} else {
				_ = os.Remove(st.path(recoveryPub))
			}
			return err
		}
		e := termout.New(stderr)
		e.Section("Recovery key")
		e.Line("Store this key offline, apart from your backups (a password manager, or paper in a safe place).")
		e.Line("It opens keyring exports (kelso-gateway keys export --to-recovery-key). It is shown only now.")
		e.Line("")
		if _, err := fmt.Fprintln(stdout, encodeRecoveryKey(k)); err != nil {
			return err
		}
		e.Line("")
		e.Fields("fingerprint", fp)
		if had {
			e.Warn("The old recovery key no longer matches new exports; keep it only for exports made before now.")
		}
		return e.Err()
	}
	return fmt.Errorf("unknown command recovery-key %q", sub)
}

// parseRecoveryKey decodes a recovery key: the key alone, or the file the web admin downloads, where it is the one
// line that isn't a # comment.
func parseRecoveryKey(s string) (*ecdh.PrivateKey, error) {
	var keys []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
			keys = append(keys, l)
		}
	}
	if len(keys) != 1 || !strings.HasPrefix(keys[0], recoveryPrefix) {
		return nil, errors.New("not a recovery key (kelso-recovery-v1-…)")
	}
	b, err := recoveryEnc.DecodeString(strings.ToUpper(strings.TrimPrefix(keys[0], recoveryPrefix)))
	if err != nil {
		return nil, errors.New("not a recovery key (kelso-recovery-v1-…)")
	}
	return ecdh.X25519().NewPrivateKey(b)
}

type keyringExport struct {
	V       int    `json:"v"`
	Gateway string `json:"gateway"` // the identity fingerprint, for the operator
	Sealed  []byte `json:"sealed"`  // HPKE to the recovery key: the keyring file
}

// cmdKeys runs `keys export --to-recovery-key` and `keys restore`.
func cmdKeys(ctx context.Context, sub string, args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("keys "+sub, flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	switch sub {
	case "export":
		to := fs.Bool("to-recovery-key", false, "seal the keyring to the recovery key init created (required)")
		out := fs.String("out", "", "the file to write (0600, never overwritten)")
		if err := fs.Parse(args); err != nil {
			return err
		}
		st := state{dir: *dir}
		if !*to || *out == "" {
			return errors.New("keys export needs --to-recovery-key and --out FILE")
		}
		// The export is created as the caller (a path in root's 0700 home works, and the file is the caller's),
		// before the drop to the state's owner, which then writes it through the open descriptor. The file is made,
		// and removed when the export fails, in the directory the operator named, held open (os.Root): a removal
		// never follows a path swapped in since.
		root, err := os.OpenRoot(filepath.Dir(*out))
		if err != nil {
			return err
		}
		defer func() { _ = root.Close() }()
		name := filepath.Base(*out)
		f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if err := dropToOwner(*dir, stderr); err != nil {
			_ = f.Close()
			_ = root.Remove(name)
			return err
		}
		if err := exportKeyring(ctx, st, f, *out, stdout); err != nil {
			_ = f.Close()
			if root.Remove(name) != nil {
				return fmt.Errorf("%w (remove the incomplete %s)", err, *out)
			}
			return err
		}
		return nil
	case "restore":
		from := fs.String("from", "", "the export to restore")
		kmsKey := fs.String("kms-key", "", "seal the restored keyring at once: "+kmsKeyUsage)
		if err := fs.Parse(args); err != nil {
			return err
		}
		st := state{dir: *dir}
		if *from == "" {
			return errors.New("keys restore needs --from FILE; the recovery key comes from KELSO_RECOVERY_KEY_FILE or stdin")
		}
		// The export and the recovery key are read as the caller, then the keyring is written as the state's owner.
		// Any file the operator can read: a pipe too (--from /dev/stdin, as the compose recovery runs it). os.DirFS,
		// unlike os.Root (export), follows links out of the directory, as /dev/stdin is.
		b, err := iofs.ReadFile(os.DirFS(filepath.Dir(*from)), filepath.Base(*from))
		if err != nil {
			return err
		}
		key, err := recoveryKey(stdin)
		if err != nil {
			return err
		}
		if err := dropToOwner(*dir, stderr); err != nil {
			return err
		}
		unlock, err := st.lockKeyring(ctx, true, stderr)
		if err != nil {
			return err
		}
		defer unlock()
		return restoreKeyring(ctx, st, b, key, *kmsKey, stdout)
	}
	return fmt.Errorf("unknown command keys %q", sub)
}

func exportKeyring(ctx context.Context, st state, f *os.File, out string, stdout io.Writer) error {
	pub, _, ok, err := readRecoveryPub(st)
	if err != nil {
		return err
	}
	if !ok {
		return errNoRecoveryKey
	}
	kr, err := st.keyring(ctx, false, "")
	if err != nil {
		return err
	}
	// The keys themselves, not the file: a sealed one would open only with its KMS key, and the export is for when that is
	// lost too.
	raw, err := kr.Content()
	if err != nil {
		return err
	}
	defer clear(raw)
	cfg, _, err := st.loadConfig()
	if err != nil {
		return err
	}
	fp := ""
	if cfg.Origin != "" {
		if id, err := system.LoadIdentity(ctx, kr, st.chain(), cfg.Origin, nil); err == nil {
			fp = gatewayid.Fingerprint(id.GID())
		}
	}
	sealed, err := hpke.Seal(pub, exportWsp, exportBrk, exportCon, exportSlot, nil, raw)
	if err != nil {
		return fmt.Errorf("seal the keyring: %w", err)
	}
	b, err := json.Marshal(keyringExport{V: exportVersion, Gateway: fp, Sealed: sealed})
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "wrote the keyring sealed to the recovery key to %s; keep it apart from the database backup\n", out)
	// The export is good without the record, which only keys seal reads.
	keys, err := currentKeys(ctx, kr)
	if err == nil {
		err = st.saveRecoveryCopy(recoveryCopy{At: time.Now().UTC(), RecoveryKey: recoveryFingerprint(pub), Keys: keys})
	}
	if err != nil {
		fmt.Fprintf(stdout, "this gateway could not note that it was made (%v), so keys seal will say that there is none\n", err)
	}
	return nil
}

// recoveryKey is KELSO_RECOVERY_KEY, or the file KELSO_RECOVERY_KEY_FILE names, else stdin: the key alone or the web
// admin's download as it is. The file isn't read through secretEnv, whose files hold one line: the download has the
// key on its one line that isn't a # comment (parseRecoveryKey).
func recoveryKey(stdin io.Reader) (string, error) {
	v, path := os.Getenv("KELSO_RECOVERY_KEY"), os.Getenv("KELSO_RECOVERY_KEY_FILE")
	switch {
	case path != "" && v != "":
		return "", errors.New("set KELSO_RECOVERY_KEY or KELSO_RECOVERY_KEY_FILE, not both")
	case v != "":
		return v, nil
	case path != "":
		f, err := os.Open(path) // #nosec G304 G703 -- the operator names the key file
		if err != nil {
			return "", fmt.Errorf("KELSO_RECOVERY_KEY_FILE: %w", err)
		}
		defer func() { _ = f.Close() }()
		stdin = f
	}
	b, err := io.ReadAll(io.LimitReader(stdin, 8192))
	return string(b), err
}

// restoreKeyring opens export b (the file's contents) with the recovery key and writes the keyring into st, sealed by
// kmsKey unless that is "".
func restoreKeyring(ctx context.Context, st state, b []byte, key, kmsKey string, stdout io.Writer) error {
	by, err := st.sealerFor(kmsKey)
	if err != nil {
		return err
	}
	if _, err := os.Stat(st.path("keyring.json")); err == nil {
		return fmt.Errorf("%s exists; restore only into a state directory without a keyring", st.path("keyring.json"))
	}
	var x keyringExport
	if err := json.Unmarshal(b, &x); err != nil || x.V != exportVersion || len(x.Sealed) == 0 {
		return errors.New("not a keyring export")
	}
	sk, err := parseRecoveryKey(key)
	if err != nil {
		return err
	}
	raw, err := hpke.Open(sk, exportWsp, exportBrk, exportCon, exportSlot, nil, x.Sealed)
	if err != nil {
		return errors.New("the export doesn't open with this recovery key")
	}
	defer clear(raw)
	if err := localfile.CreateFrom(ctx, st.path("keyring.json"), raw, keyringRole, by); err != nil {
		return err
	}
	if _, err := st.keyring(ctx, false, ""); err != nil {
		_ = os.Remove(st.path("keyring.json"))
		return fmt.Errorf("the restored keyring doesn't open: %w", err)
	}
	if by != nil {
		fmt.Fprintf(stdout, "the keyring is sealed by %s.\n%s\n", kmsKey, sealProtects)
	}
	// The restored gateway keeps the recovery key that opened its export: its public half, from the private one.
	if err := writeRecoveryPub(st, sk.PublicKey().Bytes(), false); err != nil && !errors.Is(err, errRecoverySet) {
		return err
	}
	fmt.Fprintf(stdout, "restored the keyring of gateway %s into %s; recovery key %s\n", x.Gateway, st.dir, recoveryFingerprint(sk.PublicKey().Bytes()))
	return nil
}
