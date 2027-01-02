package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/pkg/gatewayid"
)

type stringList []string

func (l *stringList) String() string     { return strings.Join(*l, ",") }
func (l *stringList) Set(v string) error { *l = append(*l, v); return nil }

// cmdTLSBind records the SPKI hashes of the given certificates (a terminating proxy's current and next) for the
// serving gateway, which signs a new binding for them within a minute.
func cmdTLSBind(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("tls bind", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	var certs stringList
	fs.Var(&certs, "cert", "PEM certificate file the TLS in front of the gateway presents (repeat for the next key)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if len(certs) == 0 || len(certs) > gatewayid.MaxSPKI {
		return fmt.Errorf("give 1 to %d --cert files", gatewayid.MaxSPKI)
	}
	// The certificates are read as the caller (root reads certbot's 0700 live/), then the state is written as its
	// owner.
	var spki [][]byte
	for _, c := range certs {
		h, err := system.CertFileSPKI(c)
		if err != nil {
			return err
		}
		spki = append(spki, h)
	}
	if err := dropToOwner(*dir, stderr); err != nil {
		return err
	}
	if err := (state{dir: *dir}).boundKeys().Save(spki); err != nil {
		return err
	}
	fmt.Fprintf(stdout, "recorded %d TLS key(s); the gateway re-signs its binding within a minute\n", len(spki))
	return nil
}

// cmdIdentityRotate rotates the identity key. Brokers and CLIs follow the chain; only an operator runs it.
func cmdIdentityRotate(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("identity rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	yes := fs.Bool("yes", false, "confirm: the old key is not compromised (otherwise re-pin every broker and CLI by hand)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if !*yes {
		return errors.New("identity rotate needs --yes: brokers and CLIs accept the new key only through the chain the old key signs")
	}
	st := state{dir: *dir}
	kr, unlock, err := st.lockedKeyring(ctx, stderr)
	if err != nil {
		return err
	}
	defer unlock()
	pub, err := system.RotateIdentity(ctx, kr, st.chain(), time.Now())
	if err != nil {
		return err
	}
	fmt.Fprintln(stdout, "new gateway identity", gatewayid.Fingerprint(gatewayid.GID(pub)), "- restart the gateway to serve it")
	fmt.Fprintln(stdout, "make a new keyring export now (keys export --to-recovery-key): older exports would bring back the old identity")
	return nil
}
