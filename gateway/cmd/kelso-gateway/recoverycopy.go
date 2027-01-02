package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"time"

	"viakelso.com/kelso/pkg/keywrap"
)

// recoveryCopy is the last keyring export (state file keyring-exported.json): when it was made, the recovery key that opens
// it, and the keys it has. keys seal reads it, since an export is the only way back when the KMS key is lost.
type recoveryCopy struct {
	At          time.Time `json:"at"`
	RecoveryKey string    `json:"recovery_key"` // its fingerprint
	Keys        []string  `json:"keys"`         // the identity and root key that were current
}

const recoveryCopyFile = "keyring-exported.json"

// currentKeys names the keys that an export must have to bring this gateway back.
func currentKeys(ctx context.Context, kr keywrap.KeyWrapper) ([]string, error) {
	var out []string
	for _, p := range []keywrap.Purpose{keywrap.PurposeGatewayIdentity, keywrap.PurposeRoot} {
		ref, err := kr.Current(ctx, keywrap.WorkspaceDeployment, p)
		if err != nil {
			return nil, err
		}
		out = append(out, fmt.Sprintf("%s/%s/%d", p, ref.KeyID, ref.Version))
	}
	return out, nil
}

func (s state) saveRecoveryCopy(c recoveryCopy) error {
	b, err := json.Marshal(c)
	if err != nil {
		return err
	}
	tmp := s.path("." + recoveryCopyFile + ".tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path(recoveryCopyFile))
}

func (s state) loadRecoveryCopy() (*recoveryCopy, error) {
	b, err := os.ReadFile(s.path(recoveryCopyFile))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var c recoveryCopy
	if json.Unmarshal(b, &c) != nil || c.At.IsZero() {
		return nil, fmt.Errorf("%s is malformed", s.path(recoveryCopyFile))
	}
	return &c, nil
}

// sayRecoveryCopy says what is left of this gateway if the KMS key is lost: whether an export has the keys in use (made), and
// otherwise how to make one.
func sayRecoveryCopy(ctx context.Context, st state, kr keywrap.KeyWrapper, w io.Writer) (made bool, err error) {
	c, err := st.loadRecoveryCopy()
	if err != nil {
		return false, err
	}
	keys, err := currentKeys(ctx, kr)
	if err != nil {
		return false, err
	}
	if c != nil && slices.Equal(c.Keys, keys) {
		fmt.Fprintf(w, "Recovery copy: made on %s. It opens with the recovery key %s, without the KMS key. Check that you still have both:\n"+
			"they are the only way back if the KMS key is lost.\n", c.At.UTC().Format("2006-01-02 15:04 MST"), c.RecoveryKey)
		return true, nil
	}
	if c == nil {
		fmt.Fprintln(w, "Recovery copy: THERE IS NONE that this gateway knows of.")
	} else {
		fmt.Fprintf(w, "Recovery copy: the last one, of %s, DOESN'T HAVE THE KEYS IN USE: they were changed since.\n", c.At.UTC().Format("2006-01-02 15:04 MST"))
	}
	fmt.Fprintln(w, "If the KMS key is lost without one, this gateway's keys are gone, and with them every secret in its database.\n"+
		"An export needs the KMS key too once the keyring is sealed, so make one before that key is lost, and keep it elsewhere:")
	if _, _, ok, err := readRecoveryPub(st); err != nil {
		return false, err
	} else if !ok {
		fmt.Fprintln(w, "  first set a recovery key: in the web admin (Account, Recovery key), or kelso-gateway recovery-key new")
	}
	fmt.Fprintln(w, "  kelso-gateway keys export --to-recovery-key --out FILE")
	return false, nil
}
