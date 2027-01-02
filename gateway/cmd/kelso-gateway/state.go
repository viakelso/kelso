package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/pkg/keywrap/awskms"
	"viakelso.com/kelso/pkg/keywrap/localfile"
)

// state is the gateway's state directory (mode 0700):
//
//	keyring.json        the local keyring (localfile KeyWrapper), with the identity key under wsp_deployment; sealed by a
//	                    KMS key if the operator chose one
//	identity-chain.json the identity rotation statements
//	tls-keys.json       the TLS keys `tls bind` recorded
//	gateway.json        the workspace and origin `init` bootstrapped
//	keyring-exported.json when the last keyring export was made, and of which keys
//	root-rewrapped.json when keys rotate-root last saw every stored key under the current root version
//	audit-pins/         the audit log's pins (audit.FilePins)
type state struct {
	dir string
	// kms changes how a sealed keyring's key service is asked; its zero value is a host command's.
	kms awskms.Options
}

func (s state) path(name string) string     { return filepath.Join(s.dir, name) }
func (s state) chain() system.FileChain     { return system.FileChain{Path: s.path("identity-chain.json")} }
func (s state) boundKeys() system.BoundKeys { return system.BoundKeys{Path: s.path("tls-keys.json")} }

// keyring opens the keyring, sealed or not; create makes the directory and an empty one first when there is none, sealed
// by kmsKey unless that is "".
func (s state) keyring(ctx context.Context, create bool, kmsKey string) (*localfile.Keyring, error) {
	p := s.path("keyring.json")
	if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		if !create {
			return nil, fmt.Errorf("no keyring in %s: run kelso-gateway init", s.dir)
		}
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return nil, err
		}
		by, err := s.sealerFor(kmsKey)
		if err != nil {
			return nil, err
		}
		if err := localfile.CreateFrom(ctx, p, nil, keyringRole, by); err != nil {
			return nil, err
		}
	}
	return localfile.Open(ctx, p, keyringRole, s.sealer)
}

// lockedKeyring is keyring for the commands that change it outside the service (identity rotate, keys rotate-root, keys
// prune-root, keys seal): it takes the keyring's writer lock (localfile.Lock) before reading the file, so two of them never each write a copy without the other's change. unlock releases it; the process exiting
// does too.
func (s state) lockedKeyring(ctx context.Context, stderr io.Writer) (kr *localfile.Keyring, unlock func(), err error) {
	if unlock, err = s.lockKeyring(ctx, false, stderr); err != nil {
		return nil, nil, err
	}
	if kr, err = s.keyring(ctx, false, ""); err != nil {
		unlock()
		return nil, nil, err
	}
	return kr, unlock, nil
}

// lockKeyring takes the keyring's writer lock, saying on stderr when it waits for another command. Without create,
// a state directory with no keyring gets keyring's error, and no lock file.
func (s state) lockKeyring(ctx context.Context, create bool, stderr io.Writer) (func(), error) {
	p := s.path("keyring.json")
	if create {
		if err := os.MkdirAll(s.dir, 0o700); err != nil {
			return nil, err
		}
	} else if _, err := os.Stat(p); errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no keyring in %s: run kelso-gateway init", s.dir)
	}
	return localfile.Lock(ctx, p, func() {
		fmt.Fprintln(stderr, "waiting for another command that changes the keyring (init, identity rotate, keys rotate-root or prune-root) to finish")
	})
}

// config is what init bootstrapped.
type config struct {
	Workspace core.WorkspaceID `json:"workspace"`
	Owner     core.UserID      `json:"owner"`
	Origin    string           `json:"origin"`
}

func (s state) loadConfig() (config, bool, error) {
	b, err := os.ReadFile(s.path("gateway.json"))
	if errors.Is(err, os.ErrNotExist) {
		return config{}, false, nil
	}
	if err != nil {
		return config{}, false, err
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil || c.Workspace == "" || c.Origin == "" {
		return config{}, false, fmt.Errorf("%s is malformed", s.path("gateway.json"))
	}
	return c, true, nil
}

func (s state) saveConfig(c config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path(".gateway.json.tmp")
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path("gateway.json"))
}
