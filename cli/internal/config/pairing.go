package config

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"time"

	kelso "viakelso.com/kelso/sdk/go"
)

const pairingFile = "agent-pairing.json"

// PendingPairing keeps the key-bound device code private while the browser is away. It is not a login.
type PendingPairing struct {
	Gateway       string                    `json:"gateway"`
	Name          string                    `json:"name"`
	Connection    string                    `json:"connection,omitempty"`
	Machine       string                    `json:"machine"`
	JKT           string                    `json:"jkt"`
	ExpiresAt     time.Time                 `json:"expires_at"`
	Authorization kelso.DeviceAuthorization `json:"authorization"`
}

func (s Store) LoadPairing() (*PendingPairing, error) {
	raw, err := s.read(pairingFile)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var p PendingPairing
	if json.Unmarshal(raw, &p) != nil || p.Gateway == "" || p.JKT == "" || p.Name == "" || p.Authorization.DeviceCode == "" || !p.Authorization.AgentPairing {
		return nil, errors.New("config: invalid pending agent pairing")
	}
	return &p, nil
}

func (s Store) SavePairing(p *PendingPairing) error {
	raw, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return s.write(pairingFile, raw)
}

func (s Store) RemovePairing() error {
	if err := s.checkDir(); err != nil {
		return err
	}
	err := os.Remove(s.path(pairingFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
