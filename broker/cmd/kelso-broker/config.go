package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"viakelso.com/kelso/pkg/gatewayid"
)

// Files in the state directory (mode 0700). Secrets stay in the identity file (0600), the keyring (0600) and the
// encrypted store.
const (
	configFile   = "broker.json"
	identityFile = "identity.json"
	certFile     = "certificate.der"
	keyringFile  = "keyring"
	storeFile    = "state.db"
	socketFile   = "control.sock"
)

// config is broker.json: where the gateway is and what the broker pinned at join. It holds no secret.
type config struct {
	V int `json:"v"`
	// Gateway is the gateway origin.
	Gateway string `json:"gateway"`
	// GatewayIdentity is the pinned gateway identity (kelso-gw:…); it moves forward after a verified rotation and
	// is reset by `trust repin --gateway-identity`.
	GatewayIdentity string `json:"gateway_identity"`
	// Pool: the folder holds a broker pool (pool.go), and no workspace or group is its own.
	Pool bool `json:"pool,omitempty"`
	// ServiceEndingFor is a pool host's retention window: empty means seven days, "none" one short attempt, otherwise a Go duration.
	ServiceEndingFor string `json:"service_ending_for,omitempty"`
	// JoinGatewayIdentity is the gateway identity the broker joined under; the short authentication string covers
	// it and never changes.
	JoinGatewayIdentity string `json:"join_gateway_identity"`
	JoinTokenID         string `json:"join_token_id"`
	// BindingOnly skips CA validation of the gateway's certificate; the TLS binding alone authenticates it.
	BindingOnly bool `json:"binding_only,omitempty"`
	// CAFile is a PEM bundle of extra roots for the gateway certificate.
	CAFile string `json:"ca_file,omitempty"`
	// TrustBundleHash is the pinned trust bundle's hash (base64url).
	TrustBundleHash string `json:"trust_bundle_hash"`
	BrokerID        string `json:"broker_id"`
	Workspace       string `json:"workspace"`
	Group           string `json:"group"`
	// OutboundAllowPrivate names hosts that may resolve to private addresses (services on the broker's network).
	OutboundAllowPrivate []string `json:"outbound_allow_private,omitempty"`
	// FilesCapPending: this broker was first set up with file support and its creation cap doesn't have the join cap's
	// file fields yet; they are written at the first Welcome with file_protocol 1 (files.go).
	FilesCapPending bool `json:"files_cap_pending,omitempty"`
	// AllowChangesCap is the digest of the settings as join --allow-changes left them, until the first Welcome with
	// file_protocol 1 finishes raising the cap (files.go): uploads can't be written before. Settings that the operator
	// has changed since stay as they are.
	AllowChangesCap string `json:"allow_changes_cap,omitempty"`
	// OAuthCallback is the gateway's OAuth callback URL as its last Welcome named it (oauth_callback): the
	// redirect URI of OAuth sign-ins. Empty until a gateway names one; the tunnel origin's callback stands in.
	OAuthCallback string `json:"oauth_callback,omitempty"`
}

func (c *config) gid() ([]byte, error) { return parseGID(c.GatewayIdentity) }

// parseGID accepts a gateway identity as kelso-gw:<base32> or as base64url of the 32-byte hash.
func parseGID(s string) ([]byte, error) {
	if strings.HasPrefix(s, "kelso-gw:") {
		return gatewayid.ParseFingerprint(s)
	}
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("the gateway identity is neither kelso-gw:… nor a base64url SHA-256 hash")
	}
	return b, nil
}

// parseHash decodes a base64url SHA-256 hash (or hex).
func parseHash(s string) ([]byte, error) {
	b, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return nil, errors.New("expected a SHA-256 hash, base64url without padding (43 characters)")
	}
	return b, nil
}

func loadConfig(dir string) (*config, error) {
	b, err := os.ReadFile(filepath.Join(dir, configFile)) //nolint:gosec // G304: the operator's state directory
	if errors.Is(err, os.ErrNotExist) && exists(filepath.Join(dir, storeEnrolment)) {
		return nil, errPoolStore
	}
	if errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("no broker in %s: set KELSO_BROKER_HOME (an install's is in etc/broker/broker.env) or "+
			"pass --state-dir, or run kelso-broker join first", dir)
	}
	if err != nil {
		return nil, err
	}
	var c config
	if err := json.Unmarshal(b, &c); err != nil || c.V != 1 {
		return nil, fmt.Errorf("%s is malformed", filepath.Join(dir, configFile))
	}
	if _, err := c.gid(); err != nil {
		return nil, err
	}
	return &c, nil
}

// save writes broker.json atomically.
func (c *config) save(dir string) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(dir, configFile+".tmp")
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, filepath.Join(dir, configFile))
}

// stateDir returns the state directory: --state-dir, $KELSO_BROKER_HOME, or ~/.kelso-broker.
func stateDir(flag string) (string, error) {
	if flag != "" {
		return filepath.Abs(flag)
	}
	if d := os.Getenv("KELSO_BROKER_HOME"); d != "" {
		return filepath.Abs(d)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("no state directory: pass --state-dir or set KELSO_BROKER_HOME")
	}
	return filepath.Join(home, ".kelso-broker"), nil
}

// checkDir refuses a state directory others can read or write.
func checkDir(dir string) error {
	fi, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("%s is accessible by other users (mode %v); chmod 700 it", dir, fi.Mode().Perm())
	}
	return nil
}
