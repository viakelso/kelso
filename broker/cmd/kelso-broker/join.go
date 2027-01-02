package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"time"

	"viakelso.com/kelso/broker/internal/mail"
	"viakelso.com/kelso/broker/internal/outbound"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/tunnel"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/keywrap"
	"viakelso.com/kelso/pkg/keywrap/localfile"
	"viakelso.com/kelso/pkg/netguard"
)

type joinArgs struct {
	Gateway         string
	Token           string
	GatewayIdentity string
	TrustBundleHash string
	BindingOnly     bool
	CAFile          string
	AllowPrivate    []string
	Rejoin          bool
	Pool            bool // pool setup
	// RegisterOnly ends the join once the gateway holds this broker as waiting; a later join with the same arguments
	// resumes it. See registration for what it prints.
	RegisterOnly bool
	// AllowChanges raises the creation cap (allowChanges) once the broker has joined. Without it a join leaves the cap
	// as it is: the default, or what this host set before.
	AllowChanges bool
	// KMSKey seals the keyring that this join makes; "" for a plain one.
	KMSKey string
}

// registration is what join --register-only prints, as one line of JSON: the broker as the gateway knows it now.
type registration struct {
	Broker string `json:"broker"`
	SAS    string `json:"sas"`
	Status string `json:"status"` // "pending", or "joined" when it was approved already
}

// errRegistered ends a join --register-only whose broker waits for approval.
var errRegistered = errors.New("registered; waiting for approval")

// join enrols this host with a gateway (06 Registration). It prints the broker id and the short authentication
// string before it registers, so the operator can compare them with the admin page while the broker waits for
// approval. Nothing is written to broker.json until the gateway approved the broker and the trust bundle matched.
func join(ctx context.Context, dir string, in joinArgs, opts options, stdout io.Writer) error {
	reg := registration{Status: "joined"}
	if !in.RegisterOnly {
		return enrol(ctx, dir, in, opts, stdout, &reg)
	}
	switch err := enrol(ctx, dir, in, opts, io.Discard, &reg); {
	case errors.Is(err, errRegistered):
		reg.Status = "pending"
	case err != nil:
		return err
	}
	return json.NewEncoder(stdout).Encode(reg)
}

// enrol is join; it notes in reg the broker id and the short authentication string it registered with.
func enrol(ctx context.Context, dir string, in joinArgs, opts options, stdout io.Writer, reg *registration) error {
	if in.Gateway == "" || in.Token == "" || in.GatewayIdentity == "" || in.TrustBundleHash == "" {
		return errors.New("join needs --gateway, --token (or KELSO_JOIN_TOKEN or KELSO_JOIN_TOKEN_FILE), --gateway-identity and --trust-bundle-hash")
	}
	origin, err := gatewayid.CanonicalOrigin(in.Gateway)
	if err != nil {
		return fmt.Errorf("--gateway: %w", err)
	}
	tokenID, err := tunnel.JoinTokenID(in.Token)
	if err != nil {
		return err
	}
	gid, err := parseGID(in.GatewayIdentity)
	if err != nil {
		return fmt.Errorf("--gateway-identity: %w", err)
	}
	if _, err := parseHash(in.TrustBundleHash); err != nil {
		return fmt.Errorf("--trust-bundle-hash: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := checkDir(dir); err != nil {
		return err
	}
	if err := checkPoolFolder(dir, in.Pool); err != nil {
		return err
	}
	if c, err := dialControl(ctx, dir); err == nil {
		_ = c.Close()
		if in.Pool || in.Rejoin { // it would go on with the old registration, and keep the lock
			return fmt.Errorf("%w. Stop it, then run this command again: the join token is not used yet", errDaemonRunning)
		}
	}
	_, err = os.Stat(filepath.Join(dir, configFile))
	joined := err == nil || exists(filepath.Join(dir, registerFile))
	if _, err := os.Stat(filepath.Join(dir, storeFile)); err == nil {
		joined = true // a store sealed to this identity: it joined once, even if its config is gone
	}
	if _, err := os.Stat(filepath.Join(dir, configFile)); err == nil && !in.Rejoin {
		return fmt.Errorf("%s already holds a joined broker; pass --rejoin to enrol it again (keeps its identity and state)", dir)
	}
	if in.KMSKey != "" {
		if err := sealedFromTheStart(ctx, dir, in.KMSKey, stdout); err != nil {
			return err
		}
	}
	id, err := loadOrCreateIdentity(ctx, dir, opts)
	if err != nil {
		return err
	}
	cfg := &config{V: 1, Gateway: origin, GatewayIdentity: gatewayid.Fingerprint(gid),
		JoinGatewayIdentity: gatewayid.Fingerprint(gid), BindingOnly: in.BindingOnly,
		CAFile: in.CAFile, OutboundAllowPrivate: in.AllowPrivate, FilesCapPending: !joined && !in.Pool, Pool: in.Pool} // files.go
	roots, err := gatewayRoots(cfg, opts.gatewayRoots)
	if err != nil {
		return err
	}
	gw := &tunnel.Gateway{URL: origin, GID: gid, RootCAs: roots, BindingOnly: in.BindingOnly, Proxy: proxyFromEnv(), DialContext: gatewayDialer(origin)}
	attempt := func(id *tunnel.Identity, p pendingJoin) (*tunnel.Joined, error) {
		code, err := id.SAS(gid, p.TokenID)
		if err != nil {
			return nil, err
		}
		reg.Broker, reg.SAS = id.BrokerID(), code
		_, _ = fmt.Fprintf(stdout, "Broker:  %s\nSAS:     %s\nGateway: %s (%s)\n\n", id.BrokerID(), code, origin,
			gatewayid.Fingerprint(gid))
		if in.Pool {
			_, _ = fmt.Fprintf(stdout, "To approve this pool, run on the gateway's host:\nkelso-gateway admin broker-pools approve --pool %s --sas %s\n", id.BrokerID(), code)
		} else {
			_, _ = fmt.Fprintln(stdout, "To approve this broker, sign in to the admin, open Brokers and type the SAS above into the card of the\n"+
				"broker waiting from this host; the gateway checks it against this broker. The admin page never shows the SAS.")
		}
		hash, err := parseHash(p.TrustBundleHash)
		if err != nil {
			return nil, err
		}
		ctx, registered := context.WithCancelCause(ctx)
		defer registered(nil)
		j := &tunnel.Join{Gateway: gw, ID: id, Token: p.Token, TrustBundleHash: hash, Version: version, Pool: in.Pool,
			HostClaims: hostClaims(), Poll: opts.joinPoll, Pending: func() {
				who, what := "an admin", "broker"
				if in.Pool {
					who, what = "the gateway's operator", "pool"
				}
				_, _ = fmt.Fprintf(stdout, "Waiting for %s to approve this %s…\n", who, what)
				if in.RegisterOnly {
					registered(errRegistered)
				}
			}}
		res, err := j.Run(ctx)
		if err != nil && errors.Is(context.Cause(ctx), errRegistered) {
			return nil, errRegistered
		}
		if err == nil {
			cfg.JoinTokenID, cfg.TrustBundleHash = p.TokenID, p.TrustBundleHash
		}
		return res, err
	}
	fresh := pendingJoin{V: 1, Gateway: origin, GatewayIdentity: gatewayid.Fingerprint(gid), Token: in.Token,
		TokenID: tokenID, TrustBundleHash: in.TrustBundleHash, Pool: in.Pool}
	var res *tunnel.Joined
	// An earlier join of this identity that was interrupted while it waited for approval left its join token here:
	// the gateway bound that token to this identity, so the join resumes with it (and its SAS, the one the admin page
	// shows) instead of the new token, which the gateway would refuse for this identity.
	if prev, ok := loadPendingJoin(dir); ok && prev.Token != in.Token && prev.Gateway == origin &&
		prev.GatewayIdentity == fresh.GatewayIdentity {
		_, _ = fmt.Fprintf(stdout, "Resuming the join this host started earlier with join token %s.\n", prev.TokenID)
		res, err = attempt(id, prev)
		if err != nil && !tunnel.Refused(err) {
			return err
		}
		if err != nil {
			_, _ = fmt.Fprintf(stdout, "The gateway refused the earlier join (%v); joining with the new token.\n\n", err)
			if tunnel.Revoked(err) {
				if id, err = replaceIdentity(ctx, dir, joined, in.Pool, opts, stdout); err != nil {
					return err
				}
			}
		}
	}
	if res == nil {
		if err := savePendingJoin(dir, fresh); err != nil {
			return err
		}
		res, err = attempt(id, fresh)
		if err != nil && tunnel.Revoked(err) {
			if id, err = replaceIdentity(ctx, dir, joined, in.Pool, opts, stdout); err != nil {
				return err
			}
			res, err = attempt(id, fresh)
		}
		if err != nil && tunnel.Denied(err) && in.Pool {
			return fmt.Errorf("%w\nCheck that the join token is new and unused, and from the gateway this pool %s was paired with "+
				"(kelso-gateway admin broker-pools list). Don't revoke a pool that has stores: it stays revoked, and their accounts "+
				"would have to be connected again", err, id.BrokerID())
		}
		if err != nil && tunnel.Denied(err) {
			if joined { // an active broker joins again with any token, and revoking it would cost its accounts
				return fmt.Errorf("%w\nCheck that the join token is new and unused, and of the workspace this broker %s is in. "+
					"Don't revoke the broker: a revoked one stays revoked, and its accounts would have to be connected again",
					err, id.BrokerID())
			}
			// The gateway binds a join token to the first identity that uses it, and an identity that waits for its
			// approval to its token: an earlier join of this host that is still pending at the gateway under another
			// token (one deleted since) blocks this one. Revoking it lets the next join start fresh. The gateway
			// gives the same answer for an unknown, expired or used-up token, so both causes are named.
			return fmt.Errorf("%w\nCheck that the join token is new and unused. If it is, this host's broker %s may be "+
				"waiting for its approval at the gateway with another join token: revoke it in the admin (Brokers), then run "+
				"the join again with a new token", err, id.BrokerID())
		}
		if err != nil {
			return err
		}
	}
	cfg.BrokerID, cfg.Workspace, cfg.Group = res.BrokerID, res.Workspace, res.Group
	// The store's credentials are sealed for the group this broker first joined. An admin may have moved it since.
	if prev, err := loadConfig(dir); err == nil && prev.Workspace == cfg.Workspace && prev.Group != "" {
		cfg.Group = prev.Group
	}
	cfg.GatewayIdentity = gatewayid.Fingerprint(res.GID)
	save := func() error {
		if err := writeFileAtomic(filepath.Join(dir, certFile), res.Certificate, 0o600); err != nil {
			return err
		}
		return cfg.save(dir)
	}
	if in.Pool {
		cfg.Workspace, cfg.Group = "", "" // each store has its own
		if err := initPool(ctx, dir, id, opts, res.TrustBundle); err != nil {
			return err
		}
		if err := save(); err != nil {
			return err
		}
	} else if err := initBroker(ctx, dir, cfg, id, opts.log, res, in.AllowChanges, save); err != nil {
		return err
	} else {
		printJoinedApprovers(stdout, res)
	}
	_ = os.Remove(filepath.Join(dir, pendingJoinFile))
	if in.Pool {
		printPoolJoined(stdout)
		return nil
	}
	_, _ = fmt.Fprintf(stdout, "\nJoined workspace %s, group %s. Start the broker with: kelso-broker run\n", cfg.Workspace, cfg.Group)
	return nil
}

func initBroker(ctx context.Context, dir string, cfg *config, id *tunnel.Identity, log *slog.Logger, res *tunnel.Joined, changes bool,
	save func() error) error {
	if cfg.Group == "" {
		return errors.New("the gateway sent no broker group in the group configuration")
	}
	return initStore(ctx, dir, cfg, id, log, res.TrustBundle, res.Approvers, changes, save)
}

// pendingJoinFile holds the join token of a join that has not finished: the gateway binds a token to the first
// identity that registers with it and refuses that identity with any other token, so an interrupted join resumes
// with this one. It is removed once the broker joined.
const pendingJoinFile = "join-pending.json"

type pendingJoin struct {
	V               int    `json:"v"`
	Gateway         string `json:"gateway"`
	GatewayIdentity string `json:"gateway_identity"`
	Token           string `json:"token"`
	TokenID         string `json:"token_id"`
	TrustBundleHash string `json:"trust_bundle_hash"`
	Pool            bool   `json:"pool,omitempty"`
}

func loadPendingJoin(dir string) (pendingJoin, bool) {
	var p pendingJoin
	b, err := os.ReadFile(filepath.Join(dir, pendingJoinFile)) //nolint:gosec // G304: the broker's own state directory
	if err != nil || json.Unmarshal(b, &p) != nil || p.V != 1 {
		return pendingJoin{}, false
	}
	if id, err := tunnel.JoinTokenID(p.Token); err != nil || id != p.TokenID {
		return pendingJoin{}, false
	}
	return p, true
}

// pendingStatus is status for a broker that has not joined yet but started to: the join waits for an admin's
// approval, which needs the SAS, so it prints that and returns an error (the broker is not running), and scripts
// waiting for a broker keep waiting. It returns nil when there is no pending join or the broker has joined.
func pendingStatus(dir string, out io.Writer) error {
	if _, err := os.Stat(filepath.Join(dir, configFile)); err == nil {
		return nil
	}
	p, ok := loadPendingJoin(dir)
	if !ok {
		return nil
	}
	id, err := tunnel.LoadPublicIdentity(filepath.Join(dir, identityFile))
	if err != nil {
		return nil //nolint:nilerr // no identity: nothing pending that status can describe
	}
	gid, err := gatewayid.ParseFingerprint(p.GatewayIdentity)
	if err != nil {
		return nil //nolint:nilerr // a malformed pending join: the next join replaces it
	}
	code, err := id.SAS(gid, p.TokenID)
	if err != nil {
		return err
	}
	if p.Pool {
		_, _ = fmt.Fprintf(out, "Setup pending: to approve this pool, run on the gateway's host:\n"+
			"kelso-gateway admin broker-pools approve --pool %s --sas %s\n"+
			"Gateway:    %s (%s)\nJoin token: %s\n"+
			"If the setup command no longer runs, run kelso-broker pool setup again with the same flags: it resumes with that token.\n",
			id.BrokerID(), code, p.Gateway, p.GatewayIdentity, p.TokenID)
		return errors.New("not set up yet: the pool waits for its approval")
	}
	_, _ = fmt.Fprintf(out, "Join pending: to approve it, an admin opens Brokers in the admin and types the SAS below.\n"+
		"Broker:     %s\nGateway:    %s (%s)\nJoin token: %s\nSAS:        %s\n"+
		"If the join command no longer runs, run kelso-broker join again: it resumes with that token.\n",
		id.BrokerID(), p.Gateway, p.GatewayIdentity, p.TokenID, code)
	return errors.New("not joined yet: the join is pending")
}

func savePendingJoin(dir string, p pendingJoin) error {
	b, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return writeFileAtomic(filepath.Join(dir, pendingJoinFile), b, 0o600)
}

// replaceIdentity sets aside an identity the gateway revoked before it ever joined, so the join can start again with
// a new one; the admin then approves a new broker with a new SAS. A broker that has joined keeps its identity: an
// admin revoked it on purpose.
func replaceIdentity(ctx context.Context, dir string, joined, pool bool, opts options, stdout io.Writer) (*tunnel.Identity, error) {
	if joined && pool {
		return nil, tunnel.ErrPoolRevoked
	}
	if joined {
		return nil, tunnel.ErrRevoked
	}
	path := filepath.Join(dir, identityFile)
	// The revoked key is kept beside the state, not deleted: it is what the gateway's records of that broker name.
	kept := fmt.Sprintf("%s.revoked-%d", path, time.Now().Unix())
	if err := os.Rename(path, kept); err != nil {
		return nil, err
	}
	_, _ = fmt.Fprintf(stdout, "An admin revoked this broker before it joined; creating a new broker identity (the old key is kept as %s).\n", kept)
	_ = os.Remove(filepath.Join(dir, pendingJoinFile))
	return loadOrCreateIdentity(ctx, dir, opts)
}

// loadOrCreateIdentity makes an identity whose keys are wrapped where a key service seals the keyring.
func loadOrCreateIdentity(ctx context.Context, dir string, opts options) (*tunnel.Identity, error) {
	path, kp := filepath.Join(dir, identityFile), filepath.Join(dir, keyringFile)
	var kr, seal keywrap.KeyWrapper // nil interfaces: a join makes the plain keyring only when it is approved
	if exists(kp) {
		k, err := openKeyring(ctx, dir, opts)
		if err != nil {
			return nil, err
		}
		if kr = k; sealedRing(k) {
			seal = k
		}
	}
	id, err := tunnel.OpenIdentity(ctx, path, kr)
	if err == nil {
		return id, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if id, err = tunnel.NewIdentity(); err != nil {
		return nil, err
	}
	return id, id.Save(ctx, path, seal)
}

// initStore creates the keyring and the store, pins the trust bundle and, with changes, raises the creation cap. save
// writes cfg while the store is still locked.
func initStore(ctx context.Context, dir string, cfg *config, id *tunnel.Identity, log *slog.Logger, trustBundle []byte,
	approvers *brokerlocal.ApproverSet, changes bool, save func() error) error {
	kp := filepath.Join(dir, keyringFile)
	if _, err := os.Stat(kp); errors.Is(err, os.ErrNotExist) {
		if err := localfile.Create(kp); err != nil {
			return err
		}
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	}
	kr, err := openKeyring(ctx, dir, options{log: log})
	if err != nil {
		return err
	}
	st, err := openStore(ctx, dir, log, store.Options{KeyWrapper: kr, Workspace: cfg.Workspace, BrokerGroup: cfg.Group})
	if err != nil {
		return fmt.Errorf("store: %w", err)
	}
	defer func() { _ = st.Close() }()
	// What a join before this one left for the first Welcome is still to be done, unless the operator took it back while
	// this one waited for its approval: it counts as it is under the lock.
	if prev, err := loadConfig(dir); err == nil {
		cfg.FilesCapPending, cfg.AllowChangesCap = prev.FilesCapPending, prev.AllowChangesCap
	}
	out, err := outbound.New(outbound.Config{Dialer: &netguard.Dialer{}}, st)
	if err != nil {
		return err
	}
	ms, err := state.EmbeddedManifests()
	if err != nil {
		return err
	}
	mt, err := mail.New(mail.Config{Dialer: &netguard.Dialer{}, Credentials: st.Credential})
	if err != nil {
		return err
	}
	s, err := state.New(ctx, state.Config{Store: st, Manifests: ms, Workspace: cfg.Workspace, BrokerID: cfg.BrokerID,
		Sealing: id.Sealing, Prober: mail.Prober{Mail: mt, Next: out}, Signer: id.Signer()})
	if err != nil {
		return err
	}
	if err := tunnel.ResetKeyset(st); err != nil { // a re-join starts again from the new bundle's keyset
		return err
	}
	if err := s.PinTrustBundle(trustBundle); err != nil {
		return err
	}
	// The owners' passkeys, trusted at join like the trust bundle (26 Pinned approvers). A join without a valid set
	// clears the pins of an earlier join: they belonged to the gateway that join trusted.
	set := brokerlocal.ApproverSet{}
	if approvers != nil {
		set = *approvers
	}
	if _, err := s.PinApprovers(set); err != nil {
		return err
	}
	if !changes {
		return save()
	}
	// A cap with file fields can't be edited before the gateway's Welcome (state.LocalEditSettings): it waits whole.
	if _, err := s.LocalEditSettings(ctx, func(st *brokerlocal.BrokerSettings) bool {
		return !brokerlocal.HasFileFields(st.CreationCap) && allowChanges(st)
	}); err != nil {
		return fmt.Errorf("the creation cap: %w", err)
	}
	left, err := s.Settings()
	if err != nil {
		return err
	}
	if cfg.AllowChangesCap, err = settingsDigest(left); err != nil {
		return err
	}
	return save()
}

func settingsDigest(st brokerlocal.BrokerSettings) (string, error) {
	d, err := brokerlocal.SettingsDigest(st)
	return hex.EncodeToString(d.SHA256[:]), err
}

// allowChanges lets connections created over the tunnel from now on change things, send requests kelso doesn't
// recognise and use the services' own tools; uploads follow at the Welcome (writeJoinFilesCap). The cap's other fields
// stay as this host set them, and so do the connections that exist.
func allowChanges(st *brokerlocal.BrokerSettings) bool {
	return brokerlocal.AllowChanges(&st.CreationCap)
}

// printJoinedApprovers says which owner passkeys the join pinned.
func printJoinedApprovers(w io.Writer, res *tunnel.Joined) {
	switch {
	case res.ApproversInvalid:
		_, _ = fmt.Fprintln(w, "\nThe gateway sent owner passkeys that are not valid; none is pinned (earlier pins are removed). Connections to\n"+
			"self-hosted services are added on this host (kelso-broker connection add) until owner passkeys are pinned:\n"+
			"kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest>.")
	case res.Approvers == nil || len(res.Approvers.Approvers) == 0:
		_, _ = fmt.Fprintln(w, "\nNo owner passkey is pinned (earlier pins are removed): connections to self-hosted services are added on\n"+
			"this host (kelso-broker connection add), or from the admin once owner passkeys are pinned:\n"+
			"kelso-broker approvers show, then kelso-broker approvers pin --expect <its digest>.")
	default:
		_, _ = fmt.Fprintln(w, "\nPinned owner passkeys (when this broker asks an owner to confirm a connection, it accepts only these):")
		writeApprovers(w, *res.Approvers)
	}
}

// hostClaims are shown to the admin for display only.
func hostClaims() map[string]string {
	h, _ := os.Hostname()
	return map[string]string{"hostname": h, "os": goos()}
}
