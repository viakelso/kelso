package main

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strconv"
	"text/tabwriter"
	"time"

	"viakelso.com/kelso/gateway/internal/brokerpools"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/system"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/termout"
)

// kelso-gateway admin broker-pools: the pools that hold the stores of many workspaces (37 Broker pool). No workspace's admin has a
// say over the others, so only the host pairs one.

const brokerPoolsUsage = `usage: kelso-gateway admin broker-pools <command> [flags]

A broker pool is one process that holds the credentials of many workspaces. Each workspace of a managing app gets its store in
the approved pool whose join token is the oldest, once the pool's host allows the app (kelso-broker pool managing-app allow).

  token       print a single-use join token and the command for the pool's host (--ttl, at most 1h; --tunnel-origin)
  list        list the pools
  approve     let in a pool that waits, with the SAS its host shows (--pool ID --sas SAS)
  revoke      end a pool for good, with the tunnels of all its stores (--pool ID --yes), or take back a token that
              no pool has used (--pool join_… --yes, as list shows it)
  stores      list the stores that a pool still has to make or remove, and those that it says it doesn't have
  settle      take a workspace's present store, and waiting former stores during deletion, for gone (--workspace ID --yes). For a store being
              removed that its pool doesn't have, or whose pool is revoked; a former store requires a revoked pool.
              Its credentials may still be in a backup of the pool, or in another copy of its files`

// cmdBrokerPools opens the host and runs a broker-pools subcommand.
func cmdBrokerPools(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		fmt.Fprintln(stderr, brokerPoolsUsage)
		if len(args) == 0 {
			return errors.New("admin broker-pools: a command is required")
		}
		return nil
	}
	fs := flag.NewFlagSet("admin broker-pools "+args[0], flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("state-dir", env("KELSO_STATE_DIR", defaultStateDir), "state directory")
	var pool *string
	var orToken bool // --pool may be the id of a join token
	parse := func() error {
		if err := fs.Parse(args[1:]); err != nil {
			return err
		}
		if fs.NArg() > 0 {
			return fmt.Errorf("unexpected argument %q", fs.Arg(0))
		}
		if pool != nil && ids.Check(ids.PrefixBroker, *pool) != nil && (!orToken || ids.Check(ids.PrefixJoinToken, *pool) != nil) {
			return errors.New("--pool must be a pool's id (brk_…), as kelso-broker pool setup printed it on its host")
		}
		return nil
	}
	var do func(h *host, idn *store.Identity) error
	switch args[0] {
	case "token":
		tunnelOrigin := fs.String("tunnel-origin", env("KELSO_TUNNEL_ORIGIN", ""), "the origin brokers dial when the tunnel has its own listener (serve --tunnel-origin)")
		ttl := fs.Duration("ttl", tunnelhub.MaxJoinTokenTTL, "how long the token is valid (at most 1h)")
		if err := parse(); err != nil {
			return err
		}
		do = func(h *host, idn *store.Identity) error {
			gw, err := joinOrigin(h.cfg.Origin, *tunnelOrigin)
			if err != nil {
				return err
			}
			hub, err := tunnelhub.New(tunnelhub.Config{Tx: h.db.WithWorkspace, Locators: idn, Pools: brokerpools.New(idn), Data: h.km, Grant: h.km, GID: h.gid})
			if err != nil {
				return err
			}
			tok, err := hub.NewPoolToken(ctx, h.cfg.Workspace, *ttl)
			if err != nil {
				return err
			}
			p := termout.New(stdout)
			p.Section("Pair a broker pool")
			p.Fields("valid until", tok.ExpiresAt.UTC().Format("15:04 MST")+" (single use)")
			p.Line("")
			command := hostJoinToken{IssuedJoinToken: tok, Gateway: gw, GID: h.gid}.commandOf("pool setup")
			command, known := forCertificate(command, env("KELSO_TLS_CERT", ""), *tunnelOrigin, state{dir: *dir}.boundKeys(), nil)
			p.Copy("Run on the pool's host:", command)
			if !known {
				p.Line("If no public authority signed the certificate that the pool sees at %s, add --binding-only.", gw)
			}
			if compose, err := envBool("KELSO_COMPOSE"); err != nil {
				return err
			} else if compose {
				p.Line("If the pool runs beside this gateway with Docker Compose, begin it with ./kelso-pool setup in the install folder\n" +
					"(docs/setup/product.md makes that script).")
			}
			return p.Err()
		}
	case "list":
		if err := parse(); err != nil {
			return err
		}
		do = func(_ *host, idn *store.Identity) error {
			pools, err := brokerpools.New(idn).List(ctx)
			if err != nil {
				return err
			}
			return printPools(stdout, pools)
		}
	case "approve":
		pool = fs.String("pool", "", "the pool's id (brk_…)")
		code := fs.String("sas", "", "the SAS that the pool's host shows")
		if err := parse(); err != nil {
			return err
		}
		if *code == "" {
			return errors.New("--sas must be the SAS that kelso-broker pool setup shows on the pool's host")
		}
		do = func(_ *host, idn *store.Identity) error {
			if err := brokerpools.New(idn).Approve(ctx, core.BrokerID(*pool), *code, time.Now()); err != nil {
				return fmt.Errorf("pool %s isn't approved: %w", *pool, err)
			}
			_, err := fmt.Fprintf(stdout, "Approved broker pool %s.\n", *pool)
			return err
		}
	case "revoke":
		pool, orToken = fs.String("pool", "", "the pool's id (brk_…), or that of a token that no pool has used (join_…)"), true
		yes := fs.Bool("yes", false, "confirm: a revoked pool can't be let in again")
		if err := parse(); err != nil {
			return err
		}
		if !*yes {
			return errors.New("a revoked pool can't be let in again, and the tunnels of all its stores end; add --yes to go on")
		}
		do = func(_ *host, idn *store.Identity) error {
			if ids.Check(ids.PrefixJoinToken, *pool) == nil {
				if err := brokerpools.New(idn).Withdraw(ctx, *pool, time.Now()); err != nil {
					return err
				}
				_, err := fmt.Fprintf(stdout, "Took back join token %s. No pool can join with it.\n", *pool)
				return err
			}
			if err := brokerpools.New(idn).Revoke(ctx, core.BrokerID(*pool), time.Now()); err != nil {
				return err
			}
			_, err := fmt.Fprintf(stdout, "Revoked broker pool %s. A running gateway ends its connections within %s.\n", *pool, tunnelhub.DefaultRecheck)
			return err
		}
	case "stores":
		if err := parse(); err != nil {
			return err
		}
		do = func(_ *host, idn *store.Identity) error {
			waiting, err := brokerpools.New(idn).Waiting(ctx)
			if err != nil {
				return err
			}
			return printStores(stdout, waiting)
		}
	case "settle":
		wsp := fs.String("workspace", "", "the workspace's id (wsp_…), as stores shows it")
		yes := fs.Bool("yes", false, "confirm: nobody destroys what may be left of the stores")
		if err := parse(); err != nil {
			return err
		}
		if ids.Check(ids.PrefixWorkspace, *wsp) != nil {
			return errors.New("--workspace must be a workspace's id (wsp_…), as kelso-gateway admin broker-pools stores shows it")
		}
		if !*yes {
			return errors.New("kelso then takes the workspace's pending stores and their keys for gone, though no pool said so; look first whether another copy of their pools' files has them, and add --yes to go on")
		}
		do = func(_ *host, idn *store.Identity) error {
			if err := brokerpools.New(idn).Settle(ctx, core.WorkspaceID(*wsp), time.Now()); err != nil {
				return fmt.Errorf("the store of %s isn't settled: %w", *wsp, err)
			}
			_, err := fmt.Fprintf(stdout, "The pending stores of %s count as gone, on your word.\n", *wsp)
			return err
		}
	default:
		return fmt.Errorf("unknown command %q\n%s", args[0], brokerPoolsUsage)
	}

	h, err := openHost(ctx, *dir)
	if err != nil {
		return err
	}
	defer h.close()
	idn, err := identityFromEnv(ctx, h.db)
	if err != nil {
		return err
	}
	defer idn.Close()
	if err := do(h, idn); err != nil {
		return err
	}
	return deliverAudit(ctx, h, idn, stderr)
}

// forCertificate is the setup command with --binding-only where no authority of roots (nil: the system's) vouches for the gateway's
// certificate. known is false where the certificate that the pool sees isn't known here.
func forCertificate(command, file, tunnelOrigin string, bound system.BoundKeys, roots *x509.CertPool) (_ string, known bool) {
	private, known := ownCertificateOnly(file, bound, roots)
	if known = known && tunnelOrigin == ""; known && private {
		command += " --binding-only"
	}
	return command, known
}

// ownCertificateOnly reports whether no public authority vouches for the certificate in file. known is false when people and brokers may
// see another one: that of a proxy, or a file that serve got in another way.
func ownCertificateOnly(file string, bound system.BoundKeys, roots *x509.CertPool) (private, known bool) {
	if proxy, err := bound.Load(); err != nil || len(proxy) > 0 || file == "" {
		return false, false
	}
	rest, err := os.ReadFile(file) //nolint:gosec // G304: the operator names the gateway's certificate
	if err != nil {
		return false, false
	}
	var chain [][]byte
	for {
		var b *pem.Block
		if b, rest = pem.Decode(rest); b == nil {
			return !vouched(chain, roots), len(chain) > 0
		}
		if b.Type == "CERTIFICATE" {
			chain = append(chain, b.Bytes)
		}
	}
}

func printPools(w io.Writer, pools []brokerpools.Pool) error {
	if len(pools) == 0 {
		_, err := fmt.Fprintln(w, "No broker pools.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "POOL\tSTATUS\tVERSION\tFROM\tCREATED\tCONNECTED")
	for _, p := range pools {
		id, connected := p.JoinTokenID, "-"
		switch {
		case p.ID != nil:
			id = *p.ID
		case p.UsedAt != nil: // a pool that has a row of its own joined again with it
			continue
		}
		if p.ConnectedAt != nil {
			connected = p.ConnectedAt.UTC().Format(time.RFC3339)
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\n", id, p.Status, strconv.QuoteToGraphic(p.Version), dash(p.RegisteredFrom), p.CreatedAt.UTC().Format(time.RFC3339), connected)
	}
	return tw.Flush()
}

func printStores(w io.Writer, stores []brokerpools.Waiting) error {
	if len(stores) == 0 {
		_, err := fmt.Fprintln(w, "No store waits for its pool.")
		return err
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "WORKSPACE\tPOOL\tSTATE\tSINCE\tNOTE")
	for _, s := range stores {
		st, note := s.PoolStore, "-"
		switch {
		case st.State == brokerpools.StoreRemoving && s.PoolStatus == brokerpools.Revoked:
			note = "the pool is revoked (settle)"
		case st.MissingAt != nil:
			note = "the pool doesn't have it, said at " + st.MissingAt.UTC().Format(time.RFC3339) + " (settle)"
		}
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", st.WorkspaceID, st.PoolID, st.State, st.ChangedAt.UTC().Format(time.RFC3339), note)
	}
	return tw.Flush()
}

func dash(s string) string {
	if s == "" {
		return "-"
	}
	return s
}
