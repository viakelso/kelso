package stack

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

// PoolHost is a real broker pool in the stack, with the same fake-service destinations as its ordinary broker.
// Commands use the host's local socket; no management or testing route is added to the gateway.
type PoolHost struct{ *BrokerHost }

// GatewayCommand runs a host command with the stack's installation and returns its stdout. Callers must not log it:
// a command that creates a join token returns a secret.
func (s *Stack) GatewayCommand(ctx context.Context, args ...string) (string, error) {
	r := Run(ctx, s.gwEnv, "", s.cfg.Bins.Gateway, args...)
	if r.Err != nil {
		return "", fmt.Errorf("gateway host command: %w\n%s", r.Err, Tail(r.Stderr, 2000))
	}
	return r.Stdout, nil
}

// StartRun starts the pool again with its existing stores and registration.
func (h *PoolHost) StartRun() error {
	p, err := h.a.Start("kelso-broker pool run", h.Env(), h.Bin, "pool", "run")
	if err == nil {
		h.Run = p
	}
	return err
}

// JoinPool pairs and approves a new pool through the two hosts' commands. The pool initially admits no workspace;
// its host must allow each managing app before the gateway can enrol that app's stores.
func (s *Stack) JoinPool(ctx context.Context) (*PoolHost, error) {
	out, err := s.GatewayCommand(ctx, "admin", "broker-pools", "token")
	if err != nil {
		return nil, err
	}
	command := regexp.MustCompile(`(?m)kelso-broker pool setup ([^\r\n]+)`).FindStringSubmatch(out)
	if command == nil {
		return nil, errors.New("the gateway printed no pool setup command")
	}
	h := &PoolHost{&BrokerHost{a: s.Admin, Dir: filepath.Join(s.cfg.Dir, "pool"), Bin: s.cfg.Bins.Broker, Services: s.Front.ServicesEnv()}}
	if err := os.MkdirAll(h.Dir, 0o700); err != nil {
		return nil, err
	}
	args := append([]string{"pool", "setup"}, strings.Fields(command[1])...)
	setup, err := s.start("kelso-broker pool setup", h.Env(), h.Bin, args...)
	if err != nil {
		return nil, err
	}
	// Always stop a failed setup too: it may still be waiting for approval.
	joined := false
	defer func() {
		if !joined {
			setup.Stop(5 * time.Second)
		}
	}()
	if h.ID, err = setup.WaitOutput(reBrokerID, 60*time.Second); err != nil {
		return nil, err
	}
	if h.SAS, err = setup.WaitOutput(reSAS, 30*time.Second); err != nil {
		return nil, err
	}
	if _, err := s.GatewayCommand(ctx, "admin", "broker-pools", "approve", "--pool", h.ID, "--sas", h.SAS); err != nil {
		return nil, err
	}
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-setup.Done:
		if setup.Err != nil {
			return nil, fmt.Errorf("pool setup: %w", setup.Err)
		}
	}
	joined = true
	if err := h.StartRun(); err != nil {
		return nil, err
	}
	return h, h.up(ctx)
}

// up waits until the pool answers its host.
func (h *PoolHost) up(ctx context.Context) error {
	return WaitFor("the pool to start", 30*time.Second, func() (bool, error) {
		select {
		case <-h.Run.Done:
			return false, fmt.Errorf("pool exited: %w", h.Run.Err)
		default:
		}
		part, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		_, err := h.Cmd(part, "", "pool", "status")
		return err == nil, nil
	})
}

// RestoreManaged runs the offline owner command without giving the serving process the owner's login.
func (s *Stack) RestoreManaged(ctx context.Context) error {
	env := append(append([]string{}, s.gwEnv...), "KELSO_MIGRATE_DATABASE_URL="+s.DB.OwnerDSN)
	r := Run(ctx, env, "", s.cfg.Bins.Gateway, "admin", "restored")
	if r.Err != nil {
		return fmt.Errorf("managed restore: %w\n%s", r.Err, Tail(r.Stderr, 2000))
	}
	return nil
}

// Store addresses the existing local command socket of this workspace's store.
func (h *PoolHost) Store(workspace string) *BrokerHost {
	return &BrokerHost{Dir: filepath.Join(h.Dir, "stores", workspace), Bin: h.Bin, Services: h.Services, a: h.a}
}
