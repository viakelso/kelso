package main

import (
	"flag"
	"fmt"
	"log/slog"
	"math"
	"time"

	"viakelso.com/kelso/gateway/internal/reqbody"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/pkg/tunnelwire"
)

// requestLimits are serve's settings for what a request may cost the gateway (16 Operations, Request limits).
type requestLimits struct {
	requestMiB       uint64        // a body of an authenticated caller (reqbody.Limits.Max)
	publicKiB        uint64        // a body before its caller is authenticated (reqbody.Limits.Public)
	bodyTimeout      time.Duration // how long a body may take to arrive (reqbody.Limits.Timeout)
	pending          uint64        // bodies of unauthenticated callers arriving at once (reqbody.Limits.Pending)
	headerKiB        uint64        // request headers, taken from a client or sent to a service
	brokerRequestMiB uint64        // a request body sent to a broker (tunnelhub.Config.MaxRequest)
	devices          uint64        // open device sign-in requests of the workspace

	deviceRequests int
}

// maxRequestMiB bounds --max-request-mib: such a body is held in memory whole.
const maxRequestMiB = 1024

func (l *requestLimits) register(fs *flag.FlagSet) error {
	for _, v := range []struct {
		to        *uint64
		flag, env string
		def       uint64
		meaning   string
	}{
		{&l.requestMiB, "max-request-mib", "KELSO_MAX_REQUEST_MIB", reqbody.DefaultMax >> 20,
			"the largest request body the API and the MCP endpoint take from an authenticated caller, in MiB, 1 to 1024, " +
				"default 2 (a staged file has limits of its own)"},
		{&l.publicKiB, "max-public-request-kib", "KELSO_MAX_PUBLIC_REQUEST_KIB", reqbody.DefaultPublic >> 10,
			"the largest request body read before its caller is authenticated, in KiB, at least 1 and at most " +
				"--max-request-mib, default 64: sign-in, OAuth, a provider's events"},
		{&l.pending, "max-pending-requests", "KELSO_MAX_PENDING_REQUESTS", reqbody.DefaultPending,
			"how many request bodies of callers not yet authenticated may be arriving at once, at least 1, default 1024: " +
				"past it the oldest one of the busiest client network is cut"},
		{&l.headerKiB, "max-header-kib", "KELSO_MAX_HEADER_KIB", tunnelwire.DefaultMaxHeaders >> 10,
			"the largest request headers, in KiB, 4 to 1024, default 64: of a request to the gateway, and of a call's " +
				"request to a service (brokers are told it)"},
		{&l.brokerRequestMiB, "max-broker-request-mib", "KELSO_MAX_BROKER_REQUEST_MIB", tunnelwire.DefaultMaxRequest >> 20,
			"the largest request body a call sends to a service through a broker, in MiB, 1 to 64, default 10 (brokers " +
				"are told it; an uploaded file streams and has limits of its own)"},
		{&l.devices, "max-device-requests", "KELSO_MAX_DEVICE_REQUESTS", tokens.DefaultDeviceRequests,
			"how many device sign-ins (kelso login) may wait for a decision at once, at least 1, default 200: past it a " +
				"new one replaces the oldest of the busiest client network"},
	} {
		def, err := envUint(v.env, v.def)
		if err != nil {
			return err
		}
		fs.Uint64Var(v.to, v.flag, def, v.meaning+" ("+v.env+")")
	}
	tmo, err := envDuration("KELSO_REQUEST_BODY_TIMEOUT", reqbody.DefaultTimeout)
	if err != nil {
		return err
	}
	fs.DurationVar(&l.bodyTimeout, "request-body-timeout", tmo,
		"how long a request body may take to arrive, default 30s; a slower one is cut (a staged file has limits of its "+
			"own) (KELSO_REQUEST_BODY_TIMEOUT)")
	return nil
}

func (l *requestLimits) check() error {
	if l.requestMiB < 1 || l.requestMiB > maxRequestMiB {
		return fmt.Errorf("--max-request-mib %d: from 1 to %d", l.requestMiB, maxRequestMiB)
	}
	if l.publicKiB < 1 || l.publicKiB > l.requestMiB<<10 {
		return fmt.Errorf("--max-public-request-kib %d: from 1 to --max-request-mib (%d KiB)", l.publicKiB, l.requestMiB<<10)
	}
	if l.pending < 1 || l.pending > math.MaxInt32 {
		return fmt.Errorf("--max-pending-requests %d: at least 1", l.pending)
	}
	if l.devices < 1 || l.devices > math.MaxInt32 {
		return fmt.Errorf("--max-device-requests %d: at least 1", l.devices)
	}
	if l.bodyTimeout <= 0 {
		return fmt.Errorf("--request-body-timeout %s: more than 0", l.bodyTimeout)
	}
	if l.headerKiB > tunnelwire.MaxMaxHeaders>>10 || tunnelwire.CheckMaxHeaders(l.headerKiB<<10) != nil {
		return fmt.Errorf("--max-header-kib %d: from %d to %d", l.headerKiB, tunnelwire.MinMaxHeaders>>10, tunnelwire.MaxMaxHeaders>>10)
	}
	if l.brokerRequestMiB > tunnelwire.MaxMaxRequest>>20 || tunnelwire.CheckMaxRequest(l.brokerRequestMiB<<20) != nil {
		return fmt.Errorf("--max-broker-request-mib %d: from %d to %d", l.brokerRequestMiB, tunnelwire.MinMaxRequest>>20,
			tunnelwire.MaxMaxRequest>>20)
	}
	l.deviceRequests = int(l.devices)
	return nil
}

// bodies is the guard every HTTP surface shares.
func (l *requestLimits) bodies(log *slog.Logger) (*reqbody.Guard, error) {
	return reqbody.New(reqbody.Limits{Max: int64(l.requestMiB << 20), Public: int64(l.publicKiB << 10), //nolint:gosec // G115: checked
		Timeout: l.bodyTimeout, Pending: int(l.pending)}, log) //nolint:gosec // G115: checked
}
