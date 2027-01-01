package mail

import (
	"context"
	"errors"
	"net"
	"slices"
	"strings"
	"sync/atomic"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// ServerAdmission is supplied by the pool host. Check also guards reuse of an already authenticated session.
type ServerAdmission interface {
	Check(context.Context) error
	DialContext(context.Context, string, string) (net.Conn, error)
}

type inputProbeKey struct{}
type inputProbe struct {
	sent      atomic.Bool
	staged    bool
	admission func() error
}

func stagedPassword(c store.Credential) bool {
	return c.Kind == store.KindToken && slices.ContainsFunc(c.Consents, func(one store.Consent) bool {
		return one.Consumer.Kind == store.ConsumerProduct && one.Generation != 0
	})
}

func admissionContext(ctx context.Context, c store.Credential) context.Context {
	if _, ok := ctx.Value(inputProbeKey{}).(*inputProbe); ok || !stagedPassword(c) {
		return ctx
	}
	return context.WithValue(ctx, inputProbeKey{}, &inputProbe{})
}

func (t *Transport) checkAdmission(ctx context.Context, ep endpoint) error {
	if t.c.Admission == nil {
		return errors.New("mail: server admission unavailable")
	}
	return t.c.Admission(ep.target()).Check(ctx)
}

func (t *Transport) probeInput(ctx context.Context, req state.ProbeRequest) (state.Account, error) {
	input := &inputProbe{staged: true}
	ctx = context.WithValue(ctx, inputProbeKey{}, input)
	login, ok := manifest.ConfigValue(req.Manifest, req.Record.Config, "login")
	if !ok || login == "" {
		return state.Account{}, &state.ProbeFailure{Code: "probe_failed", Class: "configuration"}
	}
	reading, err := endpointOf(&req.Manifest, req.Record, req.Slot, mailwire.VerbList)
	if err != nil {
		return state.Account{}, &state.ProbeFailure{Code: "probe_failed", Class: "configuration", Part: "reading"}
	}
	if err := t.probeInputAt(ctx, input, reading, "reading", func(ctx context.Context) error {
		c, err := t.openIMAP(ctx, reading, login, req.Credential)
		if err != nil {
			return err
		}
		defer func() { _ = c.Close() }()
		_ = c.Logout().Wait()
		return nil
	}); err != nil {
		return state.Account{}, err
	}
	if _, ok := manifest.MailEndpoint(req.Record, req.Slot, mailwire.VerbSubmit); ok {
		sending, err := endpointOf(&req.Manifest, req.Record, req.Slot, mailwire.VerbSubmit)
		if err != nil {
			return state.Account{}, &state.ProbeFailure{Code: "probe_failed", Class: "configuration", Part: "sending", Sent: input.sent.Load()}
		}
		if err := t.probeInputAt(ctx, input, sending, "sending", func(ctx context.Context) error {
			c, err := t.openSMTP(ctx, sending, login, req.Credential)
			if err != nil {
				return err
			}
			defer func() { _ = c.Close() }()
			_ = c.Quit()
			return nil
		}); err != nil {
			return state.Account{}, err
		}
	}
	return state.Account{ID: strings.ToLower(login) + "@" + strings.ToLower(reading.host), Label: login}, nil
}

func (t *Transport) probeInputAt(ctx context.Context, input *inputProbe, ep endpoint, part string, signIn func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(ctx, t.signInTimeout(ep))
	defer cancel()
	if err := t.checkAdmission(ctx, ep); err != nil {
		failure := &state.ProbeFailure{Code: "server_unreachable", Class: "unavailable", Part: part, Sent: input.sent.Load()}
		if state.Code(err) == "destination_not_admitted" {
			failure.Code, failure.Class = "destination_not_admitted", "configuration"
		}
		return failure
	}
	err := signIn(ctx)
	if err == nil {
		return nil
	}
	failure := &state.ProbeFailure{Code: "probe_failed", Class: "unavailable", Part: part, Sent: input.sent.Load()}
	if p, ok := errors.AsType[*state.ProbeFailure](err); ok {
		failure.Code, failure.Class = p.Code, p.Class
		return failure
	}
	if out, ok := errors.AsType[*verify.OutboundError](err); ok {
		switch out.Code {
		case grant.RefusalSSRFBlocked:
			failure.Code, failure.Class = "destination_not_admitted", "configuration"
		case RefusalAuthFailed:
			failure.Code, failure.Class = "credentials_rejected", "rejected"
		case RefusalTLSRequired, RefusalTLSPinMismatch:
			failure.Code, failure.Class = "certificate_invalid", "configuration"
		}
	}
	if ctx.Err() != nil {
		failure.Code, failure.Class = "server_unreachable", "unavailable"
	}
	return failure
}

// TLS and greetings carry no credential. Count a try only once authentication might have left.
func markInputSent(ctx context.Context) {
	if input, ok := ctx.Value(inputProbeKey{}).(*inputProbe); ok {
		input.sent.Store(true)
	}
}

func (t *Transport) admitAuth(ctx context.Context, ep endpoint) error {
	if _, ok := ctx.Value(inputProbeKey{}).(*inputProbe); !ok {
		return nil
	}
	if err := t.checkAdmission(ctx, ep); err != nil {
		return fail(grant.RefusalSSRFBlocked, false, "server admission refused")
	}
	input := ctx.Value(inputProbeKey{}).(*inputProbe)
	return checkConnectionAdmission(input.admission)
}

func checkConnectionAdmission(check func() error) error {
	if check == nil {
		return fail(grant.RefusalSSRFBlocked, false, "server admission unavailable")
	}
	if err := check(); err != nil {
		return fail(grant.RefusalSSRFBlocked, false, "server admission refused")
	}
	return nil
}
