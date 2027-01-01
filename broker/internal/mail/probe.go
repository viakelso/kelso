package mail

import (
	"context"
	"errors"
	"strings"

	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
)

// Probe is the mail identity probe (ADR-0060 9): the new password signs in to the connection's IMAP server, and to
// its submission server when the fence has one; nothing else is sent. The account is lower(login)@imap_host: the
// login names the mailbox on that server, which is what the pin binds. Like every probe it doesn't say why a server
// refused the sign-in; a server it couldn't reach (no address, refused, no answer within the connect timeout, or
// no sign-in within the connection's sign_in_timeout or the request's deadline) is a *state.Unreachable naming the
// endpoint, so the owner learns it is the network, not the password. Each server gets its own sign_in_timeout (12 s by default), so with
// the defaults the probe ends inside the control socket's minute.
func (t *Transport) Probe(ctx context.Context, req state.ProbeRequest) (state.Account, error) {
	if req.StagedInput && (req.Credential.Kind != store.KindToken || req.Credential.Secret.Empty()) {
		return state.Account{}, &state.ProbeFailure{Code: "input_invalid", Class: "configuration"}
	}
	if req.StagedInput {
		return t.probeInput(ctx, req)
	}
	m := req.Manifest
	if req.Credential.Kind != store.KindToken || req.Credential.Secret.Empty() {
		return state.Account{}, errProbe
	}
	login, ok := manifest.ConfigValue(m, req.Record.Config, mailwire.ConfigLogin)
	if !ok || login == "" {
		return state.Account{}, errProbe
	}
	imapEP, err := endpointOf(&m, req.Record, req.Slot, mailwire.VerbList)
	if err != nil {
		return state.Account{}, errProbe
	}
	err = t.probeAt(ctx, imapEP, func(ctx context.Context) error {
		c, err := t.openIMAP(ctx, imapEP, login, req.Credential)
		if err != nil {
			return err
		}
		_ = c.Logout().Wait()
		_ = c.Close()
		return nil
	})
	if err != nil {
		return state.Account{}, err
	}
	if _, ok := manifest.MailEndpoint(req.Record, req.Slot, mailwire.VerbSubmit); ok {
		smtpEP, err := endpointOf(&m, req.Record, req.Slot, mailwire.VerbSubmit)
		if err != nil {
			return state.Account{}, errProbe
		}
		err = t.probeAt(ctx, smtpEP, func(ctx context.Context) error {
			sc, err := t.openSMTP(ctx, smtpEP, login, req.Credential)
			if err != nil {
				return err
			}
			_ = sc.Quit()
			_ = sc.Close()
			return nil
		})
		if err != nil {
			return state.Account{}, err
		}
	}
	return state.Account{ID: strings.ToLower(login) + "@" + strings.ToLower(imapEP.host), Label: login}, nil
}

// probeAt runs one server's sign-in within the connection's sign_in_timeout. Its error is a *state.Unreachable when the server
// couldn't be reached or didn't finish in time, else errProbe.
func (t *Transport) probeAt(ctx context.Context, ep endpoint, signIn func(context.Context) error) error {
	bound := t.signInTimeout(ep)
	pctx, cancel := context.WithTimeout(ctx, bound)
	defer cancel()
	err := signIn(pctx)
	if err == nil {
		return nil
	}
	if ctx.Err() == nil && pctx.Err() != nil {
		// The sign-in's own bound ended it, the connect included (a connect_timeout longer than sign_in_timeout).
		return &state.Unreachable{Target: ep.target(), Cause: "no sign-in answer in " + bound.String()}
	}
	if u, ok := errors.AsType[*state.Unreachable](err); ok {
		return u
	}
	if ctx.Err() != nil {
		// The request's deadline ended the sign-in first: the server hadn't answered, which says nothing about the
		// credential (account_probe_failed would read as a refused password).
		return &state.Unreachable{Target: ep.target(), Cause: "no sign-in answer before the request's deadline"}
	}
	return errProbe
}

// Prober runs the mail probe for mail manifests and next for every other one.
type Prober struct {
	Mail *Transport
	Next state.Prober
}

// Probe implements state.Prober.
func (p Prober) Probe(ctx context.Context, req state.ProbeRequest) (state.Account, error) {
	if req.Manifest.IsMail() && req.Stream == nil && req.Manifest.Account != nil && req.Manifest.Account.Probe.Mail {
		return p.Mail.Probe(ctx, req)
	}
	return p.Next.Probe(ctx, req)
}
