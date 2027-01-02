package outbound

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptrace"
	"reflect"
	"slices"
	"strings"
	"sync/atomic"
	"unicode"
	"unicode/utf8"

	"viakelso.com/kelso/broker/internal/leakscan"
	"viakelso.com/kelso/broker/internal/state"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/netguard"
)

// MaxProbeResponse bounds an identity probe's response body.
const MaxProbeResponse = 1 << 20

// MaxLabelRunes bounds an account label.
const MaxLabelRunes = 128

// ErrProbe is the only error a probe returns: which part failed is not reported, so a hostile service can't put
// content into it.
var ErrProbe = errors.New("outbound: identity probe failed")

// Probe runs a connector's identity probe with a new credential (06 Identity probe): a request inside the
// slot's fence, with the credential injected like any call, no redirects. A 2xx answer that satisfies the
// manifest's success predicate yields the account id (and a display label). The alternative probe is used when the
// credential's scopes lack every scope it names (Gmail send-only). Probes need no grant and are not subject to the
// ceiling's access level (Slack's probe is a POST). A probe with a body (a GraphQL viewer query) sends it as
// application/json.
func (o *Outbound) Probe(ctx context.Context, req state.ProbeRequest) (state.Account, error) {
	if req.Stream != nil {
		return state.Account{}, o.probeStream(ctx, req)
	}
	acct := req.Manifest.Account
	if acct == nil {
		return state.Account{}, ErrProbe
	}
	probe, ok, ids, label := acct.Probe, acct.OK, []string(acct.ID), acct.Label
	kind, context, admin := acct.Kind, acct.Context, acct.Admin
	if alt := acct.Alt; alt != nil && req.Credential.Scopes != nil && !slices.ContainsFunc(alt.WhenScopesLack, func(s string) bool {
		return slices.Contains(req.Credential.Scopes, s)
	}) {
		probe, ok, ids, label = alt.Probe, alt.OK, []string(alt.ID), alt.Label
		kind, context, admin = nil, "", nil // the main probe's pointers name its answer, not the alternative's
	}
	r, err := manifest.NewRouter(req.Manifest)
	if err != nil {
		return state.Account{}, ErrProbe
	}
	b, err := r.Bind(req.Record.Config)
	if err != nil {
		return state.Account{}, ErrProbe
	}
	t, err := b.ProbeURL(probe)
	if err != nil || !brokerlocal.InFence(req.Record.Fence[req.Slot], t) {
		return state.Account{}, ErrProbe
	}
	var rb io.Reader
	contentType := ""
	if len(probe.Body) > 0 {
		rb, contentType = bytes.NewReader(probe.Body), "application/json"
	}
	body, injected, err := o.probeSend(ctx, req, probe.Method, t, rb, contentType)
	defer clearAll(injected)
	if err != nil {
		return state.Account{}, err
	}
	if ok != nil && !predicate(body, ok) {
		return state.Account{}, ErrProbe
	}
	id, found := verify.AccountID(body, ids, acct.Lower)
	if !found || leaks(id, injected) {
		return state.Account{}, ErrProbe
	}
	out := state.Account{ID: id}
	if len(acct.StableID) > 0 {
		if stable, ok := verify.AccountID(body, acct.StableID, false); ok {
			if leaks(stable, injected) {
				return state.Account{}, ErrProbe
			}
			out.ID, out.Earlier = stable, id
		} else if req.Credential.Kind == store.KindOAuth2 {
			return state.Account{}, ErrProbe // a sign-in is a person's: the earlier id is no answer to who it is
		}
	}
	if acct.ActsAs != "" {
		if as, ok := verify.AccountID(body, []string{acct.ActsAs}, acct.Lower); ok && len(as) <= grant.MaxAccountID && !leaks(as, injected) {
			out.ActsAs = as
		}
	}
	if out.ActsAsFixed = acct.ActsAsFixed; out.ActsAsFixed && (out.ActsAs == "" || out.Earlier == "") {
		return state.Account{}, ErrProbe // what rules name must be known, and must not become the pin for want of a stable id
	}
	if out.ActsAsFixed && (strings.Contains(out.ID, "@") || !strings.Contains(out.Earlier, "@")) {
		return state.Account{}, ErrProbe // or an address could be taken for another account's stable id
	}
	if label != "" {
		if l := labelAt(body, label); !leaks(l, injected) {
			out.Label = l
		}
	}
	if context != "" {
		if c := labelAt(body, context); !leaks(c, injected) {
			out.Context = c
		}
	}
	switch {
	case kind.Fixed() != "":
		out.Kind = kind.Fixed() // every account of the connector is of this kind (Telegram's bots)
	case kind != nil:
		out.Kind = kindAt(body, kind.BotWhen)
	}
	if admin != nil {
		if doc, ok := decode(body); ok {
			out.Admin = admin.IsAdmin(func(ptr string) (any, bool) { return verify.Pointer(doc, ptr) })
		}
	}
	if req.StagedInput && req.Record.Connector == "gitlab" {
		out.TokenScopes, out.TokenExpiresAt, err = o.gitLabTokenFacts(ctx, req, b, out.ID)
		if err != nil {
			return state.Account{}, err
		}
	}
	return out, nil
}

// kindAt is the account's kind (06 Identity probe): a bot when the value at botWhen is true or a non-empty
// string (Slack's bot_id, Mattermost's is_bot), a person otherwise. Only an explicit signal makes a bot.
func kindAt(body []byte, botWhen string) string {
	doc, ok := decode(body)
	if !ok {
		return manifest.ActorPerson
	}
	v, ok := verify.Pointer(doc, botWhen)
	if !ok {
		return manifest.ActorPerson
	}
	switch v := v.(type) {
	case bool:
		if v {
			return manifest.ActorBot
		}
	case string:
		if v != "" {
			return manifest.ActorBot
		}
	}
	return manifest.ActorPerson
}

// probeStream checks an app-level token of a socket-mode stream's own slot (state.SocketSlot) with the stream's
// connect call, the one call such a token is for: a 2xx answer with a wss URL at connect.url_pointer, the answer
// the stream host would dial (an error answer, such as a revoked token or one of another type, carries none). The
// URL's query is a single-use ticket: it is never returned, logged or kept, and it lapses unused. The token names
// no account, so none is reported.
func (o *Outbound) probeStream(ctx context.Context, req state.ProbeRequest) error {
	st := req.Stream
	if st.Connect == nil || st.Connect.URLPointer == "" || st.Slot != req.Slot {
		return ErrProbe
	}
	r, err := manifest.NewRouter(req.Manifest)
	if err != nil {
		return ErrProbe
	}
	b, err := r.Bind(req.Record.Config)
	if err != nil {
		return ErrProbe
	}
	t, err := ConnectTarget(req.Record, b, *st, "")
	if err != nil || !brokerlocal.InFence(req.Record.Fence[req.Slot], t) {
		return ErrProbe
	}
	body, injected, err := o.probeSend(ctx, req, st.Connect.Method, t, nil, "application/x-www-form-urlencoded")
	defer clearAll(injected)
	if err != nil {
		return err
	}
	doc, ok := decode(body)
	if !ok {
		return ErrProbe
	}
	v, ok := verify.Pointer(doc, st.Connect.URLPointer)
	if u, isStr := v.(string); !ok || !isStr || !strings.HasPrefix(u, "wss://") {
		return ErrProbe
	}
	return nil
}

// probeSend sends a probe request to t with the new credential injected (no redirects; a Content-Type only when
// contentType isn't empty) and returns the 2xx answer's body and the secret values it injected, which the caller clears.
func (o *Outbound) probeSend(ctx context.Context, req state.ProbeRequest, method string, t netguard.Target, rb io.Reader,
	contentType string) ([]byte, [][]byte, error) {
	var checkErr error
	if server := o.tokenServer(req.Record.Connector, typedToken(req.Credential.Kind, req.Credential.Variant, req.Credential.Generation), t); server != nil {
		checkErr = server.Check(ctx)
	} else {
		checkErr = o.checkHost(ctx, t)
	}
	if checkErr != nil {
		if req.StagedInput {
			if o.tokenServer(req.Record.Connector, typedToken(req.Credential.Kind, req.Credential.Variant, req.Credential.Generation), t) != nil && state.Code(checkErr) != brokerlocal.CodeEndpointUnreachable {
				return nil, nil, &state.ProbeFailure{Code: "destination_not_admitted", Class: "configuration"}
			}
			return nil, nil, &state.ProbeFailure{Code: "server_unreachable", Class: "unavailable"}
		}
		return nil, nil, ErrProbe
	}
	if !slices.Contains(manifest.Methods, method) {
		return nil, nil, ErrProbe
	}
	hr, err := http.NewRequestWithContext(ctx, method, t.String(), rb)
	if err != nil {
		return nil, nil, ErrProbe
	}
	if contentType != "" {
		hr.Header.Set("Content-Type", contentType)
	}
	hr.Header.Set("Accept", "application/json")
	setFixed(hr.Header, req.Manifest.Headers)
	hr.Header.Set("User-Agent", o.c.userAgent())
	injected, err := attachVariant(hr, req.Manifest, req.Credential)
	if err != nil {
		return nil, injected, ErrProbe
	}
	client := &http.Client{Transport: o.tokenTransport(req.Record.Connector, typedToken(req.Credential.Kind, req.Credential.Variant, req.Credential.Generation), o.transport), CheckRedirect: func(*http.Request, []*http.Request) error {
		return netguard.ErrRedirect
	}}
	var sent atomic.Bool
	if req.StagedInput {
		hr = hr.WithContext(httptrace.WithClientTrace(hr.Context(), &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) { sent.Store(true) }}))
	}
	resp, err := client.Do(hr)
	if err != nil {
		if req.StagedInput {
			code := "server_unreachable"
			class := "unavailable"
			var cert *tls.CertificateVerificationError
			if errors.As(err, &cert) {
				code = "certificate_invalid"
				class = "configuration"
			}
			if state.Code(err) == "destination_not_admitted" {
				code, class = "destination_not_admitted", "configuration"
			}
			return nil, injected, &state.ProbeFailure{Code: code, Class: class, Sent: sent.Load()}
		}
		return nil, injected, ErrProbe
	}
	defer func() { _ = resp.Body.Close() }()
	if req.StagedInput && (resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden) {
		if req.Record.Connector == "mattermost" || req.Record.Connector == "gitlab" {
			code := "token_rejected"
			if resp.StatusCode == http.StatusForbidden {
				code = "access_denied"
			}
			return nil, injected, &state.ProbeFailure{Code: code, Class: "rejected", Sent: true}
		}
		return nil, injected, &state.ProbeFailure{Code: "credentials_rejected", Class: "rejected", Sent: true}
	}
	if req.StagedInput && req.Record.Connector == "telegram" && resp.StatusCode == http.StatusNotFound {
		// The token is part of the address, so one that was cut off is answered as an unknown address.
		return nil, injected, &state.ProbeFailure{Code: "credentials_rejected", Class: "rejected", Sent: true}
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, MaxProbeResponse+1))
	if req.StagedInput && (err != nil || resp.StatusCode >= 500) {
		return nil, injected, &state.ProbeFailure{Code: "probe_failed", Class: "unavailable", Sent: true}
	}
	if err != nil || len(body) > MaxProbeResponse || resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, injected, ErrProbe
	}
	return body, injected, nil
}

// ConnectTarget returns a stream's connect URL for a connection: the slot's exact fence entry that ends with the
// connect path, where there is one (a slot fenced to single URLs, as Slack's stream slot is: the connect call and
// the socket hosts), else the path relative to the slot's first prefix entry, as for a route.
func ConnectTarget(conn brokerlocal.ConnectionRecord, bound *manifest.Bound, st manifest.Stream, rawQuery string) (netguard.Target, error) {
	slot := st.Slot
	if slot == "" {
		slot = brokerlocal.SlotDefault
	}
	for _, e := range conn.Fence[slot] {
		if strings.HasSuffix(e.PathPrefix, "/") || !strings.HasSuffix(e.PathPrefix, st.Connect.Path) {
			continue
		}
		t := netguard.Target{Host: e.Host, Path: e.PathPrefix, RawQuery: rawQuery}
		if e.Port != nil {
			t.Port = *e.Port
		}
		return netguard.ParseURL(t.String())
	}
	return bound.URLAt(slot, "", st.Connect.Path, rawQuery)
}

// predicate checks the probe's success predicate: the value at the pointer equals the manifest's JSON value.
func predicate(body []byte, p *manifest.Predicate) bool {
	doc, ok := decode(body)
	if !ok {
		return false
	}
	got, ok := verify.Pointer(doc, p.Pointer)
	if !ok {
		return false
	}
	want, ok := decode(p.Equals)
	return ok && reflect.DeepEqual(got, want)
}

func decode(b []byte) (any, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil || dec.More() {
		return nil, false
	}
	return v, true
}

// labelAt returns the display label at a pointer: a string of printable characters, at most MaxLabelRunes runes,
// or "".
func labelAt(body []byte, pointer string) string {
	doc, ok := decode(body)
	if !ok {
		return ""
	}
	v, ok := verify.Pointer(doc, pointer)
	if !ok {
		return ""
	}
	s, ok := v.(string)
	if !ok || !utf8.ValidString(s) || utf8.RuneCountInString(s) > MaxLabelRunes {
		return ""
	}
	if strings.ContainsFunc(s, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return ""
	}
	return s
}

// leaks reports whether s holds any form of an injected secret.
func leaks(s string, secrets [][]byte) bool {
	for _, sec := range secrets {
		for _, f := range leakscan.Forms(sec) {
			if strings.Contains(s, string(f)) {
				return true
			}
		}
	}
	return false
}
