package managed

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"regexp"
	"slices"
	"strings"
	"time"

	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/hpke"
)

const (
	// connectInputTime is how long a person has for a sealed way: making a token takes longer than a sign-in. The broker counts
	// its own thirty minutes (37 Typed credentials), and the earlier end counts.
	connectInputTime = 30 * time.Minute
	// connectInputAsks is how often one session can make the broker look at what its person typed, beside the broker's five tries
	// with the service. It protects kelso's host from being used to find out which servers exist. A host could get a
	// setting for it.
	connectInputAsks = 40
	// connectSecretMax is the longest secret a browser may seal. It protects kelso's host from storing more for
	// a session, and a host could get a setting for it too.
	connectSecretMax = 4 << 10
)

// Codes of this page's own, beside the broker's.
const (
	inputServerInvalid = "server_invalid" // what was typed is no server's address
	inputEnded         = "entry_ended"    // the number was too old, or from before a restart of the broker
)

// connectInput is where a sealed way stands. It is never changed in place: change compares it with what it read.
type connectInput struct {
	Try            string            `json:"try,omitempty"`
	Config         map[string]string `json:"config,omitempty"`
	Fixed          bool              `json:"fixed,omitempty"` // the connection decides the server, or the service has only one
	Destination    []string          `json:"destination,omitempty"`
	Number         []byte            `json:"number,omitempty"`
	NumberDeadline time.Time         `json:"number_deadline,omitzero"`
	TriesLeft      uint32            `json:"tries_left,omitempty"`
	Unverified     bool              `json:"unverified,omitempty"`
	Sealed         []byte            `json:"sealed,omitempty"` // from the submission until the broker's answer
	Code           string            `json:"code,omitempty"`   // why the last try failed
	Class          string            `json:"class,omitempty"`
	Part           string            `json:"part,omitempty"`
	Asks           int               `json:"asks,omitempty"`
}

// ConnectForm is a sealed way for the browser that started it.
type ConnectForm struct {
	Way       SignInWay
	Config    map[string]string // what was typed before the secret
	Ready     bool              // the broker has admitted Config and waits for the secret
	Fixed     bool              // Config can't be changed
	Try       string
	Servers   []string // where the secret goes, as the broker says
	TriesLeft uint32
	Code      string // why the last try failed: the broker's fixed codes, server_invalid or entry_ended
	Class     string
	Part      string
	Provider  *MailProvider   // whose servers Config names, if the pool knows them
	Account   *StagingAccount // once the service has said whose secret it is, until the product has the account
	// Unverified: this account was connected before, and the service can't say whether it is the same one.
	Unverified bool
	ReadsOnly  bool // the pool's host lets this account only be read
}

// SealTarget is all that a browser needs to check the pool's broker and to seal one secret for it.
type SealTarget struct {
	Keys        SealKeys
	Workspace   core.WorkspaceID
	Broker      core.BrokerID
	Connection  core.ConnectionID
	Slot        string
	Number      []byte
	Destination []string
}

func connectTryID() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// connectForm is the form of a session whose way is sealed, nil for another.
func connectForm(r store.ConnectSession, p connectPrivate) *ConnectForm {
	b, err := connectBinding(r)
	if err != nil || p.Input == nil {
		return nil
	}
	way, ok := ConnectWay(r.Connector, b.Authorization)
	if !ok || !way.Sealed() {
		return nil
	}
	in := p.Input
	out := &ConnectForm{Way: way, Config: in.Config, Ready: len(in.Number) > 0, Fixed: in.Fixed, Try: in.Try, TriesLeft: in.TriesLeft, Code: in.Code,
		Class: in.Class, Part: in.Part, Unverified: in.Unverified}
	out.Servers, _ = brokerlocal.DestinationServers(in.Destination, b.Slot)
	if r.State == "awaiting_completion" {
		out.Account = p.Account
	}
	return out
}

var connectHostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

// connectTokenShape is how a GitLab token ends whose administrator chose another beginning than glpat-: a long part, perhaps two
// characters, and a checksum with digits. It can have the form of a name, but belongs into the other field, which seals it. No
// public name ends so: the last part of one has no digits, or begins with xn--.
var connectTokenShape = regexp.MustCompile(`[a-z0-9-]{20}(\.[a-z0-9]{2})?\.[a-z0-9]*[0-9][a-z0-9]*$`)

// connectHost is the server in what a person typed, who may have copied the address of a page there. Whether kelso may send
// anything to it is for the broker.
func connectHost(typed string) (string, bool) {
	s := strings.ToLower(strings.TrimSpace(typed))
	s, _ = strings.CutPrefix(s, "https://")
	s, _, _ = strings.Cut(s, "/")
	return s, len(s) <= 253 && connectHostName.MatchString(s) && !strings.HasPrefix(s, "glpat-") && !connectTokenShape.MatchString(s)
}

// inputEdit is edit for the browser of a sealed session that waits for its person. Any other state is left alone, and the page
// then says where the session stands.
func (s *ConnectSessions) inputEdit(ctx context.Context, wsp core.WorkspaceID, id, cookie string, fn func(*store.ConnectSession, *connectPrivate, *connectInput)) error {
	return s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		if r.State == "started" && r.Action == "" && p.Input != nil {
			fn(r, p, p.Input)
		}
		return nil
	})
}

// ask lets the broker look at the form's try once more.
func (s *ConnectSessions) ask(r *store.ConnectSession, in *connectInput) {
	if in.Asks++; in.Asks > connectInputAsks {
		connectEnd(r, "failed", "tries_exhausted", s.now())
		return
	}
	r.Action, r.RetryAt = "begin", s.now()
}

// Server takes what decides where the secret goes. It may be changed until a secret was accepted.
func (s *ConnectSessions) Server(ctx context.Context, wsp core.WorkspaceID, id, cookie string, typed map[string]string) error {
	var providers []MailProvider
	if _, ok := typed["login"]; ok {
		offers, err := s.cfg.Port.Offers(ctx, wsp)
		if err != nil {
			return err
		}
		providers = mailProviders(offers.List)
	}
	return s.inputEdit(ctx, wsp, id, cookie, func(r *store.ConnectSession, p *connectPrivate, in *connectInput) {
		form := connectForm(*r, *p)
		if in.Fixed || form == nil {
			return
		}
		config, code, part := typedConfig(r.Connector, form.Way.Form, typed, providers)
		if config != nil {
			in.Config = config
		}
		in.Try, in.Number, in.Destination, in.Code, in.Class, in.Part = "", nil, nil, code, "", part
		if code == "" {
			in.Try = connectTryID()
			s.ask(r, in)
		}
	})
}

// typedConfig is the connection's config in what was typed, or a code that says what is wrong with it. What isn't valid is never
// kept: it may be the secret, in the wrong field.
func typedConfig(connector string, form *SignInForm, typed map[string]string, providers []MailProvider) (config map[string]string, code, part string) {
	if connector == mailConnector {
		return mailConfig(typed, providers)
	}
	config = map[string]string{}
	for _, f := range form.Fields {
		v, ok := connectHost(typed[f.Key])
		if !ok {
			return nil, inputServerInvalid, ""
		}
		config[f.Key] = v
	}
	return config, "", ""
}

// Renew has the broker admit the try again just before the browser seals, so that the number is a fresh one also after a
// restart of the broker. It changes nothing for a try that isn't the session's any more.
func (s *ConnectSessions) Renew(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string) error {
	return s.inputEdit(ctx, wsp, id, cookie, func(r *store.ConnectSession, _ *connectPrivate, in *connectInput) {
		if in.Try != "" && in.Try == try && len(in.Number) > 0 {
			s.ask(r, in)
		}
	})
}

// Target is what the browser seals for; false when try isn't what the session waits for. While the broker hasn't answered Renew, it is
// check_unavailable: the same try can still go on. It changes nothing.
func (s *ConnectSessions) Target(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string) (out SealTarget, ok bool, err error) {
	err = s.edit(ctx, wsp, id, func(_ *store.Queries, r *store.ConnectSession, p *connectPrivate) error {
		if !connectMatches(r.CookieHash, cookie) {
			return connectLinkInvalid()
		}
		in := p.Input
		if r.State != "started" || in == nil || in.Try == "" || in.Try != try {
			return nil
		}
		if r.Action == "begin" {
			return core.CheckUnavailable(errors.New("managed: the pool's broker hasn't answered yet"))
		}
		b, e := connectBinding(*r)
		if e != nil || r.Action != "" || len(in.Number) == 0 || !s.now().Before(in.NumberDeadline) {
			return e
		}
		ok = true
		out = SealTarget{Workspace: wsp, Broker: b.Broker, Connection: b.Connection, Slot: b.Slot, Number: in.Number, Destination: in.Destination}
		return nil
	})
	if err != nil || !ok {
		return SealTarget{}, false, err
	}
	out.Keys, err = s.cfg.Port.SealKeys(ctx, wsp, out.Broker)
	return out, err == nil, err
}

// Submit takes the sealed secret of a try, once. It answers false when it took nothing, because the session waits for another
// try: the form was an old one.
func (s *ConnectSessions) Submit(ctx context.Context, wsp core.WorkspaceID, id, cookie, try string, sealed []byte) (taken bool, err error) {
	err = s.inputEdit(ctx, wsp, id, cookie, func(r *store.ConnectSession, _ *connectPrivate, in *connectInput) {
		if in.Try == "" || in.Try != try || len(in.Number) == 0 || len(sealed) <= hpke.Overhead || len(sealed) > connectSecretMax+hpke.Overhead {
			return
		}
		in.Sealed, in.Code, in.Class, in.Part = slices.Clone(sealed), "", "", ""
		r.Action, r.RetryAt, taken = "stage", s.now(), true
	})
	return taken, err
}

// connectServerFault says that a code is about the server and not the secret.
func connectServerFault(code string) bool {
	switch code {
	case "server_unreachable", "endpoint_unreachable", "certificate_invalid", "destination_not_admitted", "server_changed":
		return true
	}
	return false
}

// connectInputCode says whether the broker may answer a sealed try with code without ending the session.
func connectInputCode(status, code string) bool {
	switch code {
	case "token_rejected", "credentials_rejected", "password_rejected", "name_rejected", "access_denied", "scopes_insufficient", "probe_failed", "submission_lost", "server_unreachable", "certificate_invalid":
		return status == StagingRetry
	case "destination_not_admitted", "server_changed", "binding_mismatch":
		return true
	case inputEnded, "seal_mismatch", "input_invalid", "endpoint_unreachable", "access_ended", "staging_unsupported":
		return status == StagingRefused
	}
	return false
}

// InputRefused says whether a broker's refusal ends only the try of a sealed way, and its person or this page goes on from it.
// Any other refusal is like no answer: the order is repeated later.
func InputRefused(code string) bool { return connectInputCode(StagingRefused, code) }

// inputFailed takes a try's failure: the person corrects the server or the secret in the same session, unless neither would help.
func (s *ConnectSessions) inputFailed(a StagingAction, v StagingResult, r *store.ConnectSession, p *connectPrivate) {
	in := p.Input
	in.Sealed, in.Number, in.Code, in.Class, in.Part = nil, nil, v.Code, v.FailureClass, v.Part
	if v.Input != nil {
		in.TriesLeft = v.Input.TriesLeft
	}
	editable := !in.Fixed
	switch {
	case v.Code == "access_ended":
		connectEnd(r, "cancelled", "access_ended", s.now())
	case v.Code == "binding_mismatch" || v.Code == "staging_unsupported":
		connectEnd(r, "failed", "kelso_error", s.now())
	case v.Status == StagingRefused && a.Op == "staging.begin" && v.Code == "input_invalid" && editable:
		in.Code = inputServerInvalid
		in.Try, in.Destination, r.Action = "", nil, ""
	case connectServerFault(v.Code) && editable:
		in.Try, in.Destination, r.Action = "", nil, ""
	case v.Code == "destination_not_admitted" || v.Code == "server_changed":
		connectEnd(r, "failed", "setup_error", s.now())
	case v.Status == StagingRefused && a.Op == "staging.begin":
		// Nothing that the person can correct: a server that is fixed doesn't answer now.
		connectEnd(r, "failed", map[bool]string{true: "service_unavailable", false: "kelso_error"}[connectServerFault(v.Code)], s.now())
	default:
		if v.Status == StagingRetry { // the broker spent the try; what it refused, it didn't
			in.Try = connectTryID()
		}
		s.ask(r, in)
	}
}
