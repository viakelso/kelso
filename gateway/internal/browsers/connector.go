package browsers

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/connectors/kit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/pkg/manifest"
)

// Caller makes the gateway's own calls at a provider. *pipeline.Pipeline implements it.
type Caller interface {
	Browser(ctx context.Context, c core.BrowserCall) (json.RawMessage, error)
}

// connected is a provider whose operations a connector has.
type connected struct {
	call Caller
	Promises
}

// Promises are what a service does by itself that kelso can rely on. The zero value is a service that promises nothing.
type Promises struct {
	Limit time.Duration // it ends every browser after this time at the latest
	Delay time.Duration // it begins no start later than this after it was sent
	Marks bool          // its list names the attempt that each browser was started for
}

// Connected returns the Provider for connections of a connector whose manifest says browsers.
func Connected(c Caller, p Promises) Provider { return connected{call: c, Promises: p} }

func (c connected) Longest() time.Duration { return c.Limit }

func (c connected) StartsWithin() time.Duration { return c.Delay }

func (c connected) KeepsMark() bool { return c.Marks }

// ask makes one call. Its error has the code alone: the rest of it can come from the provider's answer.
func (c connected) ask(ctx context.Context, role string, r Run, in kit.BrowserIn, out any) error {
	b, err := json.Marshal(in)
	if err != nil {
		return err
	}
	call := core.BrowserCall{Workspace: r.Workspace, Provider: r.Provider, Root: r.Root, Role: role, Input: b, Session: r.Session,
		Run: r.ID, Reason: r.Reason}
	if role == manifest.BrowserStart && !r.Sent.IsZero() {
		call.Until = r.Sent.Add(callTime)
	}
	answer, err := c.call.Browser(ctx, call)
	if len(answer) > 0 && json.Unmarshal(answer, out) != nil && err == nil {
		return kelso.New(problem.UpstreamError, "browser provider")
	}
	return err
}

func plain(err error) error {
	if err == nil {
		return nil
	}
	return kelso.New(kelso.CodeOf(err), "browser provider")
}

func (c connected) Account(ctx context.Context, wsp core.WorkspaceID, provider core.ConnectionID, by core.PrincipalID, profile string) (string, error) {
	var out kit.BrowserAccount
	err := plain(c.ask(ctx, manifest.BrowserAccount, Run{Workspace: wsp, Provider: provider, Root: by}, kit.BrowserIn{Profile: profile}, &out))
	if err == nil && out.Account == "" {
		err = kelso.New(problem.UpstreamError, "browser provider")
	}
	return out.Account, err
}

func (c connected) Start(ctx context.Context, r Run, s Start) (Browser, error) {
	var out kit.Browser
	err := c.ask(ctx, manifest.BrowserStart, r, kit.BrowserIn{Profile: s.Profile, Namespace: r.Namespace, Run: r.ID,
		LimitS: int64(s.Limit / time.Second)}, &out)
	return browserOf(out), startError(err)
}

// startError says what an error proves. Only a request that certainly never left, or a clear no of the provider, says that
// there is no browser.
func startError(err error) error {
	if err == nil {
		return nil
	}
	var ke *kelso.Error
	if !errors.As(err, &ke) {
		return plain(err)
	}
	if ke.ReachedService() == kelso.ReachedNo {
		switch ke.Code {
		case problem.Transient, problem.RateLimited, problem.BrokerUnavailable, problem.BrokerStoreUnavailable, problem.CheckUnavailable,
			problem.Internal:
			return ErrNotSent
		}
		return ErrRefused // by the gateway or the broker, which will say the same next time
	}
	var said *kit.Error
	if ke.Code == problem.UnknownOutcome || !errors.As(ke.Err, &said) {
		return plain(err)
	}
	switch said.Class {
	case kit.ErrRateLimited:
		return ErrNotSent
	case kit.ErrAuthInvalid, kit.ErrSourceForbidden, kit.ErrInvalidInput, kit.ErrNotFound:
		return ErrRefused
	}
	return plain(err) // a conflict too: something runs there, and it may be ours
}

func browserOf(b kit.Browser) Browser {
	return Browser{ID: b.Browser, Namespace: b.Namespace, Run: b.Run, Profile: b.Profile, Started: b.StartedAt}
}

func (c connected) Find(ctx context.Context, r Run) ([]Browser, error) {
	var out kit.BrowserList
	if err := c.ask(ctx, manifest.BrowserFind, r, kit.BrowserIn{Namespace: r.Namespace, Run: r.ID}, &out); err != nil {
		return nil, plain(err)
	}
	if !out.All {
		return nil, errors.New("browsers: the provider's list may be incomplete")
	}
	list := make([]Browser, len(out.Browsers))
	for i, b := range out.Browsers {
		list[i] = browserOf(b)
	}
	return list, nil
}

func (c connected) Status(ctx context.Context, r Run) (Status, error) {
	in, err := one(r)
	if err != nil {
		return StatusUnknown, err
	}
	if !r.Ended.IsZero() {
		in.EndedAt = r.Ended.UTC().Format(time.RFC3339Nano)
	}
	var out kit.BrowserStatus
	if err := c.ask(ctx, manifest.BrowserStatus, r, in, &out); err != nil {
		return StatusUnknown, plain(err)
	}
	switch out.Status {
	case kit.BrowserRuns:
		return StatusRuns, nil
	case kit.BrowserEnded:
		return StatusEnded, nil
	case kit.BrowserSaved:
		return StatusSaved, nil
	}
	return StatusUnknown, nil
}

func (c connected) End(ctx context.Context, r Run) error {
	in, err := one(r)
	if err != nil {
		return err
	}
	return plain(c.ask(ctx, manifest.BrowserEnd, r, in, new(kit.BrowserEnding)))
}

func (c connected) Address(ctx context.Context, r Run) (string, error) {
	in, err := one(r)
	if err != nil {
		return "", err
	}
	var out kit.BrowserAddress
	if err := c.ask(ctx, manifest.BrowserAddress, r, in, &out); err != nil {
		return "", plain(err)
	}
	if out.Address == "" {
		return "", kelso.New(problem.UpstreamError, "browser provider")
	}
	return out.Address, nil
}

// one names exactly one browser. Without an id a provider could take the request for all of them.
func one(r Run) (kit.BrowserIn, error) {
	if !externalRe.MatchString(r.External) {
		return kit.BrowserIn{}, errors.New("browsers: no provider's id for the browser")
	}
	return kit.BrowserIn{Browser: r.External}, nil
}
