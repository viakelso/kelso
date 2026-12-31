package watch

import (
	"context"
	"encoding/json"
	"errors"
	"net/url"
	"slices"

	"viakelso.com/kelso/broker/internal/verify"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/mailwire"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/pollspec"
	"viakelso.com/kelso/pkg/watchwire"
)

// doMail is one request of a mail poll (manifest.PollRequest.Verb; mailwire Mail polls): step 8 (a read verb of the
// kind's read op on the slot, the folder inside the connection's folder limit), steps 10 and 11 through the mail
// transport, step 12 (size, leak scan) on the page it answers. The page is a mailwire.PollPage; a token of another
// UIDVALIDITY answers mailwire.PollExpired.
func (p *pollRun) doMail(ctx context.Context, r pollspec.Request, slot string) (pollspec.Response, error) {
	if p.mail == nil || r.Op != "" || r.First || r.URL != "" || r.Method != "" || r.Path != "" || len(r.Body) > 0 {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	if slot == brokerlocal.SlotApp || !slices.Contains(p.rec.Slots, slot) || !p.m.Manifest.IsMail() {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	op, ok := p.m.Router.Op(p.spec.Op)
	if !ok || op.Kind != manifest.KindRead || r.Verb != mailwire.VerbChanges {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	if rt, ok := manifest.OpVerb(op, r.Verb); !ok || (rt.Slot != "" && rt.Slot != slot) || (rt.Slot == "" && slot != brokerlocal.SlotDefault) {
		return pollspec.Response{}, unsent(grant.RefusalRouteMismatch)
	}
	q, err := url.ParseQuery(r.Query)
	if err != nil {
		return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
	}
	args := mailwire.Args{Folder: q.Get(mailwire.PollFolder)}
	for k, vs := range q {
		if !mailwire.PollArg(k) || len(vs) != 1 {
			return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
		}
	}
	var want uint32
	if tok := q.Get(mailwire.PollSince); tok != "" {
		v, next, ok := mailwire.ParseToken(tok)
		if !ok {
			return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
		}
		args.UIDValidity, args.SinceUID, want = v, next, v
	}
	raw, err := mailwire.Encode(r.Verb, args)
	if err != nil {
		return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
	}
	limit, err := mailwire.ParseLimit(p.rec.Config[mailwire.ConfigFolders])
	if err != nil || !limit.Allows(args.Folder) {
		return pollspec.Response{}, unsent(grant.RefusalCeilingDenied)
	}
	if p.rh == nil {
		if p.rh, err = mailwire.RequestHash(r.Verb, raw, nil); err != nil {
			return pollspec.Response{}, unsent(grant.RefusalRequestMismatch)
		}
	}
	if p.lim != nil {
		release, err := p.lim.AcquirePoll(p.rec.ID, p.src, p.rec.Ceiling.Rate)
		if err != nil {
			return pollspec.Response{}, unsent(grant.RefusalRateLimited)
		}
		defer release()
	}
	g := p.g
	g.Act.Slot = slot
	ctx, cancel := context.WithTimeout(ctx, PollTimeout)
	defer cancel()
	resp, err := p.mail.Exec(ctx, verify.MailCall{Grant: g, Record: p.rec, Manifest: p.m, Slot: slot, Verb: r.Verb,
		Args: args, MaxResponseBytes: watchwire.MaxPageBytes})
	if resp != nil {
		defer func() {
			for _, s := range resp.Injected {
				clear(s)
			}
		}()
	}
	if err != nil {
		var oe *verify.OutboundError
		if errors.As(err, &oe) {
			return pollspec.Response{}, refused(oe.Code)
		}
		return pollspec.Response{}, refused(grant.RefusalUpstreamError)
	}
	res := resp.Result
	mb := res.Mailbox
	switch {
	case res.Status != mailwire.StatusOK || mb == nil || mb.UIDValidity == 0:
		// The folder is gone or the server refused: the source fails (like a 404), and the owner sees why.
		p.status = 404
		return pollspec.Response{Status: 404}, nil
	case res.Code == mailwire.CodeUIDValidity || (want != 0 && mb.UIDValidity != want):
		p.status = mailwire.PollExpired
		return pollspec.Response{Status: mailwire.PollExpired}, nil
	}
	page := mailwire.PollPage{Items: []mailwire.PollItem{}}
	next := max(mb.UIDNext, 1)
	if args.SinceUID != 0 {
		next = max(next, args.SinceUID)
	}
	for _, u := range res.UIDs {
		if u < args.SinceUID {
			continue
		}
		page.Items = append(page.Items, mailwire.PollItem{ID: mailwire.Ref(args.Folder, mb.UIDValidity, u),
			Folder: args.Folder, UIDValidity: mb.UIDValidity, UID: u})
		next = max(next, u+1)
	}
	page.Token = mailwire.Token(mb.UIDValidity, next)
	body, err := json.Marshal(page)
	if err != nil || len(body) > watchwire.MaxPageBytes {
		return pollspec.Response{}, refused(grant.RefusalResponseTooLarge)
	}
	_, body, n := p.scan.Scan(resp.Injected, nil, body)
	p.scrub += max(n, 0)
	p.status = 200
	return pollspec.Response{Status: 200, Body: body}, nil
}
