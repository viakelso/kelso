package routing

import (
	"context"
	"errors"
	"slices"
	"strconv"
	"strings"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/view"
	"viakelso.com/kelso/pkg/manifest"
)

// ChosenBy says which rule of 24 Choosing the account for a call picked a call's account.
type ChosenBy string

// The rules, as CallAccount.chosen_by reports them.
const (
	ChosenExplicit ChosenBy = "explicit" // rule 1: the request named the connection
	ChosenEnv      ChosenBy = "env"      // rule 2: the view's default, from KELSO_ACCOUNT_<SERVICE>
	ChosenFolder   ChosenBy = "folder"   // rule 3: the view's default, from the folder entry
	ChosenProfile  ChosenBy = "profile"  // rule 4: the view's default, from the profile
	ChosenOnly     ChosenBy = "only"     // rule 5: the only account the token can use for the op
)

// maxIdentity bounds an account's identity as a result or a choice shows it.
const maxIdentity = 200

// Identities returns the account at the service of each connection of a workspace (the broker's identity probe),
// by connection id; nil maps are fine.
type Identities func(ctx context.Context, wsp core.WorkspaceID) (map[core.ConnectionID]string, error)

// StoreIdentities reads identities from the connection records: the account label the broker reported (octo-work),
// else its account id.
func StoreIdentities(tx Tx) Identities {
	return func(ctx context.Context, wsp core.WorkspaceID) (map[core.ConnectionID]string, error) {
		out := map[core.ConnectionID]string{}
		err := tx(ctx, wsp, func(q *store.Queries) error {
			rows, err := q.ConnectionList(ctx, string(wsp))
			if err != nil {
				return kelso.Wrap(problem.Internal, err, "")
			}
			for _, r := range rows {
				if s := IdentityText(r.AccountLabel, r.AccountContext, r.AccountID); s != "" {
					out[core.ConnectionID(r.ID)] = s
				}
			}
			return nil
		})
		return out, err
	}
}

// IdentityText is an account's identity as people and agents read it: its label at the service (octo-work), with
// where it is when the probe says (a Slack user and workspace: "alex, Acme"), else the account id.
func IdentityText(label, context, accountID *string) string {
	switch {
	case label != nil && *label != "":
		if context != nil && *context != "" {
			return *label + ", " + *context
		}
		return *label
	case accountID != nil:
		return *accountID
	}
	return ""
}

// Accounts chooses the account (connection) of a call that names an op but maybe not a connection: POST
// /v1/ops/{op} (24 Choosing the account for a call, rules 1 to 6), and describes the account of every call result.
type Accounts struct {
	cat   *catalog.Catalog
	ident Identities
}

// NewAccounts returns the account chooser over a catalog. ident may be nil (no identities shown).
func NewAccounts(cat *catalog.Catalog, ident Identities) *Accounts {
	return &Accounts{cat: cat, ident: ident}
}

// AccountRequest is what a call says about its account.
type AccountRequest struct {
	Op         string // op id
	Version    int    // 0: the newest
	Connection string // rule 1: a connection id or label; "" when the call names none
	// View is the request's view, nil without one: then no focus and no defaults apply.
	View *view.View
}

// Account is the account a call runs on.
type Account struct {
	Connection core.ConnectionRef
	Ref        string // <service>@<label>, or <service>@<id> without a label
	Identity   string // the account at the service, cleaned; "" when unknown
	Kind       string // the account's kind: "person", "bot", or "" when unknown
	ChosenBy   ChosenBy
}

// The reserved account references (24 How an account is named): "me" names the only account of the service that is a
// person, "bot" the only one that is a bot, by the kind the identity probe reported. They name a kind, never a
// connection label: a connection labelled "me" is named by its id.
const (
	RefMe  = "me"
	RefBot = "bot"
)

// ReservedKind returns the account kind a reserved reference names ("me": person, "bot": bot).
func ReservedKind(ref string) (string, bool) {
	switch ref {
	case RefMe:
		return manifest.ActorPerson, true
	case RefBot:
		return manifest.ActorBot, true
	}
	return "", false
}

// Ref is how the gateway names a connection: service@label, or service@id without a label.
func Ref(c core.ConnectionRef) string {
	if c.Label != "" {
		return c.Connector + "@" + c.Label
	}
	return c.Connector + "@" + string(c.ID)
}

// Service is the connector an op id belongs to: its first segment.
func Service(opID string) string {
	s, _, _ := strings.Cut(opID, ".")
	return s
}

// Choose applies the rules in order:
//
//  1. the connection the request names: it must be a visible connection of the op's service on which the token
//     allows the op (else account_unknown), inside the view's accounts (else outside_focus);
//  2. to 4. the view's default for the op's service, under the same conditions;
//  5. the only account of the service the token can use for the op inside the view's focus, counted by
//     visibility, token constraints and the view only, never by policy;
//  6. otherwise account_ambiguous.
//
// An explicit choice or a default that fails never falls back to another account. Choices list only accounts the
// principal can see (a catalog read would show them), each able to run the op and inside the view's focus.
func (a *Accounts) Choose(ctx context.Context, p core.Principal, req AccountRequest) (Account, error) {
	service := Service(req.Op)
	op := req.Op
	if req.Version != 0 {
		op += "@" + strconv.Itoa(req.Version)
	}
	if req.View != nil && !req.View.AllowsService(service) {
		return Account{}, kelso.New(problem.OutsideFocus, op+" is outside this view's services")
	}
	conns, err := a.cat.Accounts(ctx, p, service)
	if err != nil {
		return Account{}, err
	}
	fits := make([]catalog.Fit, len(conns))
	versions := make([]int, len(conns))
	for i, c := range conns {
		fits[i], versions[i] = a.cat.Fit(ctx, p, c, req.Op, req.Version)
	}
	// The focus: the view's accounts, and its op globs matched against the version the connection would run.
	opInFocus := func(i int) bool { return req.View == nil || req.View.AllowsOp(req.Op, versions[i]) }
	inFocus := func(i int) bool {
		return opInFocus(i) && (req.View == nil || req.View.AllowsAccount(string(conns[i].Ref.ID)))
	}
	// candidates: the accounts that run the op inside the focus; when none does, those that would once they're
	// active (pending, disabled, an old broker), so the call fails with the catalog's own reason.
	var candidates []catalog.Connection
	for _, want := range []catalog.Fit{catalog.FitRuns, catalog.FitIdle} {
		for i, c := range conns {
			if fits[i] == want && inFocus(i) {
				candidates = append(candidates, c)
			}
		}
		if len(candidates) > 0 {
			break
		}
	}
	refuse := func(code problem.Code, detail string) (Account, error) {
		e := kelso.New(code, detail)
		e.Choices, err = a.choices(ctx, p, candidates)
		if err != nil {
			return Account{}, err
		}
		return Account{}, e
	}
	// pick checks an explicit choice or a default (rules 1 to 4).
	pick := func(i int, named string, by ChosenBy) (Account, error) {
		if i >= 0 && (fits[i] == catalog.FitWrongActor || fits[i] == catalog.FitRefused) {
			// The account can't run the op (its kind, or a shared person's token the workspace refuses); the
			// choices are the accounts that can.
			e := a.cat.Refusal(conns[i], req.Op, req.Version)
			var ke *kelso.Error
			if errors.As(e, &ke) {
				if ke.Choices, err = a.choices(ctx, p, candidates); err != nil {
					return Account{}, err
				}
			}
			return Account{}, e
		}
		if i < 0 || fits[i] == catalog.FitNone {
			return refuse(problem.AccountUnknown, named+" is not an account this token can use for "+op)
		}
		if !opInFocus(i) {
			return refuse(problem.OutsideFocus, op+" is outside this view's focus")
		}
		if !inFocus(i) {
			return refuse(problem.OutsideFocus, named+" is outside this view's accounts")
		}
		return a.account(ctx, p, conns[i], by)
	}

	// byKind checks a reserved reference (rule 1 only: a view's default is a connection id, the client resolves
	// "me" in a default before it sends the view): the only account of the kind the token can use for the op, preferring
	// those inside the focus; none is account_unknown, several account_ambiguous with them as the choices.
	byKind := func(kind, named string, by ChosenBy) (Account, error) {
		var all, focused []int
		for i, c := range conns {
			if fits[i] != catalog.FitNone && c.AccountKind == kind {
				all = append(all, i)
				if inFocus(i) {
					focused = append(focused, i)
				}
			}
		}
		if len(focused) > 0 {
			all = focused
		}
		// A shared person's token the workspace refuses counts only when no other account of the kind is left.
		if usable := slices.DeleteFunc(slices.Clone(all), func(i int) bool { return fits[i] == catalog.FitRefused }); len(usable) > 0 {
			all = usable
		}
		switch len(all) {
		case 0:
			return refuse(problem.AccountUnknown, named+": no "+service+" account the token can use for "+op+" is a "+kind)
		case 1:
			return pick(all[0], named, by)
		}
		e := kelso.New(problem.AccountAmbiguous, named+" names "+strconv.Itoa(len(all))+" "+service+" accounts; name one")
		matched := make([]catalog.Connection, len(all))
		for j, i := range all {
			matched[j] = conns[i]
		}
		if e.Choices, err = a.choices(ctx, p, matched); err != nil {
			return Account{}, err
		}
		return Account{}, e
	}

	if req.Connection != "" { // rule 1
		if kind, ok := ReservedKind(req.Connection); ok {
			return byKind(kind, service+"@"+req.Connection, ChosenExplicit)
		}
		named := req.Connection
		if len(named) > 128 {
			named = named[:128]
		}
		i := slices.IndexFunc(conns, func(c catalog.Connection) bool {
			return string(c.Ref.ID) == req.Connection || c.Ref.Label == req.Connection
		})
		if i < 0 && len(req.Connection) <= 128 && !strings.ContainsAny(req.Connection, "\x00\n") {
			// A visible connection of another service is named in the refusal, which a catalog read would show.
			if other, lerr := a.cat.Lookup(ctx, p, req.Connection); lerr == nil && other.Ref.Connector != service {
				return refuse(problem.AccountUnknown, Ref(other.Ref)+" is not a "+service+" account")
			}
		}
		return pick(i, "connection "+strconv.Quote(named), ChosenExplicit)
	}
	if req.View != nil { // rules 2 to 4
		if id, from, ok := req.View.Default(service); ok {
			i := slices.IndexFunc(conns, func(c catalog.Connection) bool { return string(c.Ref.ID) == id })
			return pick(i, "the default "+service+" account "+id+" (from "+string(from)+")", ChosenBy(from))
		}
	}
	switch len(candidates) { // rules 5 and 6
	case 1:
		return a.account(ctx, p, candidates[0], ChosenOnly)
	case 0:
		for i := range conns {
			if fits[i] == catalog.FitNone || fits[i] == catalog.FitWrongActor || fits[i] == catalog.FitRefused || inFocus(i) {
				continue
			}
			if !opInFocus(i) {
				return Account{}, kelso.New(problem.OutsideFocus, op+" is outside this view's focus")
			}
			return Account{}, kelso.New(problem.OutsideFocus, op+": no "+service+" account inside this view's accounts")
		}
		// Only accounts of the wrong kind (a bot for a person's op) or refused shared person's tokens: say so
		// rather than not_found.
		for i := range conns {
			if (fits[i] == catalog.FitWrongActor || fits[i] == catalog.FitRefused) && inFocus(i) {
				return Account{}, a.cat.Refusal(conns[i], req.Op, req.Version)
			}
		}
		return Account{}, kelso.New(problem.NotFound, "op")
	}
	return refuse(problem.AccountAmbiguous, op+" can run on "+strconv.Itoa(len(candidates))+" accounts; name one")
}

// Describe returns the account of a call whose connection is already resolved (the per-connection route names it).
func (a *Accounts) Describe(ctx context.Context, p core.Principal, ref core.ConnectionRef, by ChosenBy) (Account, error) {
	c := catalog.Connection{Ref: ref}
	if full, err := a.cat.Lookup(ctx, p, string(ref.ID)); err == nil {
		c.AccountKind = full.AccountKind // display only: a failed lookup leaves the kind out
	}
	return a.account(ctx, p, c, by)
}

func (a *Accounts) account(ctx context.Context, p core.Principal, c catalog.Connection, by ChosenBy) (Account, error) {
	ids, err := a.identities(ctx, p)
	if err != nil {
		return Account{}, err
	}
	return Account{Connection: c.Ref, Ref: Ref(c.Ref), Identity: identity(ids, c), Kind: c.AccountKind, ChosenBy: by}, nil
}

func (a *Accounts) identities(ctx context.Context, p core.Principal) (map[core.ConnectionID]string, error) {
	if a.ident == nil {
		return nil, nil
	}
	return a.ident(ctx, p.Workspace)
}

func identity(ids map[core.ConnectionID]string, c catalog.Connection) string {
	s := ids[c.Ref.ID]
	if s == "" {
		s = c.AccountID
	}
	return view.CleanText(s, maxIdentity)
}

// choices lists accounts as a refusal shows them, sorted by reference.
func (a *Accounts) choices(ctx context.Context, p core.Principal, conns []catalog.Connection) ([]kelso.Choice, error) {
	if len(conns) == 0 {
		return nil, nil
	}
	ids, err := a.identities(ctx, p)
	if err != nil {
		return nil, err
	}
	out := make([]kelso.Choice, 0, len(conns))
	for _, c := range conns {
		out = append(out, kelso.Choice{Ref: Ref(c.Ref), ID: string(c.Ref.ID), Label: c.Ref.Label, Identity: identity(ids, c),
			Kind: c.AccountKind})
	}
	slices.SortFunc(out, func(x, y kelso.Choice) int { return strings.Compare(x.Ref, y.Ref) })
	return out, nil
}
