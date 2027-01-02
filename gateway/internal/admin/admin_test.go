package admin_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"viakelso.com/kelso/api/manifests"
	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/conformance/testkit"
	"viakelso.com/kelso/connectors/atlassian"
	"viakelso.com/kelso/connectors/github"
	"viakelso.com/kelso/connectors/gitlab"
	"viakelso.com/kelso/connectors/google"
	"viakelso.com/kelso/connectors/kit"
	mailc "viakelso.com/kelso/connectors/mail"
	"viakelso.com/kelso/connectors/mattermost"
	"viakelso.com/kelso/connectors/notion"
	"viakelso.com/kelso/connectors/slack"
	"viakelso.com/kelso/connectors/telegram"
	"viakelso.com/kelso/gateway/internal/admin"
	"viakelso.com/kelso/gateway/internal/authn"
	"viakelso.com/kelso/gateway/internal/catalog"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/core/fakes"
	"viakelso.com/kelso/gateway/internal/core/ids"
	"viakelso.com/kelso/gateway/internal/core/kelso"
	"viakelso.com/kelso/gateway/internal/httpapi"
	"viakelso.com/kelso/gateway/internal/httpapi/gen"
	"viakelso.com/kelso/gateway/internal/routing"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/migrations"
	"viakelso.com/kelso/gateway/internal/tunnelhub"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/grant/cose"
	"viakelso.com/kelso/pkg/hpke"
	"viakelso.com/kelso/pkg/manifest"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
)

type signer struct {
	kid  string
	priv ed25519.PrivateKey
}

func (s signer) KeyID() string { return s.kid }
func (s signer) Sign(_ context.Context, m []byte) ([]byte, error) {
	return ed25519.Sign(s.priv, m), nil
}
func (s signer) GrantSigner(context.Context, core.WorkspaceID, core.Principal) (grant.Signer, error) {
	return s, nil
}

// fakeBroker is the hub with one broker behind it: it keeps the records the gateway proposes (clipped to the
// default creation cap, narrowing only), holds credential proposals, and verifies every grant it receives.
type fakeBroker struct {
	noApp  bool // there is no OAuth app to sign in with
	silent bool // connected, and never answers
	old    bool // from before connection_unknown
	// tx is the hub's transaction, and joinTokens counts the join tokens it made.
	tx         func(context.Context, core.WorkspaceID, func(*store.Queries) error) error
	joinTokens int
	// accountWas and actsAs are of a check's answer: the account id it moved the pin from, and account_acts_as.
	accountWas, actsAs, actsAsWas string
	answered                      func()   // runs as the broker answers
	lost                          bool     // the broker makes a change, and its answer never comes
	asked                         []string // the connections whose records were asked for
	t                             *testing.T
	wsp                           core.WorkspaceID
	brk                           core.BrokerID
	ks                            grant.Keyset
	now                           func() time.Time // the gateway's clock, which dates the grants

	mu           sync.Mutex
	online       bool
	refused      string // why the gateway refuses the broker
	records      map[string]brokerlocal.ConnectionRecord
	held         map[string]*brokerv1.ChangeProposal // change id → CREDENTIAL proposal
	grants       []grant.Grant
	actions      []*brokerv1.CredentialAction
	states       map[string]string // OAuth state → connection
	settings     int
	pinned       bool                     // put and rotate answer account_pinned_elsewhere
	sealMismatch bool                     // put and rotate answer seal_mismatch
	entryUsed    bool                     // put and rotate answer entry_used
	opened       bool                     // put, rotate and oauth.begin answer widening_requires_local
	entryEnded   bool                     // put and rotate answer entry_ended
	numbered     []string                 // "connection slot" of each number asked for
	noNumber     string                   // why it gives none
	unreachable  string                   // put and rotate answer endpoint_unreachable with this detail
	checkRefusal string                   // check answers this refusal when set
	checkHangs   bool                     // check never answers: Execute waits for its context
	waits        []time.Duration          // how long each Execute's context had left when it came
	checkScopes  []string                 // check reports a sign-in with these scopes
	revision     int64                    // of the credential check reports
	run          int64                    // the number of the run that answers
	steady       *bool                    // check says this of the account id
	checkAdmin   bool                     // check reports an administrator's account
	checkKind    string                   // check reports this account kind ("" for bot)
	pins         *brokerlocal.ApproverSet // pinned approvers; a CREATE with a statement is verified against them
	creates      []*brokerv1.ChangeProposal
	refreshes    []*brokerv1.ChangeProposal
	beginRuns    string               // oauth.begin answers with this variant when none is named; "" refuses then
	mgmt         tunnelhub.Management // what the broker reports of its management (27); zero: remote
	creationCap  *brokerlocal.Ceiling // the cap a CREATE is clipped to; nil: brokerlocal.DefaultCreationCap
	consumers    uint32               // Hello.consumer_protocol
	signIns      []string             // what the gateway asked and stored about sign-ins, with the grants sent by then
	noPlace      error                // SignInBegins answers this
	ordered      error                // SignInNumbered answers this
	orders       tunnelhub.StoreOrders
	refuses      map[string]string // a connection's order to destroy is refused with this
	noOrder      error             // OrderDestroyed answers this
	orderNumber  uint64            // the last one that it gave
}

func (f *fakeBroker) SignInBegins(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, con, slot string) (core.SignInStart, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signIns = append(f.signIns, fmt.Sprintf("begins %s %s, sent %d", con, slot, len(f.grants)))
	return core.SignInStart{Ordered: int64(len(f.signIns))}, f.noPlace
}

func (f *fakeBroker) SignInRefused(ctx context.Context, _ core.WorkspaceID, _ core.BrokerID, con, slot string, began core.SignInStart) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.signIns = append(f.signIns, fmt.Sprintf("refused %s %s of %d", con, slot, began.Ordered))
	return ctx.Err()
}

func (f *fakeBroker) SignInNumbered(ctx context.Context, _ core.WorkspaceID, _ core.BrokerID, con, slot string, began *core.SignInStart, number uint64) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	of := ""
	if began != nil {
		of = fmt.Sprintf(" of %d", began.Ordered)
	}
	f.signIns = append(f.signIns, fmt.Sprintf("numbered %s %s %d%s, sent %d", con, slot, number, of, len(f.grants)))
	return errors.Join(ctx.Err(), f.ordered)
}

func (f *fakeBroker) Orders(context.Context, core.WorkspaceID) (tunnelhub.StoreOrders, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	out := f.orders
	out.Orders = slices.Clone(out.Orders)
	return out, nil
}

func (f *fakeBroker) OrderDestroyed(_ context.Context, _ *store.Queries, _ core.WorkspaceID, brk core.BrokerID, con string, slots []string) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.noOrder != nil {
		return false, f.noOrder
	}
	if brk != f.brk {
		return false, nil
	}
	f.orders.Broker, f.orders.Epoch = f.brk, 4
	for _, s := range slots {
		f.orderNumber++
		o := tunnelhub.Order{Connection: con, Slot: s, UpTo: f.orderNumber, Since: f.now(), Unheard: true, Stands: true}
		f.orders.Orders = append(slices.DeleteFunc(f.orders.Orders, func(h tunnelhub.Order) bool { return h.Connection == con && h.Slot == s }), o)
	}
	return true, nil
}

func (f *fakeBroker) OrderConfirmed(_ context.Context, _ core.WorkspaceID, of tunnelhub.StoreOrders, o tunnelhub.Order, newer uint64) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if of.Epoch != f.orders.Epoch {
		return false, nil
	}
	for i := range f.orders.Orders {
		if h := &f.orders.Orders[i]; h.Connection == o.Connection && h.Slot == o.Slot && h.UpTo == o.UpTo {
			if newer > 0 {
				h.UpTo = newer
				return false, nil
			}
			now := f.now()
			h.ConfirmedAt, h.Unheard = &now, false
			if _, was := f.orders.Destroyed[o.Connection]; !was && !slices.ContainsFunc(f.orders.Orders, func(h tunnelhub.Order) bool {
				return h.Connection == o.Connection && h.ConfirmedAt == nil
			}) {
				f.orders.Destroyed = maps.Clone(f.orders.Destroyed)
				if f.orders.Destroyed == nil {
					f.orders.Destroyed = map[string]time.Time{}
				}
				f.orders.Destroyed[o.Connection] = now
			}
			return true, nil
		}
	}
	return false, nil
}

func (f *fakeBroker) ConsumerProtocol(core.WorkspaceID, core.BrokerID) uint32 { return f.consumers }

// testNumber is what a client sends back of a seal target.
var testNumber = base64.RawURLEncoding.EncodeToString([]byte("0123456789abcdef"))

func (f *fakeBroker) EntryNumber(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, con, slot string) ([]byte, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online {
		return nil, "", kelso.New(problem.BrokerUnavailable, "")
	}
	f.numbered = append(f.numbered, con+" "+slot)
	return []byte("0123456789abcdef"), f.noNumber, nil
}

func (f *fakeBroker) NewJoinToken(ctx context.Context, wsp core.WorkspaceID, _ string, _ core.PrincipalID, _ time.Duration,
	may func(*store.Queries) error) (tunnelhub.IssuedJoinToken, error) {
	if err := f.tx(ctx, wsp, func(q *store.Queries) error {
		if may != nil {
			return may(q)
		}
		return nil
	}); err != nil {
		return tunnelhub.IssuedJoinToken{}, err
	}
	f.mu.Lock()
	f.joinTokens++
	f.mu.Unlock()
	return tunnelhub.IssuedJoinToken{Token: "kelso_join_abc_secret", ID: "join_abc", Group: "bgr_x",
		ExpiresAt: time.Unix(1_900_000_000, 0), TrustBundleHash: make([]byte, 32)}, nil
}

func (f *fakeBroker) Connected(core.WorkspaceID) []core.BrokerID {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online {
		return nil
	}
	return []core.BrokerID{f.brk}
}

func (f *fakeBroker) Refused(wsp core.WorkspaceID, brk core.BrokerID) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.online || wsp != f.wsp || brk != f.brk {
		return ""
	}
	return f.refused
}

func (f *fakeBroker) Management(wsp core.WorkspaceID, brk core.BrokerID) (tunnelhub.Management, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online || wsp != f.wsp || brk != f.brk {
		return tunnelhub.Management{}, false
	}
	m := f.mgmt
	if m.Mode == "" {
		m.Mode = brokerlocal.ModeRemote
	}
	return m, true
}

func (f *fakeBroker) ApproverCreds(wsp core.WorkspaceID, brk core.BrokerID) ([][]byte, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online || wsp != f.wsp || brk != f.brk || f.pins == nil {
		return nil, false
	}
	var out [][]byte
	for _, a := range f.pins.Approvers {
		out = append(out, a.Cred)
	}
	return out, true
}

func (f *fakeBroker) Disconnect(core.WorkspaceID, core.BrokerID) {
	f.mu.Lock()
	f.online = false
	f.mu.Unlock()
}

func (f *fakeBroker) AskRecord(_ core.WorkspaceID, _ core.BrokerID, con string) error {
	f.asked = append(f.asked, con)
	return nil
}

// places counts the writes of a test's brokers.
var places atomic.Int64

// sendReport has the broker report r, in its order: what of it names no place comes after everything before it.
func sendReport(st *routing.State, ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, run int64, r *brokerv1.StateReport) (core.RecordFollowUp, error) {
	if r.GetRecordRevision() == 0 {
		r.RecordRevision = places.Add(int64(len(r.GetChanges())) + 1)
	}
	return st.BrokerState(ctx, wsp, brk, run, ordered(r))
}

// ordered gives the outcomes of r that name no place the last ones up to the report's.
func ordered(r *brokerv1.StateReport) *brokerv1.StateReport {
	for i, c := range r.GetChanges() {
		if c.GetRecordRevision() == 0 {
			c.RecordRevision = r.GetRecordRevision() - int64(len(r.GetChanges())-1-i)
		}
	}
	return r
}

func (f *fakeBroker) Propose(ctx context.Context, wsp core.WorkspaceID, brk core.BrokerID, p *brokerv1.ChangeProposal) (_ core.ChangeOutcome, err error) {
	if f.silent {
		<-ctx.Done()
		return core.ChangeOutcome{}, kelso.New(problem.UnknownOutcome, "no answer")
	}
	if f.answered != nil {
		defer f.answered()
	}
	if f.lost {
		defer func() { err = kelso.New(problem.UnknownOutcome, "no answer") }()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.online || wsp != f.wsp || brk != f.brk {
		return core.ChangeOutcome{}, kelso.New(problem.BrokerUnavailable, "")
	}
	out := &brokerv1.ChangeOutcome{ChangeId: p.GetChangeId(), Kind: p.GetKind(), Id: p.GetConnectionId(), Status: "applied"}
	refuse := func(code string) (core.ChangeOutcome, error) {
		out.Status, out.Code = "refused", code
		return core.ChangeOutcome{ChangeOutcome: out}, nil
	}
	switch p.GetKind() {
	case brokerv1.ChangeProposal_CREATE:
		rec, err := brokerlocal.DecodeRecord(p.GetObject())
		if err != nil || rec.ID != p.GetConnectionId() {
			return refuse(brokerlocal.CodeInvalidObject)
		}
		f.creates = append(f.creates, p)
		switch {
		case f.mgmt.Mode == brokerlocal.ModeLocal:
			return refuse(brokerlocal.CodeModeLocal)
		case f.mgmt.Mode == brokerlocal.ModeConfirmed && len(p.GetStatement()) == 0:
			return refuse(brokerlocal.CodeConfirmationRequired)
		}
		if _, ok := f.records[rec.ID]; ok {
			return refuse(brokerlocal.CodeConnectionExists)
		}
		if len(p.GetStatement()) > 0 {
			if f.pins == nil {
				return refuse(brokerlocal.CodeApproversUnpinned)
			}
			if _, _, err := brokerlocal.VerifyConfirmation(p.GetStatement(), p.GetEvidence(), brokerlocal.Expect{Workspace: string(wsp),
				Broker: string(brk), Object: p.GetObject(), Now: time.Now()}, *f.pins); err != nil {
				return refuse(brokerlocal.CodeConfirmationInvalid)
			}
		}
		limit := brokerlocal.DefaultCreationCap()
		if f.creationCap != nil {
			limit = *f.creationCap
		}
		next, clipped, err := brokerlocal.Clip(rec, limit)
		if err != nil {
			return refuse(brokerlocal.CodeWideningRequiresLocal)
		}
		f.records[rec.ID] = next
		if clipped {
			out.Status = "clipped"
			out.Object, _ = brokerlocal.Marshal(next)
		}
	case brokerv1.ChangeProposal_NARROW:
		next, err := brokerlocal.DecodeRecord(p.GetObject())
		prev, ok := f.records[p.GetConnectionId()]
		if err != nil || !ok && f.old {
			return refuse(brokerlocal.CodeInvalidObject)
		}
		if !ok {
			out.Status, out.Code, out.RecordRevision = "refused", brokerlocal.CodeConnectionUnknown, places.Add(1)
			return core.ChangeOutcome{ChangeOutcome: out, Run: 1}, nil
		}
		if ok, _ := brokerlocal.IsNarrowing(prev, next); !ok {
			return refuse(brokerlocal.CodeWideningRequiresLocal)
		}
		f.records[next.ID] = next
	case brokerv1.ChangeProposal_REFRESH:
		next, err := brokerlocal.DecodeRecord(p.GetObject())
		prev, ok := f.records[p.GetConnectionId()]
		if err != nil || !ok || next.ID != prev.ID {
			return refuse(brokerlocal.CodeInvalidObject)
		}
		f.refreshes = append(f.refreshes, p)
		switch {
		case f.mgmt.Mode == brokerlocal.ModeLocal:
			return refuse(brokerlocal.CodeModeLocal)
		case f.mgmt.Mode == brokerlocal.ModeConfirmed && len(p.GetStatement()) == 0:
			return refuse(brokerlocal.CodeConfirmationRequired)
		case f.mgmt.Mode != brokerlocal.ModeConfirmed && len(p.GetStatement()) > 0:
			return refuse(brokerlocal.CodeInvalidObject)
		}
		if len(p.GetStatement()) > 0 {
			if f.pins == nil {
				return refuse(brokerlocal.CodeApproversUnpinned)
			}
			if _, _, err := brokerlocal.VerifyConfirmation(p.GetStatement(), p.GetEvidence(), brokerlocal.Expect{Workspace: string(wsp),
				Broker: string(brk), Object: p.GetObject(), Now: time.Now()}, *f.pins); err != nil {
				return refuse(brokerlocal.CodeConfirmationInvalid)
			}
		}
		want := prev
		want.Fence, want.Slots = next.Fence, next.Slots
		a, _ := brokerlocal.Marshal(want)
		b, _ := brokerlocal.Marshal(next)
		if !bytes.Equal(a, b) {
			return refuse(brokerlocal.CodeInvalidObject)
		}
		f.records[next.ID] = next
	case brokerv1.ChangeProposal_SETTINGS:
		if _, err := brokerlocal.DecodeSettings(p.GetObject()); err != nil {
			return refuse(brokerlocal.CodeInvalidObject)
		}
		f.settings++
	default:
		return refuse(brokerlocal.CodeInvalidObject)
	}
	if p.GetKind() != brokerv1.ChangeProposal_SETTINGS && p.GetKind() != brokerv1.ChangeProposal_CREDENTIAL {
		out.RecordRevision = places.Add(1)
	}
	return core.ChangeOutcome{ChangeOutcome: out, Run: 1}, nil
}

func (f *fakeBroker) Offer(_ context.Context, _ core.WorkspaceID, _ core.BrokerID, p *brokerv1.ChangeProposal) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.held[p.GetChangeId()] = p
	return nil
}

func (f *fakeBroker) Execute(ctx context.Context, req core.ExecRequest) (core.ExecResult, error) {
	if f.answered != nil {
		defer f.answered()
	}
	f.mu.Lock()
	if dl, ok := ctx.Deadline(); ok {
		f.waits = append(f.waits, time.Until(dl))
	}
	hang := f.checkHangs && req.Exec.GetCredential().GetOp() == "check"
	online := f.online
	f.mu.Unlock()
	if !online {
		return core.ExecResult{}, kelso.New(problem.BrokerUnavailable, "the broker is not connected")
	}
	if hang { // a broker that is connected but doesn't answer
		<-ctx.Done()
		return core.ExecResult{}, ctx.Err()
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	refused := func(code string) (core.ExecResult, error) {
		return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
			Refusal: code}}, nil
	}
	g, err := grant.Verify(req.Exec.GetGrant(), f.ks)
	if err != nil {
		return refused(grant.RefusalCode(err))
	}
	if err := grant.CheckClaims(g, grant.Expect{Audience: string(f.brk), Workspace: string(f.wsp), Now: f.now(),
		Boot: f.now().Add(-time.Hour)}); err != nil {
		return refused(grant.RefusalCode(err))
	}
	a := req.Exec.GetCredential()
	if a == nil || g.Act.K != grant.ActionCredential || a.GetOp() != g.Act.Op || a.GetSlot() != g.Act.Slot {
		return refused(grant.RefusalRequestMismatch)
	}
	f.grants = append(f.grants, g)
	f.actions = append(f.actions, a)
	res := &brokerv1.CredentialResult{Generation: uint64(len(f.grants))}
	switch a.GetOp() {
	case "destroy":
		if code := f.refuses[g.Con]; code != "" {
			return refused(code)
		}
		if a.GetGeneration() == 0 || a.GetGeneration() != g.Act.Gen {
			return refused(grant.RefusalRequestMismatch)
		}
		res.Generation = 0
	case "put", "rotate":
		if f.opened {
			return refused(brokerlocal.CodeWideningRequiresLocal)
		}
		p := f.held[a.GetChangeId()]
		if p == nil || g.Act.Change != a.GetChangeId() || p.GetConnectionId() != g.Con || p.GetSlot() != a.GetSlot() {
			return refused(grant.RefusalRequestMismatch)
		}
		delete(f.held, a.GetChangeId())
		if f.sealMismatch {
			return refused(grant.RefusalSealMismatch)
		}
		if f.entryEnded {
			return core.ExecResult{Result: &brokerv1.ExecResult{Status: brokerv1.ExecResult_REFUSED, Refusal: grant.RefusalEntryEnded}}, nil
		}
		if f.entryUsed {
			return refused(grant.RefusalEntryUsed)
		}
		if brokerlocal.IsAppSlot(a.GetSlot()) { // the OAuth app's client id and secret: stored without a probe
			res.ClientId = "Iv1.web"
			break
		}
		if f.pinned {
			return refused(grant.RefusalAccountPinnedElsewhere)
		}
		if f.unreachable != "" {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
				Refusal: grant.RefusalEndpointUnreachable, RefusalDetail: f.unreachable}}, nil
		}
		res.AccountId = "1234"
	case "check":
		if f.checkRefusal != "" {
			return refused(f.checkRefusal)
		}
		if s := a.GetSlot(); s == "mcp" || s == "stream" { // neither has an identity probe
			break
		}
		res.AccountId, res.AccountLabel, res.AccountKind, res.AccountContext = "1234", "octocat", "bot", "Acme"
		res.AccountAdmin, res.Scopes, res.NoScopes = f.checkAdmin, f.checkScopes, brokerlocal.NoScopes(f.checkScopes)
		res.Revision, res.AccountIdSteady = f.revision, f.steady
		res.AccountWas, res.AccountActsAs, res.AccountActsAsWas = f.accountWas, f.actsAs, f.actsAsWas
		if f.checkKind != "" {
			res.AccountKind = f.checkKind
		}
	case "oauth.begin":
		if f.opened {
			return refused(brokerlocal.CodeWideningRequiresLocal)
		}
		if f.noApp {
			return refused(grant.RefusalChangeRequired)
		}
		if res.Variant = a.GetVariant(); res.Variant == "" {
			if f.beginRuns == "" {
				return refused(grant.RefusalRequestMismatch)
			}
			res.Variant = f.beginRuns
		}
		state := string(f.brk) + "." + g.Con + "." + hex.EncodeToString(randBytes(16)) // random, as the broker's
		f.states[state] = g.Con
		res.State, res.AuthorizeUrl, res.ClientId = state, "https://auth.fakes.test/authorize?state="+state, "client-1"
		res.Scopes = []string{"repo", "read:org", "openid"}
	case "oauth.complete":
		sh := sha256.Sum256([]byte(a.GetOauthState()))
		if f.states[a.GetOauthState()] != g.Con || string(g.Act.SH) != string(sh[:]) || a.GetOauthCode() == "" {
			return refused(grant.RefusalOAuthStateUnknown) // as the broker's oauth.Complete answers
		}
		delete(f.states, a.GetOauthState())
		if code, ok := strings.CutPrefix(a.GetOauthCode(), "refuse:"); ok { // any refusal after the state was taken
			return refused(code)
		}
		if a.GetOauthCode() == "unreachable" {
			return core.ExecResult{Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_REFUSED,
				Refusal: grant.RefusalEndpointUnreachable, RefusalDetail: "https://auth.fakes.test: connection refused"}}, nil
		}
		switch a.GetOauthCode() {
		case "pinned": // the account is on another connection: refused after the state was taken
			return refused(grant.RefusalAccountPinnedElsewhere)
		case "client": // the token endpoint refused the app's client secret
			return refused(grant.RefusalOAuthClientRejected)
		case "narrow": // the person unticked a scope on the consent screen
			res.Scopes = []string{"repo", "https://www.googleapis.com/auth/userinfo.email"}
		case "person": // the person signed in with their own account (a user token)
			res.AccountKind = "person"
		case "iss": // RFC 9207: the broker gets the callback's iss
			if a.GetOauthIss() != "https://auth.fakes.test" {
				return refused(grant.RefusalRequestMismatch)
			}
		}
		res.AccountId = "5678"
	}
	r, o, err := sealedReceipt(ctx, g)
	return core.ExecResult{Run: f.run, Result: &brokerv1.ExecResult{ExecId: req.Exec.GetExecId(), Status: brokerv1.ExecResult_OK,
		Credential: res, Receipt: r, ReceiptOpening: o}}, err
}

// sealedReceipt is a receipt of version 4 for g and its opening. Its key is nobody's: the admin service keeps receipts and
// doesn't check who signed them.
func sealedReceipt(ctx context.Context, g grant.Grant) ([]byte, *brokerv1.ReceiptOpening, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	brk := grant.BrokerID(pub)
	r, o, err := grant.Receipt{V: grant.ReceiptV2, Brk: brk, Gid: g.Gid, Call: g.Call, RH: make([]byte, 32), Out: "ok", RespD: make([]byte, 32),
		T0: 1, T1: 1, Op: g.Act.Op, Con: g.Con, Consumer: g.Act.Consumer}.Seal(make([]byte, grant.ReceiptSaltSize))
	if err != nil {
		return nil, nil, err
	}
	b, err := grant.SignReceipt(ctx, cose.Ed25519Signer{Kid: brk, Priv: priv}, r)
	return b, &brokerv1.ReceiptOpening{Salt: o.Salt, Rh: o.RH, Respd: o.RespD}, err
}

type world struct {
	t      *testing.T
	ctx    context.Context
	db     *testkit.DB
	st     *store.Store
	wsp    core.WorkspaceID
	owner  core.PrincipalID
	group  string
	broker *fakeBroker
	audit  *fakes.AuditLog
	policy *fakes.PolicyStore
	admin  *admin.Admin
	clock  *fakes.Clock
	cfg    admin.Config // the admin's configuration: another instance on the same database is admin.New(w.cfg)
	// changed counts CatalogChanged calls.
	changed int
}

// githubRegistry is the registry of the tests: GitHub, Jira, whose fence takes a host (26), Notion, whose MCP server
// takes its own sign-in, mail, Google, whose config is settings no fence template uses, and GitLab, whose account ids are
// one server's.
func githubRegistry(t *testing.T) *catalog.Registry {
	t.Helper()
	var srcs []catalog.Source
	for _, c := range []kit.Connector{github.Connector(), atlassian.Connector(), notion.Connector(), mailc.Connector(), google.Connector(),
		gitlab.Connector(), slack.Connector(), mattermost.Connector(), telegram.Connector()} {
		mf, err := manifests.Get(c.ID, c.Major)
		if err != nil {
			t.Fatal(err)
		}
		m, err := manifest.Decode(mf.JSON)
		if err != nil {
			t.Fatal(err)
		}
		srcs = append(srcs, catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	}
	reg, err := catalog.NewRegistry(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

func newWorld(t *testing.T) *world {
	t.Helper()
	return newWorldWith(t, nil)
}

// newWorldWith is newWorld with a change to the admin's config. The workspace has a second member, so a connection
// created without a scope is shared.
func newWorldWith(t *testing.T, change func(*admin.Config)) *world {
	t.Helper()
	w := newWorldOfOne(t, change)
	w.join("colleague")
	return w
}

// join adds an active user to the workspace.
func (w *world) join(handle string) core.PrincipalID {
	w.t.Helper()
	id := ids.New(ids.PrefixUser)
	w.q(func(q *store.Queries) error {
		_, err := q.CreateUser(w.ctx, store.CreateUserParams{WorkspaceID: string(w.wsp), ID: id, Handle: handle})
		return err
	})
	return core.PrincipalID(id)
}

// newWorldOfOne is a world whose owner is the workspace's only member.
func newWorldOfOne(t *testing.T, change func(*admin.Config)) *world {
	t.Helper()
	ctx := context.Background()
	db := testkit.NewDB(t, migrations.FS)
	st, err := store.Open(ctx, db.AppDSN, store.Options{})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	res, err := st.Bootstrap(ctx, store.BootstrapParams{WorkspaceName: "Test", OwnerHandle: "owner"})
	if err != nil {
		t.Fatal(err)
	}
	gpub, gpriv, _ := ed25519.GenerateKey(rand.Reader)
	wsp := core.WorkspaceID(res.WorkspaceID)
	w := &world{t: t, ctx: ctx, db: db, st: st, wsp: wsp, owner: core.PrincipalID(res.OwnerID),
		group: ids.New(ids.PrefixBrokerGroup), audit: &fakes.AuditLog{}, policy: &fakes.PolicyStore{}}
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerGroupInsert(w.ctx, store.BrokerGroupInsertParams{WorkspaceID: string(w.wsp), ID: w.group, Name: "default",
			Labels: json.RawMessage(`{}`), RequiredAssurance: "none", Now: time.Now()})
		return err
	})
	brk := w.addBroker("active")
	w.clock = fakes.NewClock(time.Now())
	w.broker = &fakeBroker{tx: st.WithWorkspace, t: t, wsp: wsp, brk: brk, now: w.clock.Now, online: true, records: map[string]brokerlocal.ConnectionRecord{},
		held: map[string]*brokerv1.ChangeProposal{}, states: map[string]string{}, beginRuns: "oauth_app",
		ks: grant.Keyset{V: 1, Wsp: string(wsp), Seq: 1, Keys: []grant.KeysetKey{{Kid: "key_g", Alg: -8, Pub: gpub}}}}
	gid := sha256.Sum256([]byte("gateway identity"))
	cfg := admin.Config{Workspace: wsp, Tx: st.WithWorkspace, Hub: w.broker, Registry: githubRegistry(t),
		Policy: w.policy, Audit: w.audit, Grants: signer{"key_g", gpriv}, Origin: "https://gw.test", GID: gid[:],
		CatalogChanged: func() { w.changed++ }, Clock: w.clock}
	if change != nil {
		change(&cfg)
	}
	w.cfg = cfg
	w.admin, err = admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// q runs fn in the workspace's scope; the fixtures go through the store's queries like the code under test.
func (w *world) q(fn func(q *store.Queries) error) {
	w.t.Helper()
	if err := w.st.WithWorkspace(w.ctx, w.wsp, fn); err != nil {
		w.t.Fatal(err)
	}
}

func (w *world) addBroker(status string) core.BrokerID {
	b := ids.New(ids.PrefixBroker)
	w.q(func(q *store.Queries) error {
		_, err := q.BrokerInsert(w.ctx, store.BrokerInsertParams{WorkspaceID: string(w.wsp), ID: b, GroupID: w.group,
			IdentityPub: []byte{1}, SealingPub: []byte{2}, SealingPubSig: []byte{3}, Status: status, Assurance: "none",
			Version: "v1.2.3", Sas: "apple-banana-cherry", HostClaims: json.RawMessage(`{}`), JoinTokenID: ids.New(ids.PrefixJoinToken),
			JoinGid: []byte{4}, Now: time.Now()})
		return err
	})
	return core.BrokerID(b)
}

// roleScopes are the scopes a web session of a user with these built-in roles holds (authn.ScopesFor).
func roleScopes(roles ...string) []string {
	var perms []string
	for _, r := range roles {
		for _, p := range store.BuiltinRoles[r] {
			perms = append(perms, string(p))
		}
	}
	return authn.ScopesFor(perms)
}

// as is a request context of the owner.
func (w *world) as() context.Context {
	return core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: w.owner, Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
		Chain: core.Chain{IDs: []core.PrincipalID{w.owner}}})
}

// get reads a connection as the owner.
func (w *world) get(ref string) gen.Connection {
	w.t.Helper()
	res, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: ref})
	if err != nil {
		w.t.Fatal(err)
	}
	return res.(gen.GetConnection200JSONResponse).Body
}

func (w *world) events() []string {
	var out []string
	for _, e := range w.audit.Entries() {
		out = append(out, e.Event)
	}
	return out
}

func (w *world) create(label string, preset gen.Shortcut, ceiling *gen.Ceiling) gen.Connection {
	w.t.Helper()
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: label, Shortcut: &preset, Ceiling: ceiling}})
	if err != nil {
		w.t.Fatal(err)
	}
	c := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	w.holds(c.Id)
	return c
}

// holds has the broker report which record it holds for a connection, as a broker does with the outcome of every change. The
// fake broker answers without it, as if that report had been lost.
func (w *world) holds(id string) {
	w.t.Helper()
	w.broker.mu.Lock()
	d, err := brokerlocal.RecordDigest(w.broker.records[id])
	w.broker.mu.Unlock()
	if err != nil {
		w.t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, w.clock), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Objects: []*brokerv1.ObjectDigest{{Kind: "connection", Id: id, Sha256: d.SHA256[:]}}}); err != nil {
		w.t.Fatal(err)
	}
}

// A broker whose operator lets new connections do everything gives one all that it asks for: everything, uploads too, unless
// it is read-only. A ceiling that is named is asked for as it is, and nothing is asked for that the service doesn't have.
func TestANewConnectionAsksForAllThatItsShortcutCanUse(t *testing.T) {
	const deny, allow = brokerlocal.TierDeny, brokerlocal.TierAllow
	open := brokerlocal.Ceiling{Access: brokerlocal.AccessReadWrite, Ops: []string{"*"}, Raw: allow, MCP: allow, Files: allow,
		Rate: brokerlocal.Rate{RPS: 5, Burst: 20, Concurrency: 4}}
	rate := struct {
		Burst       int `json:"burst"`
		Concurrency int `json:"concurrency"`
		Rps         int `json:"rps"`
	}{Burst: 1, Concurrency: 1, Rps: 1}
	for _, tc := range []struct {
		name, shortcut           string
		named                    *gen.Ceiling
		access, raw, mcp, upload string
	}{
		{"the workspace's settings", "", nil, brokerlocal.AccessReadWrite, allow, allow, allow},
		{"full access", "full-access", nil, brokerlocal.AccessReadWrite, allow, allow, allow},
		{"read-only", "read-only", nil, brokerlocal.AccessRead, deny, deny, ""},
		{"a named ceiling", "full-access", &gen.Ceiling{Access: gen.CeilingAccessReadWrite, Ops: []string{"*"}, Raw: gen.CeilingRawDeny,
			Mcp: gen.CeilingMcpRead, Rate: rate}, brokerlocal.AccessReadWrite, deny, brokerlocal.TierRead, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			w.broker.creationCap = &open
			body := &gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "work", Ceiling: tc.named}
			if tc.shortcut != "" {
				body.Shortcut = new(gen.Shortcut(tc.shortcut))
			}
			res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: body})
			if err != nil {
				t.Fatal(err)
			}
			got := w.broker.records[res.(gen.CreateConnection201JSONResponse).Id].Ceiling
			if got.Access != tc.access || got.Raw != tc.raw || got.MCP != tc.mcp || got.Files != tc.upload {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestCreateConnectionIsClippedAndRecorded(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutTrustedWrites, nil)
	if c.Status != gen.ConnectionStatusActive || c.Origin != gen.ConnectionOriginTunnel || c.StoredCeiling == nil ||
		c.StoredCeiling.Access != gen.CeilingAccessRead || c.RequestedCeiling.Access != gen.CeilingAccessReadWrite ||
		c.RequestedCeiling.Raw != gen.CeilingRawAllow || c.RequestedCeiling.Mcp != gen.CeilingMcpAllow ||
		*c.RequestedCeiling.Files != gen.CeilingFilesAllow || *c.StoredCeiling.Files != gen.CeilingFilesRead {
		t.Fatalf("%+v", c)
	}
	if want := "kelso-broker ceiling apply --connection " + c.Id + " --allow-changes"; c.LocalCeilingCommand == nil || *c.LocalCeilingCommand != want {
		t.Fatalf("the command that opens it: %v, want %s", c.LocalCeilingCommand, want)
	}
	rec := w.broker.records[c.Id]
	if rec.Ceiling.Access != brokerlocal.AccessRead || rec.Ceiling.Raw != brokerlocal.TierDeny || rec.Ceiling.MCP != brokerlocal.TierDeny || len(rec.Fence["default"]) != 2 || rec.Scope != "shared" {
		t.Fatalf("record %+v", rec)
	}
	// The catalog sees it, with the broker that holds it.
	cc, err := routing.NewConnections(w.st.WithWorkspace).Get(w.ctx, w.wsp, "work")
	if err != nil || cc.Status != catalog.StatusActive || cc.Ref.Access != "read" {
		t.Fatalf("%+v %v", cc, err)
	}
	if _, err := w.policy.EnsureConnection(w.ctx, w.wsp, core.ConnectionRef{Label: "work"}, "trusted-writes", nil, w.owner); err != nil {
		t.Fatal(err)
	}
	if got := w.events(); len(got) != 1 || got[0] != "connection.created" {
		t.Fatalf("audit %v", got)
	}
	// The label is taken.
	_, err = w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "work"}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("duplicate label: %v", err)
	}
}

// A personal connection's record carries root_principals: [owner] (14 Shared and personal connections), whatever
// ceiling the admin asked for.
// The connector list carries each op's risk and floor flag, so the new-connection form can explain the presets.
func TestListConnectorsCarriesOps(t *testing.T) {
	w := newWorld(t)
	w.q(func(q *store.Queries) error {
		return q.BrokerHello(w.ctx, store.BrokerHelloParams{Version: "v1.2.3", StateDigest: []byte{1},
			Manifests: json.RawMessage(`[{"id":"github","version":"1.0.0","digest":"AA=="}]`), StoreMode: "local",
			Now: time.Now(), WorkspaceID: string(w.wsp), ID: string(w.broker.brk)})
	})
	res, err := w.admin.ListConnectors(w.as(), gen.ListConnectorsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	items := res.(gen.ListConnectors200JSONResponse).Items
	if len(items) != 1 || items[0].Connector != "github" || len(items[0].Ops) == 0 {
		t.Fatalf("items %+v", items)
	}
	ops := map[string]gen.ConnectorOp{}
	prev := 0
	for _, o := range items[0].Ops {
		if o.Risk < prev {
			t.Fatal("ops are not ordered by risk")
		}
		prev, ops[o.Id] = o.Risk, o
	}
	if o := ops["github.issue.get"]; o.Kind != gen.ConnectorOpKindRead || o.Risk != 1 || o.Critical || o.Title == "" {
		t.Fatalf("issue.get %+v", o)
	}
	if o := ops["github.issue.comment.create"]; o.Kind != gen.ConnectorOpKindWrite || o.Risk != 3 || o.Critical {
		t.Fatalf("comment.create %+v", o)
	}
	if o := ops["github.pull.merge"]; o.Risk != 4 || !o.Critical || o.Explicit != nil {
		t.Fatalf("pull.merge %+v", o)
	}
	// Each op carries its action categories (design 30): a read, an outward write, a risky action.
	cats := func(id string) string { return fmt.Sprint(ops[id].Categories) }
	if cats("github.issue.get") != "[read]" || !strings.Contains(cats("github.issue.comment.create"), "outward") ||
		cats("github.pull.merge") == "" || !strings.Contains(cats("github.pull.merge"), "high_risk") {
		t.Fatalf("categories: get %s, comment %s, merge %s", cats("github.issue.get"), cats("github.issue.comment.create"), cats("github.pull.merge"))
	}
	// The cross-repository search is explicit (no permission setting allows it); the approval is a risky action.
	if o := ops["github.search.issues"]; o.Explicit == nil || !*o.Explicit {
		t.Fatalf("search.issues %+v", o)
	}
	if o := ops["github.pull.approve"]; !o.Critical {
		t.Fatalf("pull.approve %+v", o)
	}
}

// An agent that reads the list can tell its user before the sign-in that a company's administrator may have to approve, and
// what the service will ask for.
func TestListConnectorsSaysHowToSignIn(t *testing.T) {
	w := newWorld(t)
	w.q(func(q *store.Queries) error {
		return q.BrokerHello(w.ctx, store.BrokerHelloParams{Version: "v1.2.3", StateDigest: []byte{1},
			Manifests: json.RawMessage(`[{"id":"microsoft","version":"1.0.0","digest":"AA=="},{"id":"linear","version":"1.0.0","digest":"AA=="},{"id":"telegram","version":"1.0.0","digest":"AA=="}]`), StoreMode: "local",
			Now: time.Now(), WorkspaceID: string(w.wsp), ID: string(w.broker.brk)})
	})
	res, err := w.admin.ListConnectors(w.as(), gen.ListConnectorsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	said := map[string]int{}
	for _, it := range res.(gen.ListConnectors200JSONResponse).Items {
		if it.SignIns == nil {
			continue
		}
		said[it.Connector] = len(*it.SignIns)
		for _, s := range *it.SignIns {
			if admin := s.AdminMayHaveToApprove != nil && *s.AdminMayHaveToApprove; admin != (it.Connector == "microsoft") || len(s.AsksFor) == 0 || (s.Before != nil) != admin {
				t.Errorf("%s: %+v", it.Connector, s)
			}
		}
	}
	if said["microsoft"] != 1 || said["linear"] != 2 || len(said) != 2 { // a Telegram bot has a token, no sign-in
		t.Errorf("ways to sign in: %v", said)
	}
}

// The list names the broker groups, those without a connector too, and whether a group takes only confirmed creates:
// what the new-connection form needs, read by a member who may not list brokers.
func TestListConnectorsNamesTheGroups(t *testing.T) {
	w := newWorld(t)
	for _, tc := range []struct {
		mode    string
		offline bool
		want    bool
	}{{brokerlocal.ModeRemote, false, false}, {brokerlocal.ModeConfirmed, false, true}, {brokerlocal.ModeLocal, false, false},
		{brokerlocal.ModeConfirmed, true, false}} {
		w.broker.mu.Lock()
		w.broker.mgmt.Mode, w.broker.online = tc.mode, !tc.offline
		w.broker.mu.Unlock()
		res, err := w.admin.ListConnectors(w.as(), gen.ListConnectorsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		list := res.(gen.ListConnectors200JSONResponse)
		if len(list.Items) != 0 || len(list.BrokerGroups) != 1 || list.BrokerGroups[0].Name != "default" || list.BrokerGroups[0].Id == "" ||
			list.BrokerGroups[0].ConfirmationRequired != tc.want {
			t.Errorf("mode %s, offline %v: %+v", tc.mode, tc.offline, list)
		}
	}
}

func TestCreatePersonalConnectionBindsTheOwner(t *testing.T) {
	w := newWorld(t)
	personal := gen.ConnectionCreateScopePersonal
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "mine", Scope: &personal}})
	if err != nil {
		t.Fatal(err)
	}
	c := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	rec := w.broker.records[c.Id]
	if rec.Scope != brokerlocal.ScopePersonal || rec.Owner != string(w.owner) ||
		len(rec.Ceiling.RootPrincipals) != 1 || rec.Ceiling.RootPrincipals[0] != rec.Owner {
		t.Fatalf("record %+v", rec)
	}
}

// A connection's owner is named on GET and list (owner_name), so a viewer who isn't the owner reads whose account a
// person's connection acts as (06 Identity probe); a shared connection without an owner names nobody.
func TestConnectionNamesItsOwner(t *testing.T) {
	w := newWorld(t)
	personal := gen.ConnectionCreateScopePersonal
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "mine", Scope: &personal}}); err != nil {
		t.Fatal(err)
	}
	w.create("work", gen.ShortcutReadOnly, nil)
	if got := w.get("mine"); got.OwnerName == nil || *got.OwnerName == "" {
		t.Fatalf("owner_name: %v", got.OwnerName)
	}
	res, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range res.(gen.ListConnections200JSONResponse).Items {
		if (c.Owner != nil) != (c.OwnerName != nil) {
			t.Fatalf("%s: owner %v, owner_name %v", c.Label, c.Owner, c.OwnerName)
		}
	}
}

func TestCreateConnectionRefusals(t *testing.T) {
	w := newWorld(t)
	for _, c := range []struct {
		name string
		body gen.ConnectionCreate
		code problem.Code
	}{
		{"bad label", gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "-x"}, problem.InvalidInput},
		{"upper-case label", gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "Work"}, problem.InvalidInput},
		{"label with a dot", gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "work.gh"}, problem.InvalidInput},
		{"connection id as label", gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: ids.New(ids.PrefixConnection)}, problem.InvalidInput},
		{"unknown connector", gen.ConnectionCreate{BrokerGroup: "default", Connector: "nope", Label: "a"}, problem.InvalidInput},
		{"unknown group", gen.ConnectionCreate{BrokerGroup: "nope", Connector: "github", Label: "a"}, problem.NotFound},
		{"owner of a shared connection", gen.ConnectionCreate{BrokerGroup: "default", Connector: "github", Label: "a", Owner: ptr("usr_x")}, problem.InvalidInput},
	} {
		_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &c.body})
		if kelso.CodeOf(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	w.broker.Disconnect(w.wsp, w.broker.brk)
	_, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "offline"}})
	if kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Fatalf("offline: %v", err)
	}
	if len(w.events()) != 0 {
		t.Fatalf("audit %v", w.events())
	}
}

func ptr[T any](v T) *T { return &v }

func TestNarrowOnlyNarrows(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	narrower := *c.StoredCeiling
	narrower.Ops = []string{"issues.*"}
	res, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &narrower})
	if err != nil {
		t.Fatal(err)
	}
	if got := gen.Connection(res.(gen.NarrowConnectionCeiling200JSONResponse)); len(got.StoredCeiling.Ops) != 1 ||
		w.broker.records[c.Id].Ceiling.Ops[0] != "issues.*" {
		t.Fatalf("%+v", got.StoredCeiling)
	}
	wider := narrower
	wider.Access = gen.CeilingAccessReadWrite
	_, err = w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &wider})
	var ke *kelso.Error
	if kelso.CodeOf(err) != problem.InvalidInput || !asErr(err, &ke) || ke.Refusal != brokerlocal.CodeWideningRequiresLocal ||
		!strings.HasSuffix(ke.Detail, "kelso-broker ceiling apply --connection "+c.Id+" --allow-changes") ||
		!strings.Contains(ke.Detail, "file uploads") || !strings.Contains(ke.Detail, "--file FILE") {
		t.Fatalf("widening: %v", err)
	}
	// The flag doesn't raise a rate: that takes the whole ceiling from a file.
	faster := narrower
	faster.Rate.Rps++
	_, err = w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &faster})
	if !asErr(err, &ke) || !strings.HasSuffix(ke.Detail, "kelso-broker ceiling apply --connection "+c.Id+" --file FILE") {
		t.Fatalf("a higher rate: %v", err)
	}
	// A stale If-Match is a conflict.
	_, err = w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &narrower,
		Params: gen.NarrowConnectionCeilingParams{IfMatch: ptr(`"00"`)}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("if-match: %v", err)
	}
}

// A connection made over the tunnel is clipped to the broker's creation cap, which sets files and max_file_bytes
// (kelso-broker join). The stored ceiling the API shows carries them, so sending it back with one field lowered
// narrows; the file fields the request leaves as they were are kept at the broker.
func TestNarrowKeepsFileFields(t *testing.T) {
	w := newWorld(t)
	limit := brokerlocal.DefaultCreationCap()
	n := uint64(25 << 20)
	limit.Files, limit.MaxFileBytes = brokerlocal.TierRead, &n
	w.broker.creationCap = &limit
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if c.StoredCeiling.MaxFileBytes == nil || *c.StoredCeiling.MaxFileBytes != int64(n) || c.StoredCeiling.Files == nil ||
		*c.StoredCeiling.Files != gen.CeilingFilesRead {
		t.Fatalf("stored %+v", c.StoredCeiling)
	}
	narrower := *c.StoredCeiling
	narrower.Rate.Rps = 1
	if _, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &narrower}); err != nil {
		t.Fatal(err)
	}
	rec := w.broker.records[c.Id].Ceiling
	if rec.Rate.RPS != 1 || rec.MaxFileBytes == nil || *rec.MaxFileBytes != n || rec.Files != brokerlocal.TierRead {
		t.Fatalf("record %+v", rec)
	}
	// Lowering max_file_bytes and files narrows; raising max_file_bytes or dropping it (the manifest's cap) widens.
	smaller := narrower
	smaller.MaxFileBytes = ptr(int64(1 << 20))
	if _, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &smaller}); err != nil {
		t.Fatal(err)
	}
	for name, mut := range map[string]func(*gen.Ceiling){
		"raised":  func(c *gen.Ceiling) { c.MaxFileBytes = ptr(int64(2 << 20)) },
		"dropped": func(c *gen.Ceiling) { c.MaxFileBytes = nil },
		"upload":  func(c *gen.Ceiling) { c.Files = ptr(gen.CeilingFilesAllow) },
	} {
		wider := smaller
		mut(&wider)
		_, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &wider})
		var ke *kelso.Error
		if !asErr(err, &ke) || ke.Refusal != brokerlocal.CodeWideningRequiresLocal {
			t.Fatalf("%s: %v", name, err)
		}
	}
	off := smaller
	off.Files = ptr(gen.CeilingFilesDeny)
	if _, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work", Body: &off}); err != nil ||
		w.broker.records[c.Id].Ceiling.Files != brokerlocal.TierDeny {
		t.Fatalf("files off: %v", err)
	}
}

func asErr(err error, target **kelso.Error) bool {
	return errors.As(err, target)
}

func TestDisableAndRemove(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	res, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"})
	if err != nil || res.(gen.DisableConnection200JSONResponse).Status != gen.ConnectionStatusDisabled ||
		w.broker.records[c.Id].Status != brokerlocal.StatusDisabled {
		t.Fatalf("%v %v", res, err)
	}
	// Removal works with the broker offline.
	w.broker.Disconnect(w.wsp, w.broker.brk)
	if _, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	// Its page still reads (status removed, with the host command); every change refuses it.
	if got, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"}); err != nil ||
		got.(gen.GetConnection200JSONResponse).Body.Status != gen.ConnectionStatusRemoved {
		t.Fatalf("removed: %v %v", got, err)
	}
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("disable a removed connection: %v", err)
	}
	w.broker.online = true
	// The label stays reserved: a new connection must not inherit policy entries or token grants naming it.
	_, err = w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "work", Shortcut: ptrShortcut(gen.ShortcutTrustedWrites)}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("reusing a removed label: %v", err)
	}
	if l, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{}); err != nil ||
		len(l.(gen.ListConnections200JSONResponse).Items) != 0 {
		t.Fatalf("list %v %v", l, err)
	}
	w.create("work-2", gen.ShortcutReadOnly, nil)
}

func ptrShortcut(p gen.Shortcut) *gen.Shortcut { return &p }

// A rename moves the label; the old label stays reserved to the connection.
func TestRenameConnection(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.create("other", gen.ShortcutReadOnly, nil)
	rename := func(ref, label string) (gen.Connection, error) {
		res, err := w.admin.RenameConnection(w.as(), gen.RenameConnectionRequestObject{Connection: ref,
			Body: &gen.RenameConnectionJSONRequestBody{Label: label}})
		if err != nil {
			return gen.Connection{}, err
		}
		return gen.Connection(res.(gen.RenameConnection200JSONResponse)), nil
	}
	got, err := rename("work", "work-github")
	if err != nil || got.Label != "work-github" || got.Id != c.Id {
		t.Fatalf("rename: %+v %v", got, err)
	}
	if ev := w.events(); ev[len(ev)-1] != "connection.renamed" {
		t.Fatalf("audit %v", ev)
	}
	// The old label resolves to nothing, and nobody may take it: not a new connection, not another rename.
	if _, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("old label: %v", err)
	}
	_, err = w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "work", Shortcut: ptrShortcut(gen.ShortcutReadOnly)}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("create with a retired label: %v", err)
	}
	if _, err := rename("other", "work"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("rename to a retired label: %v", err)
	}
	if _, err := rename("other", "work-github"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("rename to a label in use: %v", err)
	}
	if _, err := rename("other", "Bad label"); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("bad label: %v", err)
	}
	if _, err := rename("work-github", "gh"); err != nil {
		t.Fatal(err)
	}
	// A connection may take back a label it held; others still may not.
	if got, err := rename("gh", "work"); err != nil || got.Label != "work" {
		t.Fatalf("back to its own former label: %+v %v", got, err)
	}
	if _, err := rename("other", "gh"); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("another connection took a retired label: %v", err)
	}
}

// A change set's connection gets the id it has had since the proposal, at the broker too: the set's policy holds rules
// for that id.
func TestCreateConnectionTakesTheSetsID(t *testing.T) {
	w := newWorld(t)
	id := core.ConnectionID(ids.New(ids.PrefixConnection))
	res, err := w.admin.CreateConnection(core.WithCreatedID(w.as(), id), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "github", Label: "work", Shortcut: ptrShortcut(gen.ShortcutReadOnly)}})
	if err != nil {
		t.Fatal(err)
	}
	if got := res.(gen.CreateConnection201JSONResponse).Id; got != string(id) {
		t.Fatalf("created %s, want %s", got, id)
	}
	if _, ok := w.broker.records[string(id)]; !ok {
		t.Fatalf("the broker has %v", w.broker.records)
	}
}

// An account another connection of the broker holds: the refusal names that connection and the one host command that
// frees the account, first for an active holder, then for one removed here (the broker keeps blocking with it until
// the host deletes it). The removed connection's page carries the same command.
func TestPinnedAccountRefusalNamesTheHolder(t *testing.T) {
	w := newWorld(t)
	first := w.create("work", gen.ShortcutReadOnly, nil)
	w.create("work-2", gen.ShortcutReadOnly, nil)
	put := func(label string) error {
		target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: label})
		if err != nil {
			t.Fatal(err)
		}
		sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
		_, err = w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: label,
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: target.(gen.GetSealTarget200JSONResponse).Broker, Op: gen.Put,
				Slot: "default", Sealed: sealed, Number: testNumber}})
		return err
	}
	if err := put("work"); err != nil {
		t.Fatal(err)
	}
	w.broker.pinned = true
	var ke *kelso.Error
	err := put("work-2")
	if !asErr(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalAccountPinnedElsewhere ||
		!strings.Contains(ke.Detail, "Held by work ("+first.Id+")") || !strings.Contains(ke.Detail, "--allow-shared-account=true") {
		t.Fatalf("live holder: %v", err)
	}
	free := "kelso-broker connection delete --connection " + first.Id
	if !strings.Contains(ke.Detail, "work ("+first.Id+"): remove it here, then free it on the broker host with "+free) {
		t.Fatalf("live holder command: %s", ke.Detail)
	}
	// Removed here (the fake broker is offline so its record report doesn't replace the row's account): disabled at
	// the broker, which still blocks; only the host's delete frees the account.
	w.broker.Disconnect(w.wsp, w.broker.brk)
	if _, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	w.broker.online = true
	err = put("work-2")
	if !asErr(err, &ke) || !strings.Contains(ke.Detail, "Still held at the broker by work ("+first.Id+
		") (removed here): free it on the broker host with "+free) {
		t.Fatalf("removed holder: %v", err)
	}
	got, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: first.Id})
	if err != nil {
		t.Fatal(err)
	}
	if v := got.(gen.GetConnection200JSONResponse).Body; v.Status != gen.ConnectionStatusRemoved || v.LocalDeleteCommand == nil ||
		*v.LocalDeleteCommand != free {
		t.Fatalf("removed connection: %+v", v)
	}
}

// A check that finds the account on another connection says in the health view which one, to whom that one is visible.
func TestCheckNamesWhoHoldsTheAccount(t *testing.T) {
	w := newWorld(t)
	first := w.create("work", gen.ShortcutReadOnly, nil)
	second := w.create("work-2", gen.ShortcutReadOnly, nil)
	check := func(label string) {
		t.Helper()
		if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: label}); err != nil {
			t.Fatal(err)
		}
	}
	check("work")
	w.broker.mu.Lock()
	w.broker.checkRefusal = grant.RefusalAccountPinnedElsewhere
	w.broker.mu.Unlock()
	check("work-2")
	r := w.health("work-2")
	if len(r.Issues) != 1 || r.Issues[0].Help == nil || !strings.Contains(*r.Issues[0].Help, "Held by work ("+first.Id+")") {
		t.Fatalf("%+v", r.Issues)
	}
	// Somebody who sees only the connection itself learns that there is another one, not which.
	p, _ := core.PrincipalFrom(w.as())
	p.Constraints.Connections = []string{second.Id}
	res, err := w.admin.GetConnectionHealth(core.WithPrincipal(w.ctx, p), gen.GetConnectionHealthRequestObject{Connection: "work-2"})
	if err != nil {
		t.Fatal(err)
	}
	if h := res.(gen.GetConnectionHealth200JSONResponse).Issues[0].Help; h == nil || strings.Contains(*h, first.Id) || strings.Contains(*h, "Held by work") {
		t.Fatalf("to somebody who may not see it: %v", h)
	}
}

// Check now: the broker probes the stored credential; the outcome (ok with the account, failing with the refusal)
// becomes the connection's health with the time of the check, and a refusal is the outcome, not an error.
func TestCheckConnectionRecordsHealth(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if got := w.get("work"); got.Health != "unknown" || got.HealthCheckedAt != nil {
		t.Fatalf("a new connection: %s %v", got.Health, got.HealthCheckedAt)
	}
	check := func() gen.Connection {
		t.Helper()
		out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		return gen.Connection(out.(gen.CheckConnection200JSONResponse))
	}
	got := check()
	if got.Health != "ok" || got.HealthCheckedAt == nil || got.HealthCode != nil || got.AccountLabel == nil || *got.AccountLabel != "octocat" ||
		got.AccountKind == nil || *got.AccountKind != gen.ConnectionAccountKindBot || got.AccountContext == nil || *got.AccountContext != "Acme" ||
		got.AccountAdmin != nil {
		t.Fatalf("checked: %+v", got)
	}
	if g := w.broker.grants[len(w.broker.grants)-1]; g.Con != c.Id || g.Act.Op != "check" || g.Act.Slot != "default" {
		t.Fatalf("grant %+v", g.Act)
	}
	if ev := w.events(); ev[len(ev)-1] != "connection.checked" {
		t.Fatalf("audit %v", ev)
	}
	// Within the check interval a click answers the last result without asking the broker again.
	w.broker.mu.Lock()
	w.broker.checkRefusal = grant.RefusalChangeRequired
	w.broker.mu.Unlock()
	grants, events := len(w.broker.grants), len(w.events())
	w.clock.Advance(admin.CheckInterval - time.Second)
	if got := check(); got.Health != "ok" || len(w.broker.grants) != grants || len(w.events()) != events {
		t.Fatalf("a repeated check probed again: %s, %d grants, %d events", got.Health, len(w.broker.grants)-grants, len(w.events())-events)
	}
	w.clock.Advance(time.Second)
	if got := check(); got.Health != "failing" || got.HealthCode == nil || *got.HealthCode != grant.RefusalChangeRequired {
		t.Fatalf("refused check: %+v %v", got.Health, got.HealthCode)
	}
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work",
		Body: &gen.CheckConnectionJSONRequestBody{Slot: ptr("app")}}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("app slot: %v", err)
	}
}

// What the broker did with a credential is logged also when the admin's browser went away while it worked: a stored
// credential, a check and a completed OAuth flow.
func TestCredentialActionsAreAuditedWhenTheCallerIsGone(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	begun, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	state := strings.TrimPrefix(begun.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	for _, c := range []struct {
		event, account string
		run            func(ctx context.Context)
	}{
		{"connection.credential_put", "1234", func(ctx context.Context) {
			_, _ = w.admin.PutConnectionCredential(ctx, gen.PutConnectionCredentialRequestObject{Connection: "work",
				Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}})
		}},
		{"connection.checked", "1234", func(ctx context.Context) {
			_, _ = w.admin.CheckConnection(ctx, gen.CheckConnectionRequestObject{Connection: "work"})
		}},
		{"connection.oauth_completed", "5678", func(ctx context.Context) {
			_, _ = w.admin.OauthCallback(ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("code")}})
		}},
	} {
		if c.event == "connection.checked" {
			w.clock.Advance(admin.CheckInterval) // the credential just stored counts as a check: one right after asks nobody
		}
		before := len(w.events())
		ctx, leave := context.WithCancel(w.as())
		w.broker.answered = leave
		c.run(ctx)
		w.broker.answered = nil
		if got := w.events()[before:]; ctx.Err() == nil || len(got) != 1 || got[0] != c.event {
			t.Errorf("%s: logged %v", c.event, got)
		}
		var row store.Connection
		w.q(func(q *store.Queries) (err error) {
			rows, err := q.ConnectionGet(w.ctx, string(w.wsp), "work")
			row = rows[0]
			return err
		})
		if row.AccountID == nil || *row.AccountID != c.account || row.HealthCheckedAt == nil ||
			!row.HealthCheckedAt.Equal(w.clock.Now().Truncate(time.Microsecond)) {
			t.Errorf("%s: the account isn't stored: %v, checked %v, now %v", c.event, row.AccountID, row.HealthCheckedAt, w.clock.Now())
		}
		leave()
	}
}

// The scopes the broker returns for the default slot's credential decide which ops agents are offered, so each check and
// sign-in of a newer credential replaces the stored ones, and a pasted token, which has none, clears them.
func TestCheckConnectionRecordsScopes(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.run = 1
	for i, want := range [][]string{{"read"}, {"read", "write"}, {}, nil, {"read"}} {
		w.broker.mu.Lock()
		w.broker.checkScopes = want
		w.broker.revision++
		if i == 4 { // the broker was restored from a backup and connected again
			w.broker.run, w.broker.revision = 2, 1
		}
		w.broker.mu.Unlock()
		if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"}); err != nil {
			t.Fatal(err)
		}
		w.clock.Advance(admin.CheckInterval)
		c, err := routing.NewConnections(w.st.WithWorkspace).Get(w.ctx, w.wsp, "work")
		if err != nil {
			t.Fatal(err)
		}
		if (c.Scopes == nil) != (want == nil) || !slices.Equal(c.Scopes, want) {
			t.Fatalf("the catalog sees %#v, want %#v", c.Scopes, want)
		}
	}
}

// Check now with a broker that is connected but doesn't answer: after the check timeout, not the credential
// timeout, the outcome is offline (broker_unavailable), recorded as the connection's health, and not an error.
func TestCheckConnectionBrokerSilentIsOffline(t *testing.T) {
	w := newWorldWith(t, func(c *admin.Config) { c.CheckTimeout = 100 * time.Millisecond })
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.mu.Lock()
	w.broker.checkHangs = true
	w.broker.mu.Unlock()
	start := time.Now()
	out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Fatalf("the check waited %s", d)
	}
	got := gen.Connection(out.(gen.CheckConnection200JSONResponse))
	if got.Health != "offline" || got.HealthCode == nil || *got.HealthCode != string(problem.BrokerUnavailable) || got.HealthCheckedAt == nil {
		t.Fatalf("a silent broker: %+v %v", got.Health, got.HealthCode)
	}
	if ev := w.events(); ev[len(ev)-1] != "connection.checked" {
		t.Fatalf("audit %v", ev)
	}
}

// Check now waits its --check-timeout even when that is longer than a credential action's 30 s, so a mail
// connection with a longer sign_in_timeout gets the probe's answer (32 Settings).
func TestCheckTimeoutLongerThanCredentialTimeout(t *testing.T) {
	w := newWorldWith(t, func(c *admin.Config) { c.CheckTimeout = 45 * time.Second })
	w.create("work", gen.ShortcutReadOnly, nil)
	if _, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"}); err != nil {
		t.Fatal(err)
	}
	w.broker.mu.Lock()
	defer w.broker.mu.Unlock()
	if n := len(w.broker.waits); n == 0 || w.broker.waits[n-1] < 40*time.Second {
		t.Fatalf("the check's waits %v, want about 45s", w.broker.waits)
	}
	// The broker bounds a request by its grant's lim.tmo (30 s when it has none), so the grant carries the wait:
	// without it the broker would end a slow probe at 30 s, and the owner would read account_probe_failed.
	g := w.broker.grants[len(w.broker.grants)-1]
	if g.Lim == nil || g.Lim.Tmo == nil || *g.Lim.Tmo != 45_000 {
		t.Fatalf("the check's grant limits %+v, want tmo 45000", g.Lim)
	}
}

// The workspace settings show the gateway's check timeout, which the admin page's Check now waits on (plus a
// margin): the default, or --check-timeout when set.
func TestWorkspaceSettingsShowCheckTimeout(t *testing.T) {
	for _, tc := range []struct {
		set  time.Duration
		want int
	}{{0, int(admin.DefaultCheckTimeout.Milliseconds())}, {90 * time.Second, 90_000}} {
		w := newWorldWith(t, func(c *admin.Config) { c.CheckTimeout = tc.set })
		s, err := w.admin.GetWorkspaceSettings(w.as(), gen.GetWorkspaceSettingsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		if got := s.(gen.GetWorkspaceSettings200JSONResponse).CheckTimeoutMs; got == nil || *got != tc.want {
			t.Fatalf("check-timeout %s: check_timeout_ms %v, want %d", tc.set, got, tc.want)
		}
	}
}

// An administrator's token (a Mattermost system admin) is a warning on the connection, and only while the probe says
// so: nothing is refused.
func TestCheckConnectionShowsAnAdminToken(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	check := func() gen.Connection {
		t.Helper()
		out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		return gen.Connection(out.(gen.CheckConnection200JSONResponse))
	}
	w.broker.mu.Lock()
	w.broker.checkAdmin = true
	w.broker.mu.Unlock()
	if got := check(); got.AccountAdmin == nil || !*got.AccountAdmin || got.Health != "ok" {
		t.Fatalf("an admin's token: %v %s", got.AccountAdmin, got.Health)
	}
	if got := w.get("work"); got.AccountAdmin == nil || !*got.AccountAdmin {
		t.Fatalf("the connection: %v", got.AccountAdmin)
	}
	w.broker.mu.Lock()
	w.broker.checkAdmin = false
	w.broker.mu.Unlock()
	w.clock.Advance(admin.CheckInterval)
	if got := check(); got.AccountAdmin != nil || got.Health != "ok" {
		t.Fatalf("no longer an admin: %v %s", got.AccountAdmin, got.Health)
	}
}

// RFC 9207: the callback's iss reaches the broker with the code, which compares it with the issuer it signed in
// with.
func TestOAuthCallbackPassesTheIssuer(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	begin := func() string {
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	}
	loc := func(iss string) string {
		t.Helper()
		r, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
			State: begin(), Code: ptr("iss"), Iss: ptr(iss)}})
		if err != nil {
			return err.Error()
		}
		out, ok := r.(gen.OauthCallback303Response)
		if !ok || out.Headers.Location == nil {
			t.Fatalf("answer %T", r)
		}
		return *out.Headers.Location
	}
	if got := loc("https://auth.fakes.test"); !strings.Contains(got, "result=connected") {
		t.Fatalf("with the issuer: %s", got)
	}
	if got := loc("https://elsewhere.example"); strings.Contains(got, "result=connected") {
		t.Fatalf("another issuer connected: %s", got)
	}
}

// A sign-in that pins a person's account on a shared connection is audited (connection.person_token_shared) at
// the callback, which has no signed-in caller, with the flow's starter as the actor.
func TestOAuthCallbackAuditsASharedPersonToken(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	state := strings.TrimPrefix(res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
		State: state, Code: ptr("person")}}); err != nil {
		t.Fatal(err)
	}
	var found bool
	for _, e := range w.audit.Entries() {
		if e.Event == "connection.person_token_shared" {
			found = true
			if e.Fields["actor"] != string(w.owner) {
				t.Fatalf("actor %q, want the flow's starter %q", e.Fields["actor"], w.owner)
			}
		}
	}
	if !found {
		t.Fatalf("not audited: %v", w.events())
	}
}

// A shared connection whose probe finds a person's account (14 Shared and personal connections) is
// marked on its view and its health report, and the probe's outcome is audited, until the workspace allows shared
// person accounts (a setting changed with a step-up at the HTTP layer, audited with its values).
func TestCheckConnectionRefusesASharedPersonToken(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.mu.Lock()
	w.broker.checkKind = "person"
	w.broker.mu.Unlock()
	out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if got := gen.Connection(out.(gen.CheckConnection200JSONResponse)); got.PersonTokenShared == nil || !*got.PersonTokenShared ||
		got.Health != "ok" {
		t.Fatalf("checked: %v %s", got.PersonTokenShared, got.Health)
	}
	if !slices.Contains(w.events(), "connection.person_token_shared") {
		t.Fatalf("audit %v", w.events())
	}
	got := w.get("work")
	if got.PersonTokenShared == nil || got.State == nil || *got.State != gen.ConnectionStateUnavailable {
		t.Fatalf("the connection: %v %v", got.PersonTokenShared, got.State)
	}
	hr, err := w.admin.GetConnectionHealth(w.as(), gen.GetConnectionHealthRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	r := gen.ConnectionHealthReport(hr.(gen.GetConnectionHealth200JSONResponse))
	if len(r.Issues) == 0 || r.Issues[0].Code != gen.ConnectionHealthIssueCodePersonTokenShared || r.Issues[0].Severity != gen.Error ||
		r.Issues[0].Fix.Action != gen.ConnectionHealthFixActionWorkspaceSetting || r.State != gen.ConnectionHealthReportStateFailing {
		t.Fatalf("health %+v", r)
	}

	if s, err := w.admin.GetWorkspaceSettings(w.as(), gen.GetWorkspaceSettingsRequestObject{}); err != nil ||
		s.(gen.GetWorkspaceSettings200JSONResponse).SharedPersonAccounts {
		t.Fatalf("settings %+v %v", s, err)
	}
	if _, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("no body: %v", err)
	}
	// admin:connections is also a member's (personal connections): only an admin or owner changes the setting,
	// as themself.
	yes := true
	for _, p := range []core.Principal{
		{Workspace: w.wsp, ID: "usr_member", Kind: ids.KindUser, Roles: []string{"member"}, Scopes: roleScopes("member"),
			Chain: core.Chain{IDs: []core.PrincipalID{"usr_member"}}},
		{Workspace: w.wsp, ID: "agt_x", Kind: ids.KindAgent, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
			Chain: core.Chain{IDs: []core.PrincipalID{w.owner, "agt_x"}}},
	} {
		if _, err := w.admin.UpdateWorkspaceSettings(core.WithPrincipal(w.ctx, p), gen.UpdateWorkspaceSettingsRequestObject{
			Body: &gen.WorkspaceSettingsUpdate{SharedPersonAccounts: &yes}}); kelso.CodeOf(err) != problem.LevelRequired {
			t.Fatalf("%s %v: %v", p.ID, p.Roles, err)
		}
	}
	set := func(on bool) {
		t.Helper()
		s, err := w.admin.UpdateWorkspaceSettings(w.as(), gen.UpdateWorkspaceSettingsRequestObject{
			Body: &gen.WorkspaceSettingsUpdate{SharedPersonAccounts: &on}})
		if err != nil || s.(gen.UpdateWorkspaceSettings200JSONResponse).SharedPersonAccounts != on {
			t.Fatalf("set %v: %+v %v", on, s, err)
		}
	}
	set(true)
	if ev := w.events(); ev[len(ev)-1] != "workspace.settings_changed" {
		t.Fatalf("audit %v", ev)
	}
	n := len(w.events())
	set(true) // no change, no entry
	if len(w.events()) != n {
		t.Fatalf("an unchanged setting was audited: %v", w.events()[n:])
	}
	if got := w.get("work"); got.PersonTokenShared != nil || *got.State == gen.ConnectionStateUnavailable {
		t.Fatalf("allowed: %v %v", got.PersonTokenShared, *got.State)
	}
	set(false)
	if got := w.get("work"); got.PersonTokenShared == nil {
		t.Fatal("refused again: not marked")
	}
}

// A credential typed before the connection moved: the refusal says what happened and what to do, for both kinds of slot.
func TestCredentialSealedForAnotherServer(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.sealMismatch = true
	for _, slot := range []string{"default", "app"} {
		_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: slot,
				Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}})
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalSealMismatch ||
			!strings.Contains(ke.Detail, "enter the credential again") {
			t.Errorf("slot %s: %v", slot, err)
		}
		// A CLI that seals without the destination is refused every time: the message must not send its user round in
		// circles.
		if !strings.Contains(ke.Detail, "kelso CLI is older than the gateway") || !strings.Contains(ke.Detail, "kelso version") {
			t.Errorf("slot %s: nothing about an old CLI: %v", slot, err)
		}
	}
}

// An entry that came before or was overtaken: the person is told to look first, because another one may be in place, and nothing
// about servers or versions.
func TestCredentialEntryUsedBefore(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.entryUsed = true
	_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: "default",
			Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}})
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalEntryUsed ||
		!strings.Contains(ke.Detail, "enter the credential again if you still want this one") || strings.Contains(ke.Detail, "CLI") {
		t.Errorf("%v", err)
	}
}

// The refusal says what to do, and nothing of numbers, which a person never sees.
func TestCredentialThatTookTooLongSaysWhatToDo(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	w.broker.entryEnded = true
	_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: "default",
			Sealed: base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16)), Number: testNumber}})
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalEntryEnded ||
		!strings.Contains(ke.Detail, "took too long") || strings.Contains(ke.Detail, "number") {
		t.Errorf("%v", err)
	}
}

// Everything that would refuse the credential refuses the seal target, before anybody types it. Whoever may not put one asks
// the broker for nothing, because a new number can end somebody else's.
func TestSealTargetIsRefusedWhereTheCredentialIs(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	target := func(ctx context.Context, slot string) error {
		_, err := w.admin.GetSealTarget(ctx, gen.GetSealTargetRequestObject{Connection: "work", Params: gen.GetSealTargetParams{Slot: &slot}})
		return err
	}
	if err := target(w.as(), "app"); err != nil || !slices.Equal(w.broker.numbered, []string{c.Id + " app"}) {
		t.Fatalf("%v, asked for %q", err, w.broker.numbered)
	}
	w.broker.numbered = nil
	id := core.PrincipalID(ids.New(ids.PrefixUser))
	member := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: id, Kind: ids.KindUser, Roles: []string{"member"},
		Scopes: roleScopes("member"), Chain: core.Chain{IDs: []core.PrincipalID{id}}})
	if err := target(w.as(), "stream"); kelso.CodeOf(err) != problem.InvalidInput {
		t.Errorf("a slot the connector doesn't have: %v", err)
	}
	if err := target(member, "default"); kelso.CodeOf(err) != problem.LevelRequired {
		t.Errorf("a member, for a shared connection: %v", err)
	}
	if len(w.broker.numbered) != 0 {
		t.Errorf("the broker was asked for %q", w.broker.numbered)
	}
	w.broker.noNumber = brokerlocal.CodeCeilingLocked
	if err := target(w.as(), "default"); refusal(err) != brokerlocal.CodeCeilingLocked {
		t.Errorf("refused by the broker: %v", err)
	}
	w.broker.noNumber, w.broker.online = "", false
	if err := target(w.as(), "default"); kelso.CodeOf(err) != problem.BrokerUnavailable {
		t.Errorf("an offline broker: %v", err)
	}
}

func TestCredentialPutIsSealedAndGranted(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	tg := target.(gen.GetSealTarget200JSONResponse)
	if tg.Broker != string(w.broker.brk) || tg.Suite != admin.SealSuite || tg.JoinTokenId == "" {
		t.Fatalf("%+v", tg)
	}
	// With the file hosts that get the credential too: the broker opens the blob under the same lines.
	uploads := brokerlocal.FileServers{"default": {{Scheme: "https", Host: "uploads.github.com", PathPrefix: "/"}}}
	if want := w.broker.records[c.Id].Destination(uploads); !slices.Contains(want, "files default https://uploads.github.com/") ||
		!slices.Equal(tg.Destination, want) {
		t.Fatalf("destination %q, the broker's record says %q", tg.Destination, want)
	}
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	res, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}})
	if err != nil {
		t.Fatal(err)
	}
	if md := res.(gen.PutConnectionCredential200JSONResponse); md.AccountId == nil || *md.AccountId != "1234" {
		t.Fatalf("%+v", md)
	}
	// The connection shows the account the broker pinned at once, before its next report.
	if got := w.get("work"); got.AccountId == nil || *got.AccountId != "1234" {
		t.Fatalf("account after put: %+v", got.AccountId)
	}
	g := w.broker.grants[0]
	if g.Con != c.Id || g.Act.Op != "put" || g.Act.Change == "" || g.Chain.Root != string(w.owner) || g.Iss != "https://gw.test" ||
		len(w.broker.held) != 0 {
		t.Fatalf("grant %+v", g)
	}
	for _, c := range []struct {
		name string
		body gen.PutConnectionCredentialJSONRequestBody
		code problem.Code
	}{
		{"other broker", gen.PutConnectionCredentialJSONRequestBody{Broker: "brk_other", Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}, problem.Conflict},
		{"short blob", gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "default", Sealed: "AA"}, problem.InvalidInput},
		{"bad op", gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: "delete", Slot: "default", Sealed: sealed, Number: testNumber}, problem.InvalidInput},
		{"not a slot of the connector", gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "token", Sealed: sealed, Number: testNumber}, problem.InvalidInput},
	} {
		_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work", Body: &c.body})
		if kelso.CodeOf(err) != c.code {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	// A probe that couldn't reach the server: broker_refused endpoint_unreachable, the detail naming the endpoint and
	// how; a detail that isn't short printable text is left out.
	for _, c := range []struct{ detail, want string }{
		{"submission://smtp.example.com:465: connect timeout (no answer in 8s); check the host",
			"The broker could not reach submission://smtp.example.com:465: connect timeout (no answer in 8s); check the host"},
		{"bad\ndetail", grant.RefusalEndpointUnreachable},
	} {
		w.broker.mu.Lock()
		w.broker.unreachable = c.detail
		w.broker.mu.Unlock()
		_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Rotate, Slot: "default", Sealed: sealed, Number: testNumber}})
		var ke *kelso.Error
		if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != grant.RefusalEndpointUnreachable || ke.Detail != c.want {
			t.Fatalf("unreachable %q: %v", c.detail, err)
		}
	}
	w.broker.mu.Lock()
	w.broker.unreachable = ""
	w.broker.mu.Unlock()
	// A connection opened on its broker's host before it had an account: the refusal says how it gets one, or the person is stuck.
	con := c.Id
	w.broker.mu.Lock()
	w.broker.opened = true
	w.broker.mu.Unlock()
	for _, c := range []struct {
		name, want string
		do         func() error
	}{
		{"sign-in", "kelso-broker oauth start --connection " + con, func() error {
			_, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
			return err
		}},
		{"token", "kelso-broker credential set --connection " + con + " --slot default", func() error {
			_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
				Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}})
			return err
		}},
		{"OAuth app", "kelso-broker credential set --connection " + con + " --slot app --client-id CLIENT_ID, then kelso-broker oauth start", func() error {
			_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
				Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "app", Sealed: sealed, Number: testNumber}})
			return err
		}},
	} {
		var ke *kelso.Error
		if err := c.do(); !errors.As(err, &ke) || ke.Refusal != brokerlocal.CodeWideningRequiresLocal || !strings.Contains(ke.Detail, c.want) ||
			strings.Contains(ke.Detail, "read only") { // read only narrows the access alone, so the broker would refuse again
			t.Errorf("%s on an opened connection without an account: %v", c.name, err)
		}
	}
	w.broker.mu.Lock()
	w.broker.opened = false
	w.broker.mu.Unlock()
	// The OAuth app's client id and secret go the same way (sealed together); the connection then shows the client id.
	res, err = w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
		Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: tg.Broker, Op: gen.Put, Slot: "app", Sealed: sealed, Number: testNumber}})
	if err != nil {
		t.Fatal(err)
	}
	if md := res.(gen.PutConnectionCredential200JSONResponse); md.ClientId == nil || *md.ClientId != "Iv1.web" || md.AccountId != nil {
		t.Fatalf("app put: %+v", md)
	}
	if got := w.get("work"); got.AppClientId == nil || *got.AppClientId != "Iv1.web" || got.AccountId == nil || *got.AccountId != "1234" {
		t.Fatalf("after the app put: client %v, account %v", got.AppClientId, got.AccountId)
	}
	// The connection names its connector's slots, so the admin offers the right one.
	if got := w.get("work"); got.CredentialSlots == nil || !slices.Contains(*got.CredentialSlots, "default") {
		t.Fatalf("credential slots %v", got.CredentialSlots)
	}
	// And its connector's setup guide, joined with the manifest: the OAuth variant's kind and scopes, and the token
	// variant with the scopes of the OAuth variant.
	got := w.get("work")
	if got.Setup == nil || len(got.Setup.Variants) != 2 {
		t.Fatalf("setup guide %+v", got.Setup)
	}
	for _, v := range got.Setup.Variants {
		if len(v.Steps) == 0 || v.Title == "" || v.Scopes == nil || !slices.Contains(*v.Scopes, "repo") {
			t.Errorf("setup variant %+v", v)
		}
		if want := map[string]string{"oauth_app": "oauth2", "pat": "bearer"}[v.Variant]; v.Kind != want {
			t.Errorf("setup variant %s: kind %s, want %s", v.Variant, v.Kind, want)
		}
		// The OAuth variant's steps carry the wizard's phases and its troubleshooting; a token variant has neither.
		oauth := v.Kind == "oauth2"
		if (v.Steps[0].Phase != nil) != oauth || (v.Troubleshooting != nil) != oauth {
			t.Errorf("setup variant %s: phase %v, troubleshooting %v", v.Variant, v.Steps[0].Phase, v.Troubleshooting)
		}
		if oauth && (*v.Steps[0].Phase != gen.ConnectorSetupStepPhaseCreate || *v.Steps[len(v.Steps)-1].Phase != gen.ConnectorSetupStepPhaseSignIn ||
			!slices.ContainsFunc(*v.Troubleshooting, func(tr gen.ConnectorSetupTrouble) bool { return tr.When == gen.OauthClientRejected })) {
			t.Errorf("setup variant %s: steps %+v, troubleshooting %+v", v.Variant, v.Steps, *v.Troubleshooting)
		}
	}
}

func TestOAuthCallbackRoutesTheCodeToTheBroker(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	begin := res.(gen.BeginConnectionOAuth200JSONResponse)
	state := strings.TrimPrefix(begin.AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	if begin.Broker != string(w.broker.brk) || !strings.HasPrefix(state, string(w.broker.brk)+"."+c.Id+".") {
		t.Fatalf("%+v", begin)
	}
	// A state that names another broker, an unknown connection or no broker at all is refused without reaching a
	// broker.
	n := len(w.broker.grants)
	for _, forged := range []string{
		"brk_" + strings.Repeat("a", 26) + "." + c.Id + ".forged",
		string(w.broker.brk) + ".con_" + strings.Repeat("a", 26) + ".forged",
		"forged",
	} {
		if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
			State: forged, Code: ptr("code")}}); kelso.CodeOf(err) != problem.OAuthStateUnknown {
			t.Fatalf("forged %s: %v", forged, err)
		}
	}
	if len(w.broker.grants) != n {
		t.Fatal("a forged state reached the broker")
	}
	// A well-formed state for a connection the named broker holds goes to that broker, which alone knows whether it
	// began the flow (06 State routing: the local operator may have, with `kelso-broker oauth start`). Here it
	// didn't, and refuses; the grant's chain is the broker itself, since no gateway principal began the flow.
	audited := len(w.events())
	if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
		State: string(w.broker.brk) + "." + c.Id + ".forged", Code: ptr("code")}}); kelso.CodeOf(err) != problem.OAuthStateUnknown {
		t.Fatalf("the broker accepted a state it never handed out, or the refusal says more than oauth_state_unknown: %v", err)
	}
	if len(w.broker.grants) != n+1 || w.broker.grants[n].Chain.Root != string(w.broker.brk) {
		t.Fatalf("grants %d, chain %+v", len(w.broker.grants), w.broker.grants[len(w.broker.grants)-1].Chain)
	}
	// The anonymous caller's refusals leave no audit entry (the log is append-only), and a callback without a code
	// or with the provider's error never reaches the broker.
	if got := w.events(); len(got) != audited {
		t.Fatalf("a forged callback was audited: %v", got[audited:])
	}
	for _, p := range []gen.OauthCallbackParams{
		{State: string(w.broker.brk) + "." + c.Id + ".forged"},
		{State: string(w.broker.brk) + "." + c.Id + ".forged", Code: ptr(strings.Repeat("c", 5000))},
		{State: string(w.broker.brk) + "." + c.Id + ".forged", Error: ptr("access_denied")},
	} {
		_, _ = w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: p})
	}
	if len(w.broker.grants) != n+1 || len(w.events()) != audited {
		t.Fatalf("a callback without a usable code reached the broker (%d grants) or the log (%v)", len(w.broker.grants), w.events())
	}
	if !w.admin.OAuthStateBegun(w.ctx, state) || w.admin.OAuthStateBegun(w.ctx, "forged") ||
		w.admin.OAuthStateBegun(w.ctx, string(w.broker.brk)+"."+c.Id+".forged") {
		t.Fatal("only the state the gateway handed out is begun")
	}
	out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("code")}})
	if err != nil {
		t.Fatal(err)
	}
	if w.admin.OAuthStateBegun(w.ctx, state) {
		t.Fatal("a state is still begun after its callback")
	}
	if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != "/oauth-done?connection="+c.Id+"&result=connected" {
		t.Fatalf("the callback sent the browser to %s", loc)
	}
	if got := w.get("work"); got.AccountId == nil || *got.AccountId != "5678" {
		t.Fatalf("account after OAuth: %+v", got.AccountId)
	}
	g := w.broker.grants[len(w.broker.grants)-1]
	sh := sha256.Sum256([]byte(state))
	if g.Act.Op != "oauth.complete" || string(g.Act.SH) != string(sh[:]) || g.Chain.Root != string(w.owner) {
		t.Fatalf("grant %+v", g)
	}
	if got := w.events(); len(got) != audited+1 || got[audited] != "connection.oauth_completed" {
		t.Fatalf("the completed flow's audit: %v", got[audited:])
	}
	// The entry records the execution as a call entry does, for reconciliation with the broker's receipts.
	f := w.audit.Entries()[audited].Fields
	result, _ := f["result"].(map[string]any)
	if f["grant"] != hex.EncodeToString(g.Gid) || f["call"] != g.Call || result["status"] != "ok" || f["broker"] != string(w.broker.brk) {
		t.Fatalf("the completed flow's audit fields: %v", f)
	}
	if rh, _ := f["receipt"].(string); len(rh) != 64 {
		t.Fatalf("no receipt hash: %v", f)
	}
	// The state is single use: this instance forgets it, and a replay goes to the broker, which consumed it.
	if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("code")}}); err == nil {
		t.Fatal("replay accepted")
	}
	if g := w.broker.grants[len(w.broker.grants)-1]; g.Chain.Root != string(w.broker.brk) {
		t.Fatalf("replay grant chain %+v", g.Chain)
	}
}

// The result page learns why a sign-in failed, from codes only (06 OAuth apps: Errors the setup wizard explains):
// the provider's error parameter classified into a fixed set (never echoed), the broker's refusal of the code
// exchange, and a warning when the service granted fewer scopes than the broker asked for.
func TestOAuthCallbackExplainsWhatWentWrong(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	begin := func() string {
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		return strings.TrimPrefix(res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
	}
	done := "/oauth-done?connection=" + c.Id + "&"
	for _, tc := range []struct {
		code, err *string
		want      string
	}{
		{err: ptr("redirect_uri_mismatch"), want: done + "reason=redirect_uri_mismatch&result=denied"},
		{err: ptr("access_denied"), want: done + "reason=access_denied&result=denied"},
		{err: ptr("invalid_scope"), want: done + "reason=invalid_scope&result=denied"},
		{err: ptr("admin_policy_enforced"), want: done + "reason=app_blocked&result=denied"},
		{err: ptr("<script>alert(1)</script>"), want: done + "reason=provider_error&result=denied"},
		{code: ptr("client"), want: done + "reason=oauth_client_rejected&result=refused"},
		{code: ptr("unreachable"), want: done + "reason=endpoint_unreachable&result=refused"}, // the server only in the flow's record
		{code: ptr("narrow"), want: done + "reason=scopes_missing&result=connected"},
		{code: ptr("code"), want: done + "result=connected"},
	} {
		out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
			State: begin(), Code: tc.code, Error: tc.err}})
		if err != nil {
			t.Fatal(err)
		}
		if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != tc.want {
			t.Errorf("the callback sent the browser to %s, want %s", loc, tc.want)
		}
	}
	// A provider's error for a state this instance didn't hand out names no connection, but still its class.
	out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
		State: string(w.broker.brk) + "." + c.Id + ".elsewhere", Error: ptr("redirect_uri_mismatch")}})
	if err != nil {
		t.Fatal(err)
	}
	if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != "/oauth-done?reason=redirect_uri_mismatch&result=denied" {
		t.Errorf("anonymous: %s", loc)
	}
}

// The principal that began a sign-in reads how it ended by its flow id (getConnectionOAuthFlow, for the CLI): pending
// until the callback, then the result page's codes; nobody else sees it, and an unanswered one expires.
func TestOAuthFlowOutcomeForItsBeginner(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	begin := func() (state, flow string) {
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		r := res.(gen.BeginConnectionOAuth200JSONResponse)
		if r.Flow == nil || !regexp.MustCompile(`^oaf_[A-Za-z0-9_-]{22}$`).MatchString(*r.Flow) || r.ExpiresAt == nil || !r.ExpiresAt.Equal(w.clock.Now().Add(admin.OAuthStateTTL)) {
			t.Fatalf("begin: flow %v, expires %v", r.Flow, r.ExpiresAt)
		}
		if strings.Contains(r.AuthorizeUrl, *r.Flow) {
			t.Fatal("the flow id is not the state")
		}
		return strings.TrimPrefix(r.AuthorizeUrl, "https://auth.fakes.test/authorize?state="), *r.Flow
	}
	status := func(ctx context.Context, con, flow string) (gen.GetConnectionOAuthFlow200JSONResponse, error) {
		res, err := w.admin.GetConnectionOAuthFlow(ctx, gen.GetConnectionOAuthFlowRequestObject{Connection: con, Flow: flow})
		if err != nil {
			return gen.GetConnectionOAuthFlow200JSONResponse{}, err
		}
		return res.(gen.GetConnectionOAuthFlow200JSONResponse), nil
	}
	callback := func(state string, code, perr *string) {
		if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: code, Error: perr}}); err != nil {
			t.Fatal(err)
		}
	}

	state, flow := begin()
	if s, err := status(w.as(), "work", flow); err != nil || s.Status != "pending" || s.Result != nil || s.Connection != c.Id {
		t.Fatalf("before the callback: %+v %v", s, err)
	}
	callback(state, ptr("narrow"), nil)
	s, err := status(w.as(), c.Id, flow)
	if err != nil || s.Status != "done" || *s.Result != "connected" || s.Reason == nil || *s.Reason != "scopes_missing" || s.DoneAt == nil {
		t.Fatalf("after a narrow grant: %+v %v", s, err)
	}
	// Someone else, another connection's path, an unknown flow: not_found alike.
	other := core.WithPrincipal(w.ctx, core.Principal{Workspace: w.wsp, ID: "usr_zzzzzzzzzzzzzzzzzzzzzzzzzz", Kind: ids.KindUser, Roles: []string{"owner"}, Scopes: roleScopes("owner"),
		Chain: core.Chain{IDs: []core.PrincipalID{"usr_zzzzzzzzzzzzzzzzzzzzzzzzzz"}}})
	w.create("other", gen.ShortcutReadOnly, nil)
	for _, tc := range []struct {
		ctx       context.Context
		con, flow string
	}{{other, "work", flow}, {w.as(), "other", flow}, {w.as(), "work", "oaf_AAAAAAAAAAAAAAAAAAAAAA"}} {
		if _, err := status(tc.ctx, tc.con, tc.flow); kelso.CodeOf(err) != problem.NotFound {
			t.Errorf("%s %s: %v, want not_found", tc.con, tc.flow, err)
		}
	}

	// The outcome is recorded once: a replayed callback doesn't change it.
	state, flow = begin()
	callback(state, nil, ptr("redirect_uri_mismatch"))
	callback(state, ptr("code"), nil)
	if s, _ := status(w.as(), "work", flow); *s.Result != "denied" || *s.Reason != "redirect_uri_mismatch" {
		t.Errorf("denied: %+v", s)
	}
	state, flow = begin()
	callback(state, ptr("client"), nil)
	if s, _ := status(w.as(), "work", flow); *s.Result != "refused" || *s.Reason != "oauth_client_rejected" || s.Detail != nil {
		t.Errorf("refused: %+v", s)
	}
	state, flow = begin()
	callback(state, ptr("unreachable"), nil)
	if s, _ := status(w.as(), "work", flow); *s.Reason != "endpoint_unreachable" || s.Detail == nil || *s.Detail != "https://auth.fakes.test: connection refused" {
		t.Errorf("unreachable: %+v", s)
	}

	// Unanswered, it expires with the state; the sweep deletes it OAuthStateTTL later.
	_, flow = begin()
	w.clock.Advance(admin.OAuthStateTTL)
	if s, err := status(w.as(), "work", flow); err != nil || s.Status != "expired" {
		t.Errorf("expired: %+v %v", s, err)
	}
	if n, err := w.admin.SweepOAuthFlows(w.ctx, w.wsp); err != nil || n != 0 {
		t.Errorf("swept %d before the outcome's time: %v", n, err)
	}
	w.clock.Advance(admin.OAuthStateTTL)
	if n, err := w.admin.SweepOAuthFlows(w.ctx, w.wsp); err != nil || n != 5 {
		t.Errorf("sweep: %d %v", n, err)
	}
	if _, err := status(w.as(), "work", flow); kelso.CodeOf(err) != problem.NotFound {
		t.Errorf("swept: %v", err)
	}
}

// Behind several gateway instances, and after a restart, the instance that receives the service's answer records it
// in the flow's row, and the instance the CLI asks reads it: the real reason, scopes_missing included (the row has
// the scopes asked for).
func TestOAuthFlowOutcomeAcrossInstances(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	other, err := admin.New(w.cfg) // another instance, or this one after a restart: none of the first one's memory
	if err != nil {
		t.Fatal(err)
	}
	begin := func() (state, flow string) {
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		r := res.(gen.BeginConnectionOAuth200JSONResponse)
		return strings.TrimPrefix(r.AuthorizeUrl, "https://auth.fakes.test/authorize?state="), *r.Flow
	}
	status := func(a *admin.Admin, flow string) gen.GetConnectionOAuthFlow200JSONResponse {
		res, err := a.GetConnectionOAuthFlow(w.as(), gen.GetConnectionOAuthFlowRequestObject{Connection: "work", Flow: flow})
		if err != nil {
			t.Fatal(err)
		}
		return res.(gen.GetConnectionOAuthFlow200JSONResponse)
	}
	for _, tc := range []struct {
		code, perr     *string
		result, reason string
	}{
		{code: ptr("narrow"), result: "connected", reason: "scopes_missing"},
		{code: ptr("client"), result: "refused", reason: "oauth_client_rejected"},
		{perr: ptr("access_denied"), result: "denied", reason: "access_denied"},
	} {
		state, flow := begin()
		// The row has the state's SHA-256, never the state (oauth_flows has no column for it).
		sh, con := sha256.Sum256([]byte(state)), w.get("work").Id
		w.q(func(q *store.Queries) error {
			f, err := q.OAuthFlowByState(w.ctx, string(w.wsp), sh[:], con)
			if err != nil || f.FlowID != flow || string(f.PrincipalID) != string(w.owner) {
				t.Errorf("the flow's row: %+v %v", f, err)
			}
			return nil
		})
		if s := status(other, flow); s.Status != "pending" {
			t.Fatalf("the other instance doesn't see the flow begun: %+v", s)
		}
		if _, err := other.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: tc.code, Error: tc.perr}}); err != nil {
			t.Fatal(err)
		}
		for i, a := range []*admin.Admin{w.admin, other} {
			if s := status(a, flow); s.Status != "done" || *s.Result != tc.result || s.Reason == nil || *s.Reason != tc.reason {
				t.Errorf("%s at instance %d: %+v", tc.reason, i, s)
			}
		}
	}
}

// A denial sent to an instance that didn't hand out the state is unchecked (anyone who saw the state in the address
// bar can send one), so it holds only until a checked outcome arrives: the real answer, at the instance that began
// the flow or through the broker, replaces it; another unchecked denial doesn't, and nothing replaces a checked one.
func TestOAuthFlowUncheckedDenialGivesWayToTheAnswer(t *testing.T) {
	w := newWorld(t)
	w.create("work", gen.ShortcutReadOnly, nil)
	other, err := admin.New(w.cfg) // an instance that didn't hand the state out
	if err != nil {
		t.Fatal(err)
	}
	begin := func() (state, flow string) {
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		r := res.(gen.BeginConnectionOAuth200JSONResponse)
		return strings.TrimPrefix(r.AuthorizeUrl, "https://auth.fakes.test/authorize?state="), *r.Flow
	}
	callback := func(a *admin.Admin, state string, code, perr *string) {
		t.Helper()
		if _, err := a.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: code, Error: perr}}); err != nil {
			t.Fatal(err)
		}
	}
	outcome := func(what, flow, result, reason string) {
		t.Helper()
		res, err := w.admin.GetConnectionOAuthFlow(w.as(), gen.GetConnectionOAuthFlowRequestObject{Connection: "work", Flow: flow})
		if err != nil {
			t.Fatal(err)
		}
		s := res.(gen.GetConnectionOAuthFlow200JSONResponse)
		if s.Status != "done" || *s.Result != result || (reason == "") != (s.Reason == nil) || (s.Reason != nil && *s.Reason != reason) {
			t.Fatalf("%s: %+v, want %s %s", what, s, result, reason)
		}
	}

	// The answer reaches the instance that began the flow after an unchecked denial elsewhere.
	state, flow := begin()
	callback(other, state, nil, ptr("access_denied"))
	outcome("an unchecked denial", flow, "denied", "access_denied")
	callback(other, state, nil, ptr("server_error"))
	outcome("a second unchecked denial", flow, "denied", "access_denied")
	callback(w.admin, state, ptr("ok"), nil)
	outcome("the answer after an unchecked denial", flow, "connected", "")
	callback(other, state, nil, ptr("access_denied"))
	outcome("an unchecked denial after the answer", flow, "connected", "")

	// The answer reaches another instance (through the broker, which checks the state) after an unchecked denial.
	state, flow = begin()
	callback(other, state, nil, ptr("access_denied"))
	callback(other, state, ptr("narrow"), nil)
	outcome("the broker's answer after an unchecked denial", flow, "connected", "scopes_missing")

	// A denial at the instance that began the flow is checked (it consumed the state): it stays.
	state, flow = begin()
	callback(w.admin, state, nil, ptr("access_denied"))
	callback(other, state, nil, ptr("server_error"))
	outcome("a checked denial", flow, "denied", "access_denied")
}

// A flow the broker began (kelso-broker oauth start) that the broker refuses after it took the state shows the
// reason, not "unknown state": the caller held a state the broker issued, so nothing leaks.
func TestOAuthCallbackShowsTheBrokersRefusalOfABrokerBegunFlow(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	state := string(w.broker.brk) + "." + c.Id + ".begun-at-the-broker"
	w.broker.mu.Lock()
	w.broker.states[state] = c.Id
	w.broker.mu.Unlock()
	audited := len(w.events())
	out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{State: state, Code: ptr("pinned")}})
	if err != nil {
		t.Fatal(err)
	}
	if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != "/oauth-done?connection="+c.Id+"&reason=account_pinned_elsewhere&result=refused" {
		t.Fatalf("the callback sent the browser to %s", loc)
	}
	if got := w.events(); len(got) != audited+1 || got[audited] != "connection.oauth_completed" {
		t.Fatalf("the refused flow's audit: %v", got[audited:])
	}
	// A state the broker never issued still says only oauth_state_unknown.
	if _, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
		State: string(w.broker.brk) + "." + c.Id + ".forged", Code: ptr("pinned")}}); kelso.CodeOf(err) != problem.OAuthStateUnknown {
		t.Fatalf("forged: %v", err)
	}
}

// In a workspace that an app manages, people are told that the OAuth app is for the pool's host, and not to enter one.
func TestTheHostsAppIsTheHostsBusiness(t *testing.T) {
	managed := false
	w := newWorldWith(t, func(c *admin.Config) {
		c.Managed = func(_ context.Context, wsp core.WorkspaceID) (bool, error) {
			if wsp != c.Workspace {
				t.Errorf("asked about workspace %q", wsp)
			}
			return managed, nil
		}
	})
	c := w.create("work", gen.ShortcutReadOnly, nil)
	for _, managed = range []bool{false, true} {
		for _, code := range []string{grant.RefusalOAuthClientRejected, grant.RefusalChangeRequired, grant.RefusalCredentialMoved, grant.RefusalAccountMismatch} {
			want := code
			if managed && code != grant.RefusalAccountMismatch {
				want = httpapi.ReasonHostApp
			}
			res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
			if err != nil {
				t.Fatal(err)
			}
			begun := res.(gen.BeginConnectionOAuth200JSONResponse)
			out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
				State: strings.TrimPrefix(begun.AuthorizeUrl, "https://auth.fakes.test/authorize?state="), Code: ptr("refuse:" + code)}})
			if err != nil {
				t.Fatal(err)
			}
			if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != "/oauth-done?connection="+c.Id+"&reason="+want+"&result=refused" {
				t.Errorf("managed %v, %s: sent the browser to %s", managed, code, loc)
			}
			flow, err := w.admin.GetConnectionOAuthFlow(w.as(), gen.GetConnectionOAuthFlowRequestObject{Connection: "work", Flow: *begun.Flow})
			if err != nil {
				t.Fatal(err)
			}
			if got := flow.(gen.GetConnectionOAuthFlow200JSONResponse).Reason; got == nil {
				t.Errorf("managed %v, %s: the flow gives no reason", managed, code)
			} else if *got != want {
				t.Errorf("managed %v, %s: the flow says %s", managed, code, *got)
			}
		}
		// No app at all: the sign-in doesn't begin.
		w.broker.mu.Lock()
		w.broker.noApp = true
		w.broker.mu.Unlock()
		_, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		var ke *kelso.Error
		want := grant.RefusalChangeRequired
		if managed {
			want = httpapi.ReasonHostApp
		}
		if !errors.As(err, &ke) || ke.Code != problem.BrokerRefused || ke.Refusal != want || managed != strings.Contains(ke.Detail, "broker pool") {
			t.Errorf("managed %v, no app: %+v", managed, err)
		}
		w.broker.mu.Lock()
		w.broker.noApp = false
		w.broker.mu.Unlock()
	}
}

// The connection's page says the same of the host's app as the page a sign-in ends on: in the list, on its own and after a check.
func TestTheConnectionsPageSendsToTheHost(t *testing.T) {
	managed := false
	w := newWorldWith(t, func(c *admin.Config) {
		// The gateway's own reads the workspace's standing in a transaction, which panics when the caller holds one (store.Join).
		c.Managed = func(ctx context.Context, wsp core.WorkspaceID) (bool, error) {
			return managed, c.Tx(ctx, wsp, func(*store.Queries) error { return nil })
		}
	})
	c := w.create("work", gen.ShortcutReadOnly, nil)
	w.q(func(q *store.Queries) error {
		return q.ConnectionActivityCredential(w.ctx, store.ConnectionActivityCredentialParams{WorkspaceID: string(w.wsp), ConnectionID: c.Id, Source: "oauth"})
	})
	w.broker.mu.Lock()
	w.broker.checkRefusal = grant.RefusalOAuthClientRejected
	w.broker.mu.Unlock()
	checked, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	code := func(v gen.Connection) string {
		if v.HealthCode == nil {
			return ""
		}
		return *v.HealthCode
	}
	if got := code(gen.Connection(checked.(gen.CheckConnection200JSONResponse))); got != grant.RefusalOAuthClientRejected {
		t.Fatalf("an ordinary workspace: %s", got)
	}
	for _, managed = range []bool{false, true} {
		want := grant.RefusalOAuthClientRejected
		if managed {
			want = httpapi.ReasonHostApp
		}
		list, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{})
		if err != nil {
			t.Fatal(err)
		}
		one, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		again, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "work"}) // as last checked
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.admin.GetConnectionHealth(w.as(), gen.GetConnectionHealthRequestObject{Connection: "work"}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.admin.ListConnectionHealth(w.as(), gen.ListConnectionHealthRequestObject{}); err != nil {
			t.Fatal(err)
		}
		if _, err := w.admin.SweepConnectionStates(w.ctx, w.wsp); err != nil {
			t.Fatal(err)
		}
		for where, got := range map[string]string{"list": code(list.(gen.ListConnections200JSONResponse).Items[0]),
			"connection": code(one.(gen.GetConnection200JSONResponse).Body), "check": code(gen.Connection(again.(gen.CheckConnection200JSONResponse)))} {
			if got != want {
				t.Errorf("managed %v, %s: %s, want %s", managed, where, got, want)
			}
		}
	}
}

// Every broker refusal of a callback shows the result page with its code and writes connection.oauth_completed when
// the caller held a state this instance began; for a state the broker began, only the refusals the broker makes
// after it took the state do, and the others stay oauth_state_unknown without an audit entry.
func TestOAuthCallbackShowsEveryRefusal(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	all := []string{grant.RefusalGrantInvalid, grant.RefusalUnknownKid, grant.RefusalWrongAudience,
		grant.RefusalGrantExpired, grant.RefusalGrantReplayed, grant.RefusalConnectionUnknown,
		grant.RefusalStoreUnavailable, grant.RefusalCeilingDenied, grant.RefusalRateLimited,
		grant.RefusalRequestMismatch, grant.RefusalChangeRequired, grant.RefusalStateMismatch,
		grant.RefusalRouteMismatch, grant.RefusalEvidenceUnsupported, grant.RefusalFenceViolation,
		grant.RefusalSSRFBlocked, grant.RefusalUpstreamError, grant.RefusalResponseTooLarge,
		grant.RefusalAccountMismatch, grant.RefusalOAuthStateUnknown, grant.RefusalAccountPinnedElsewhere,
		grant.RefusalAccountProbeFailed, grant.RefusalLocalOnly, grant.RefusalSealMismatch,
		grant.RefusalOAuthClientRejected, grant.RefusalOAuthRedirectMismatch, grant.RefusalOAuthCodeRejected,
		grant.RefusalConflict, grant.RefusalCredentialMoved, grant.RefusalEndpointUnreachable}
	for code := range admin.RefusedAfterStateCodes {
		if !slices.Contains(all, code) {
			t.Fatalf("refusedAfterStateCodes has %s, which this test doesn't know", code)
		}
	}
	for _, code := range []string{grant.RefusalRequestMismatch, grant.RefusalChangeRequired, grant.RefusalLocalOnly,
		grant.RefusalOAuthClientRejected, grant.RefusalAccountPinnedElsewhere, grant.RefusalCredentialMoved,
		grant.RefusalEndpointUnreachable} {
		if !admin.RefusedAfterStateCodes[code] { // oauth.Complete's refusals after its take
			t.Errorf("%s is missing from refusedAfterStateCodes", code)
		}
	}
	want := "/oauth-done?connection=" + c.Id + "&reason=%s&result=refused"
	callback := func(state, code string) (gen.OauthCallbackResponseObject, int, error) {
		audited := len(w.events())
		out, err := w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
			State: state, Code: ptr("refuse:" + code)}})
		got := w.events()[audited:]
		for _, e := range got {
			if e != "connection.oauth_completed" {
				t.Errorf("%s: audit %v", code, got)
			}
		}
		return out, len(got), err
	}
	for _, code := range all {
		// A state this instance began.
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work"})
		if err != nil {
			t.Fatal(err)
		}
		state := strings.TrimPrefix(res.(gen.BeginConnectionOAuth200JSONResponse).AuthorizeUrl, "https://auth.fakes.test/authorize?state=")
		out, n, err := callback(state, code)
		if err != nil {
			t.Fatalf("%s, began here: %v", code, err)
		}
		if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != fmt.Sprintf(want, code) || n != 1 {
			t.Errorf("%s, began here: sent the browser to %s, %d audit entries", code, loc, n)
		}
		// A state the broker began.
		state = string(w.broker.brk) + "." + c.Id + ".at-the-broker-" + code
		w.broker.mu.Lock()
		w.broker.states[state] = c.Id
		w.broker.mu.Unlock()
		out, n, err = callback(state, code)
		if admin.RefusedAfterStateCodes[code] {
			if err != nil {
				t.Fatalf("%s, began at the broker: %v", code, err)
			}
			if loc := *out.(gen.OauthCallback303Response).Headers.Location; loc != fmt.Sprintf(want, code) || n != 1 {
				t.Errorf("%s, began at the broker: sent the browser to %s, %d audit entries", code, loc, n)
			}
		} else if kelso.CodeOf(err) != problem.OAuthStateUnknown || n != 0 {
			t.Errorf("%s, began at the broker: %v, %d audit entries", code, err, n)
		}
	}
}

// disablingPolicy disables the connection while its entry is written: another admin's act in the middle of an adoption.
type disablingPolicy struct {
	core.PolicyStore
	disable func(core.ConnectionID)
}

func (p disablingPolicy) EnsureConnection(ctx context.Context, wsp core.WorkspaceID, c core.ConnectionRef, shortcut string, locks []core.DefaultLock, by core.PrincipalID) (core.PolicyVersion, error) {
	p.disable(c.ID)
	return p.PolicyStore.EnsureConnection(ctx, wsp, c, shortcut, locks, by)
}

// An adoption that changed nothing says so.
func TestAdoptAConnectionDisabledMeanwhile(t *testing.T) {
	w := newWorld(t)
	con := ids.New(ids.PrefixConnection)
	obj, err := brokerlocal.Marshal(brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con, Object: obj,
			Label: "local-gh"}}}); err != nil {
		t.Fatal(err)
	}
	cfg := w.cfg
	cfg.Policy = disablingPolicy{w.policy, func(id core.ConnectionID) {
		if err := w.st.WithWorkspace(w.ctx, w.wsp, func(q *store.Queries) error {
			return q.ConnectionSetStatus(w.ctx, "disabled", w.clock.Now(), string(w.wsp), string(id))
		}); err != nil {
			t.Error(err)
		}
	}}
	a, err := admin.New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-gh",
		Body: &gen.ConnectionAdopt{Label: "gh", Record: w.recordDigest("local-gh"), Scope: gen.ConnectionAdoptScopePersonal}})
	if kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("adopting a connection disabled meanwhile: %v", err)
	}
	if slices.Contains(w.events(), "connection.adopted") {
		t.Fatal("the log says that it was adopted")
	}
}

func TestAdoptALocallyCreatedConnection(t *testing.T) {
	w := newWorld(t)
	con := ids.New(ids.PrefixConnection)
	rec := brokerlocal.ConnectionRecord{V: 1, ID: con, Connector: "github", Major: 1, Config: map[string]string{},
		Fence: map[string][]brokerlocal.FenceEntry{"default": {{Scheme: "https", Host: "api.github.com", PathPrefix: "/"}}},
		Slots: []string{"default"}, Scope: "shared", Ceiling: brokerlocal.DefaultCreationCap(), Status: "active"}
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con, Object: obj,
			Label: "local-gh"}}}); err != nil {
		t.Fatal(err)
	}
	// The adoption names the record shown (the view's record_digest); none, or one the broker
	// has since replaced, adopts nothing.
	shown := w.recordDigest("local-gh")
	for _, r := range []string{"", strings.Repeat("0", 64)} {
		_, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-gh",
			Body: &gen.ConnectionAdopt{Label: "gh", Record: r, Scope: gen.ConnectionAdoptScopeShared}})
		if want := map[bool]problem.Code{true: problem.InvalidInput, false: problem.Conflict}[r == ""]; kelso.CodeOf(err) != want {
			t.Fatalf("record %q: %v", r, err)
		}
	}
	res, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-gh",
		Body: &gen.ConnectionAdopt{Label: "gh", Record: shown, Shortcut: ptrShortcut(gen.ShortcutReadOnly), Scope: gen.ConnectionAdoptScopeShared}})
	if err != nil {
		t.Fatal(err)
	}
	// The broker's report names the account and its kind; a person's is not adopted as shared (person_token_shared)
	// unless the workspace allows it, and is as the person's own.
	person := ids.New(ids.PrefixConnection)
	prec := rec
	prec.ID, prec.Account = person, "1234"
	pobj, _ := brokerlocal.Marshal(prec)
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: person, Object: pobj,
			Label: "local-me", AccountKind: "person", AccountLabel: "alex"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-me",
		Body: &gen.ConnectionAdopt{Label: "me", Record: w.recordDigest("local-me"), Shortcut: ptrShortcut(gen.ShortcutReadOnly), Scope: gen.ConnectionAdoptScopeShared}}); kelso.CodeOf(err) != problem.PersonTokenShared {
		t.Fatalf("a person's token adopted as shared: %v", err)
	}
	// Adoption re-checks the members the pending connection already has: it isn't made personal while someone
	// other than its new owner is a member.
	seed := func(sql string) {
		t.Helper()
		if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\n" + sql + ";\n")}}); err != nil {
			t.Fatal(err)
		}
	}
	seed(fmt.Sprintf(`INSERT INTO connection_members (workspace_id, id, connection_id, principal_id, access)
	  VALUES ('%s', '%s', '%s', '%s', 'read')`, w.wsp, ids.New(ids.PrefixMember), person, ids.New(ids.PrefixUser)))
	if _, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-me",
		Body: &gen.ConnectionAdopt{Label: "me", Record: w.recordDigest("local-me"), Shortcut: ptrShortcut(gen.ShortcutReadOnly), Scope: gen.ConnectionAdoptScopePersonal}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("adopted as personal with another member: %v", err)
	}
	seed(fmt.Sprintf(`DELETE FROM connection_members WHERE workspace_id = '%s' AND connection_id = '%s'`, w.wsp, person))
	if _, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "local-me",
		Body: &gen.ConnectionAdopt{Label: "me", Record: w.recordDigest("local-me"), Shortcut: ptrShortcut(gen.ShortcutReadOnly), Scope: gen.ConnectionAdoptScopePersonal}}); err != nil {
		t.Fatalf("a person's token adopted as their own: %v", err)
	}
	if c := gen.Connection(res.(gen.AdoptConnection200JSONResponse)); c.Status != gen.ConnectionStatusActive || c.Label != "gh" ||
		c.AdoptedAt == nil || c.Origin != gen.ConnectionOriginLocal {
		t.Fatalf("%+v", c)
	}
	if _, err := w.admin.AdoptConnection(w.as(), gen.AdoptConnectionRequestObject{Connection: "gh",
		Body: &gen.ConnectionAdopt{Label: "gh", Record: shown, Shortcut: ptrShortcut(gen.ShortcutReadOnly), Scope: gen.ConnectionAdoptScopeShared}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("adopt twice: %v", err)
	}
	// The local operator disables it: the gateway mirrors that and keeps the new record.
	rec.Status = brokerlocal.StatusDisabled
	obj, _ = brokerlocal.Marshal(rec)
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_NARROW, Id: con, Object: obj}}}); err != nil {
		t.Fatal(err)
	}
	got, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "gh"})
	d := sha256.Sum256(obj)
	if err != nil || got.(gen.GetConnection200JSONResponse).Body.Status != gen.ConnectionStatusDisabled ||
		*got.(gen.GetConnection200JSONResponse).Headers.ETag != `"`+hex.EncodeToString(d[:])+`"` {
		t.Fatalf("%+v %v", got, err)
	}
}

func TestBrokerApprovalChecksTheSAS(t *testing.T) {
	w := newWorld(t)
	b := w.addBroker("pending")
	_, err := w.admin.ApproveBroker(w.as(), gen.ApproveBrokerRequestObject{Broker: string(b), Body: &gen.ApproveBrokerJSONRequestBody{Sas: "apple-banana-grape"}})
	if kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("wrong sas: %v", err)
	}
	res, err := w.admin.ApproveBroker(w.as(), gen.ApproveBrokerRequestObject{Broker: string(b), Body: &gen.ApproveBrokerJSONRequestBody{Sas: "Apple Banana Cherry"}})
	if err != nil || res.(gen.ApproveBroker200JSONResponse).Status != gen.BrokerStatusActive ||
		res.(gen.ApproveBroker200JSONResponse).Version != "v1.2.3" {
		t.Fatalf("%v %v", res, err)
	}
	if _, err := w.admin.ApproveBroker(w.as(), gen.ApproveBrokerRequestObject{Broker: string(b), Body: &gen.ApproveBrokerJSONRequestBody{Sas: "apple-banana-cherry"}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("twice: %v", err)
	}
	rv, err := w.admin.RevokeBroker(w.as(), gen.RevokeBrokerRequestObject{Broker: string(w.broker.brk)})
	if err != nil || rv.(gen.RevokeBroker200JSONResponse).Status != gen.BrokerStatusRevoked || len(w.broker.Connected(w.wsp)) != 0 {
		t.Fatalf("revoke %v %v", rv, err)
	}
	list, err := w.admin.ListBrokers(w.as(), gen.ListBrokersRequestObject{Params: gen.ListBrokersParams{Status: ptr(gen.BrokerStatusActive)}})
	if err != nil || len(list.(gen.ListBrokers200JSONResponse).Items) != 1 {
		t.Fatalf("list %v %v", list, err)
	}
}

// Brokers get names, move between groups with the connections they hold, and groups change name, labels and
// required assurance; each is audited.
func TestBrokerRenameMoveAndGroupSettings(t *testing.T) {
	w := newWorld(t)
	held := w.create("work-github", gen.ShortcutApproveWrites, nil)
	if held.Broker == nil || *held.Broker != string(w.broker.brk) {
		t.Fatalf("connection not held by the broker: %+v", held.Broker)
	}
	brk := string(w.broker.brk)

	rn, err := w.admin.RenameBroker(w.as(), gen.RenameBrokerRequestObject{Broker: brk, Body: &gen.BrokerRename{Name: "office-nas"}})
	if err != nil || rn.(gen.RenameBroker200JSONResponse).Name == nil || *rn.(gen.RenameBroker200JSONResponse).Name != "office-nas" {
		t.Fatalf("rename %v %v", rn, err)
	}
	if _, err := w.admin.RenameBroker(w.as(), gen.RenameBrokerRequestObject{Broker: brk, Body: &gen.BrokerRename{Name: "Office NAS"}}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("bad name: %v", err)
	}
	other := w.addBroker("active")
	if _, err := w.admin.RenameBroker(w.as(), gen.RenameBrokerRequestObject{Broker: string(other), Body: &gen.BrokerRename{Name: "office-nas"}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("taken name: %v", err)
	}

	cg, err := w.admin.CreateBrokerGroup(w.as(), gen.CreateBrokerGroupRequestObject{Body: &gen.CreateBrokerGroupJSONRequestBody{Name: "corp-vpn"}})
	if err != nil {
		t.Fatal(err)
	}
	corp := cg.(gen.CreateBrokerGroup201JSONResponse).Id
	// A group's settings: labels and a name; an assurance above a member broker's is refused.
	up, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "corp-vpn", Body: &gen.BrokerGroupUpdate{
		Name: ptr("corp"), Labels: &map[string]string{"network": "corp"}}})
	if err != nil || up.(gen.UpdateBrokerGroup200JSONResponse).Name != "corp" || (*up.(gen.UpdateBrokerGroup200JSONResponse).Labels)["network"] != "corp" {
		t.Fatalf("update %v %v", up, err)
	}
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "corp", Body: &gen.BrokerGroupUpdate{Name: ptr("default")}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("name taken: %v", err)
	}
	attested := gen.BrokerGroupUpdateRequiredAssurancePlatformAttested
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "default", Body: &gen.BrokerGroupUpdate{RequiredAssurance: &attested}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("assurance above members: %v", err)
	}

	// The move takes the held connection along and closes the tunnel so the broker reconnects into the group.
	mv, err := w.admin.MoveBroker(w.as(), gen.MoveBrokerRequestObject{Broker: brk, Body: &gen.BrokerMove{Group: "corp"}})
	if err != nil {
		t.Fatal(err)
	}
	m := mv.(gen.MoveBroker200JSONResponse)
	if m.Broker.Group != corp || m.From != w.group || len(m.Connections) != 1 || m.Connections[0] != held.Id {
		t.Fatalf("moved %+v", m)
	}
	if got := w.get(held.Id); got.BrokerGroup != corp {
		t.Fatalf("connection group %s, want %s", got.BrokerGroup, corp)
	}
	if len(w.broker.Connected(w.wsp)) != 0 {
		t.Fatal("the moved broker's tunnel was not closed")
	}
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "corp", Body: &gen.BrokerGroupUpdate{RequiredAssurance: &attested}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("assurance above the moved broker: %v", err)
	}
	if _, err := w.admin.UpdateBrokerGroup(w.as(), gen.UpdateBrokerGroupRequestObject{Group: "default", Body: &gen.BrokerGroupUpdate{RequiredAssurance: &attested}}); err == nil {
		t.Fatal("the default group still has an active broker below platform-attested")
	}
	if _, err := w.admin.MoveBroker(w.as(), gen.MoveBrokerRequestObject{Broker: brk, Body: &gen.BrokerMove{Group: "nowhere"}}); kelso.CodeOf(err) != problem.NotFound {
		t.Fatalf("unknown group: %v", err)
	}
	ev := strings.Join(w.events(), " ")
	for _, e := range []string{"broker.renamed", "broker_group.updated", "broker.moved"} {
		if !strings.Contains(ev, e) {
			t.Fatalf("no %s in %s", e, ev)
		}
	}
}

func TestJoinTokenCommandPinsTheGateway(t *testing.T) {
	w := newWorld(t)
	res, err := w.admin.CreateJoinToken(w.as(), gen.CreateJoinTokenRequestObject{Group: "default"})
	if err != nil {
		t.Fatal(err)
	}
	tok := res.(gen.CreateJoinToken201JSONResponse)
	for _, want := range []string{"kelso-broker join --gateway https://gw.test", "--token " + tok.Token,
		"--gateway-identity kelso-gw:", "--trust-bundle-hash " + tok.TrustBundleHash} {
		if !strings.Contains(tok.Command, want) {
			t.Errorf("command %q lacks %q", tok.Command, want)
		}
	}
	for _, e := range w.audit.Entries() {
		for _, v := range e.Fields {
			if s, ok := v.(string); ok && strings.Contains(s, "secret") {
				t.Fatal("the token secret is in the audit log")
			}
		}
	}
	if _, err := w.admin.CreateJoinToken(w.as(), gen.CreateJoinTokenRequestObject{Group: "default",
		Body: &gen.CreateJoinTokenJSONRequestBody{Ttl: ptr("3h")}}); kelso.CodeOf(err) != problem.InvalidInput {
		t.Fatalf("ttl: %v", err)
	}
}

func TestBrokerGroupsAndSettings(t *testing.T) {
	w := newWorld(t)
	if _, err := w.admin.CreateBrokerGroup(w.as(), gen.CreateBrokerGroupRequestObject{Body: &gen.CreateBrokerGroupJSONRequestBody{
		Name: "lab", Labels: &map[string]string{"site": "lab"}}}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.CreateBrokerGroup(w.as(), gen.CreateBrokerGroupRequestObject{Body: &gen.CreateBrokerGroupJSONRequestBody{
		Name: "lab"}}); kelso.CodeOf(err) != problem.Conflict {
		t.Fatalf("dup: %v", err)
	}
	gs, err := w.admin.ListBrokerGroups(w.as(), gen.ListBrokerGroupsRequestObject{})
	if err != nil || len(gs.(gen.ListBrokerGroups200JSONResponse).Items) != 2 {
		t.Fatalf("%v %v", gs, err)
	}
	cap := gen.Ceiling{Access: gen.CeilingAccessRead, Ops: []string{"*"}, Raw: gen.CeilingRawDeny, Mcp: gen.CeilingMcpDeny}
	if _, err := w.admin.NarrowBrokerSettings(w.as(), gen.NarrowBrokerSettingsRequestObject{Broker: string(w.broker.brk),
		Body: &gen.BrokerSettings{CreationCap: cap, MaxInflight: 4}}); err != nil || w.broker.settings != 1 {
		t.Fatalf("settings: %v", err)
	}
}

// Without a withheld store no withheld values are kept: a release request says so instead of pretending the id is
// unknown.
func TestContentReleaseIsNotAvailable(t *testing.T) {
	w := newWorld(t)
	_, err := w.admin.RequestContentRelease(w.as(), gen.RequestContentReleaseRequestObject{
		Body: &gen.RequestContentReleaseJSONRequestBody{WithheldId: "w_9f2k"}})
	var ke *kelso.Error
	if !errors.As(err, &ke) || ke.Code != problem.NotFound || ke.Detail != admin.ContentReleaseUnavailable {
		t.Fatalf("%v", err)
	}
}

func TestConnectionAccountLabelIsDisplayEscaped(t *testing.T) {
	w := newWorld(t)
	label := "octo\u202ecat\nadmin"
	w.q(func(q *store.Queries) error {
		_, err := q.ConnectionInsert(w.ctx, store.ConnectionInsertParams{WorkspaceID: string(w.wsp), ID: ids.New(ids.PrefixConnection),
			Label: "gh", Connector: "github", ConnectorMajor: 1, Scope: "shared", BrokerGroupID: &w.group,
			Config: json.RawMessage(`{}`), Status: "active", Health: "ok", Origin: "tunnel", AccountLabel: &label, Now: time.Now()})
		return err
	})
	got, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "gh"})
	if err != nil {
		t.Fatal(err)
	}
	if l := got.(gen.GetConnection200JSONResponse).Body.AccountLabel; l == nil || *l != `octo\u{202E}cat\u{000A}admin` {
		t.Fatalf("account label %v", l)
	}
}

// TestCatalogChangesAreSignalled: every admin change to what catalogs show tells the MCP surface (CatalogChanged), so
// open subscriptions/listen streams re-read at once; reads and refused changes don't.
func TestCatalogChangesAreSignalled(t *testing.T) {
	w := newWorld(t)
	step := func(name string, fn func() error) {
		t.Helper()
		n := w.changed
		if err := fn(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if w.changed != n+1 {
			t.Fatalf("%s: CatalogChanged called %d times", name, w.changed-n)
		}
	}
	var c gen.Connection
	step("create", func() error { c = w.create("work", gen.ShortcutReadOnly, nil); return nil })
	n := w.changed
	w.get("work")
	if _, err := w.admin.ListConnections(w.as(), gen.ListConnectionsRequestObject{}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "nope"}); err == nil {
		t.Fatal("disabled an unknown connection")
	}
	if w.changed != n {
		t.Fatal("a read or a refused change signalled a catalog change")
	}
	target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	step("credential put", func() error {
		_, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: target.(gen.GetSealTarget200JSONResponse).Broker,
				Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}})
		return err
	})
	step("narrow", func() error {
		narrower := *c.StoredCeiling
		narrower.Ops = []string{"issues.*"}
		_, err := w.admin.NarrowConnectionCeiling(w.as(), gen.NarrowConnectionCeilingRequestObject{Connection: "work",
			Body: &narrower})
		return err
	})
	step("disable", func() error {
		_, err := w.admin.DisableConnection(w.as(), gen.DisableConnectionRequestObject{Connection: "work"})
		return err
	})
	step("remove", func() error {
		_, err := w.admin.RemoveConnection(w.as(), gen.RemoveConnectionRequestObject{Connection: "work"})
		return err
	})
	pending := w.addBroker("pending")
	step("approve broker", func() error {
		_, err := w.admin.ApproveBroker(w.as(), gen.ApproveBrokerRequestObject{Broker: string(pending),
			Body: &gen.ApproveBrokerJSONRequestBody{Sas: "apple-banana-cherry"}})
		return err
	})
	step("revoke broker", func() error {
		_, err := w.admin.RevokeBroker(w.as(), gen.RevokeBrokerRequestObject{Broker: string(pending)})
		return err
	})
}

func randBytes(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

// A connector whose accounts are all of one kind (account.kind.constant, Telegram's bots) shows that kind on its
// connections before any probe has reported one.
func TestConnectionShowsTheConstantKind(t *testing.T) {
	w := newWorldWith(t, func(cfg *admin.Config) {
		var srcs []catalog.Source
		for _, c := range []kit.Connector{github.Connector(), atlassian.Connector(), notion.Connector()} {
			mf, err := manifests.Get(c.ID, c.Major)
			if err != nil {
				t.Fatal(err)
			}
			m, err := manifest.Decode(mf.JSON)
			if err != nil {
				t.Fatal(err)
			}
			if c.ID == "github" {
				m.Account.Kind = &manifest.AccountKind{Constant: manifest.ActorBot}
			}
			srcs = append(srcs, catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
		}
		reg, err := catalog.NewRegistry(srcs...)
		if err != nil {
			t.Fatal(err)
		}
		cfg.Registry = reg
	})
	c := w.create("work", gen.ShortcutReadOnly, nil)
	if c.AccountKind == nil || *c.AccountKind != gen.ConnectionAccountKindBot {
		t.Fatalf("created: kind %v", c.AccountKind)
	}
	if got := w.get("work"); got.AccountKind == nil || *got.AccountKind != gen.ConnectionAccountKindBot {
		t.Fatalf("read: kind %v", got.AccountKind)
	}
}

// A sign-in without a named kind leaves the choice to the broker, and the answer and the audit log say which one runs. When
// the broker doesn't know the present kind it refuses, and the answer names the connector's kinds; any other refusal, also
// of a connection that isn't signed in, stays the broker's own.
func TestOAuthKind(t *testing.T) {
	w := newWorld(t)
	preset := gen.ShortcutReadOnly
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "gitlab", Label: "work", Shortcut: &preset,
		Config: &map[string]string{"host": "gitlab.com"}}})
	if err != nil {
		t.Fatal(err)
	}
	c := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	w.holds(c.Id)
	reports := func(slots ...tunnelhub.CredentialSlot) {
		w.broker.mu.Lock()
		defer w.broker.mu.Unlock()
		w.broker.mgmt.Credentials = map[string][]tunnelhub.CredentialSlot{c.Id: slots}
	}
	begin := func(variant string) (gen.BeginConnectionOAuth200JSONResponse, error) {
		body := &gen.BeginConnectionOAuthJSONRequestBody{}
		if variant != "" {
			body.Variant = &variant
		}
		res, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work", Body: body})
		if err != nil {
			return gen.BeginConnectionOAuth200JSONResponse{}, err
		}
		return res.(gen.BeginConnectionOAuth200JSONResponse), nil
	}

	w.broker.beginRuns = "oauth_app_read"
	reports(tunnelhub.CredentialSlot{Slot: "default", Kind: "oauth2", Variant: "oauth_app_read"})
	if r, err := begin(""); err != nil || r.Variant == nil || *r.Variant != "oauth_app_read" {
		t.Fatalf("kept: %+v %v", r, err)
	}
	got, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if l := got.(gen.GetConnection200JSONResponse).Body.Credentials; l == nil || len(*l) != 1 || (*l)[0].Variant == nil || *(*l)[0].Variant != "oauth_app_read" {
		t.Fatalf("the connection doesn't show the kind: %+v", l)
	}

	// The fake broker's sign-ins ask for repo, read:org and openid.
	for granted, more := range map[string]bool{"NULL": false, "'{repo}'": true, "'{}'": true, "'{repo,read:org}'": false, "'{\"read:org,repo\",api}'": false} {
		if err := testkit.Seed(w.ctx, w.db.Admin, fstest.MapFS{"seed.sql": {Data: []byte("-- +goose Up\nUPDATE connections SET credential_scopes = " +
			granted + " WHERE id = '" + c.Id + "';\n")}}); err != nil {
			t.Fatal(err)
		}
		if r, err := begin(""); err != nil || (r.AsksMore != nil) != more {
			t.Fatalf("granted %s last time: asks_more %v, %v", granted, r.AsksMore, err)
		}
	}

	plan, err := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if l := plan.(gen.GetConnectionRefresh200JSONResponse).Scopes; l == nil || !slices.Equal(*l, []string{"read_api"}) {
		t.Fatalf("the refresh names the scopes of another kind: %v", l)
	}

	w.broker.beginRuns = "" // the broker refuses
	reports(tunnelhub.CredentialSlot{Slot: "default", Kind: "oauth2"})
	if _, err := begin(""); kelso.CodeOf(err) != problem.InvalidInput || !strings.Contains(err.Error(), "oauth_app, oauth_app_read") {
		t.Fatalf("unknown kind: %v", err)
	}
	if r, err := begin("oauth_app"); err != nil || *r.Variant != "oauth_app" {
		t.Fatalf("named: %+v %v", r, err)
	}
	for _, s := range []tunnelhub.CredentialSlot{{Slot: "default", Kind: "token"}, {Slot: "default", Kind: "oauth2", Variant: "oauth_app"}} {
		reports(s)
		if _, err := begin(""); refusal(err) != grant.RefusalRequestMismatch {
			t.Fatalf("%+v: %v", s, err)
		}
	}
}

// A sign-in names its slot (a vendor MCP server's own, such as Notion's "mcp"), which must be one of the connector's; a
// callback for a state this instance didn't hand out goes to the broker for the slot the state names
// ("<brk>.<con>.<slot>~<random>"), the default slot otherwise.
func TestOAuthSlot(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	for _, slot := range []string{"nope", "Bad Slot"} {
		if _, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work",
			Body: &gen.BeginConnectionOAuthJSONRequestBody{Slot: ptr(slot)}}); kelso.CodeOf(err) != problem.InvalidInput {
			t.Fatalf("slot %q: %v", slot, err)
		}
	}
	if _, err := w.admin.BeginConnectionOAuth(w.as(), gen.BeginConnectionOAuthRequestObject{Connection: "work",
		Body: &gen.BeginConnectionOAuthJSONRequestBody{Slot: ptr("default")}}); err != nil {
		t.Fatal(err)
	}
	preset := gen.ShortcutReadOnly
	mcp, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "notion", Label: "notes", Shortcut: &preset}})
	if err != nil {
		t.Fatal(err)
	}
	mcpID := gen.Connection(mcp.(gen.CreateConnection201JSONResponse)).Id
	for state, slot := range map[string]string{
		string(w.broker.brk) + "." + mcpID + ".mcp~forged": "mcp",
		string(w.broker.brk) + "." + c.Id + ".forged":      "default",
	} {
		_, _ = w.admin.OauthCallback(w.ctx, gen.OauthCallbackRequestObject{Params: gen.OauthCallbackParams{
			State: state, Code: ptr("code")}})
		w.broker.mu.Lock()
		a, g := w.broker.actions[len(w.broker.actions)-1], w.broker.grants[len(w.broker.grants)-1]
		w.broker.mu.Unlock()
		if a.GetOp() != "oauth.complete" || a.GetSlot() != slot || g.Act.Slot != slot {
			t.Fatalf("%s: completed %s for slot %q", state, a.GetOp(), a.GetSlot())
		}
	}
}

// A connection whose connector's MCP server takes its own credential names that slot (mcp_sign_in_slot), so the admin
// offers the server's sign-in; one whose server takes the connection's own credential names none.
func TestConnectionNamesTheMCPSignInSlot(t *testing.T) {
	w := newWorld(t)
	if c := w.create("work", gen.ShortcutReadOnly, nil); c.McpSignInSlot != nil {
		t.Fatalf("github: %q", *c.McpSignInSlot)
	}
	preset := gen.ShortcutReadOnly
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "notion", Label: "notes", Shortcut: &preset}})
	if err != nil {
		t.Fatal(err)
	}
	if c := gen.Connection(res.(gen.CreateConnection201JSONResponse)); c.McpSignInSlot == nil || *c.McpSignInSlot != "mcp" {
		t.Fatalf("notion: %v", c.McpSignInSlot)
	}
}

// The MCP server's own slot is never tried, so its check says nothing of the connection: neither that it works, over a
// probe that failed, nor that it doesn't. The answer says what the broker knows of the slot, also right after a probe.
func TestCheckOfTheMCPSlotIsNoHealth(t *testing.T) {
	w := newWorld(t)
	preset := gen.ShortcutReadOnly
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "notion", Label: "notes", Shortcut: &preset}}); err != nil {
		t.Fatal(err)
	}
	refusal := func(code string) {
		w.broker.mu.Lock()
		w.broker.checkRefusal = code
		w.broker.mu.Unlock()
	}
	check := func(slot string) gen.Connection {
		t.Helper()
		out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "notes", Body: &gen.ConnectionCheck{Slot: &slot}})
		if err != nil {
			t.Fatal(err)
		}
		return gen.Connection(out.(gen.CheckConnection200JSONResponse))
	}
	expect := func(step string, c gen.Connection, health gen.ConnectionHealth, code string, state gen.ConnectionSlotCheckState, why string) {
		t.Helper()
		str := func(s *string) string {
			if s == nil {
				return ""
			}
			return *s
		}
		if c.Health != health || str(c.HealthCode) != code {
			t.Errorf("%s: health %s %q, want %s %q", step, c.Health, str(c.HealthCode), health, code)
		}
		if state == "" {
			if c.SlotCheck != nil {
				t.Errorf("%s: slot_check %+v", step, *c.SlotCheck)
			}
			return
		}
		if c.SlotCheck == nil || c.SlotCheck.Slot != "mcp" || c.SlotCheck.State != state || str(c.SlotCheck.Code) != why {
			t.Errorf("%s: slot_check %+v, want %s %q", step, c.SlotCheck, state, why)
		}
	}
	const unknown, failing, ok = gen.ConnectionHealthUnknown, gen.ConnectionHealthFailing, gen.ConnectionHealthOk
	expect("before any probe", check("mcp"), unknown, "", gen.ConnectionSlotCheckStateStored, "")
	refusal(grant.RefusalAccountProbeFailed)
	expect("a failed probe", check("default"), failing, grant.RefusalAccountProbeFailed, "", "")
	refusal("")
	expect("after it", check("mcp"), failing, grant.RefusalAccountProbeFailed, gen.ConnectionSlotCheckStateStored, "")
	w.clock.Advance(admin.CheckInterval)
	expect("a probe that worked", check("default"), ok, "", "", "")
	refusal(grant.RefusalChangeRequired)
	expect("an empty slot", check("mcp"), ok, "", gen.ConnectionSlotCheckStateUnusable, grant.RefusalChangeRequired)
}

// What was checked isn't what the connection has any more: the broker says that it changed meanwhile, or an answer comes after
// a newer credential was stored. Neither says anything of the credential there is, so the health stays.
func TestACheckThatAChangeOvertakesIsNoHealth(t *testing.T) {
	w := newWorld(t)
	c := w.create("work", gen.ShortcutReadOnly, nil)
	check := func(ctx context.Context, refusal string, meanwhile func()) (gen.Connection, error) {
		t.Helper()
		w.clock.Advance(admin.CheckInterval)
		w.broker.mu.Lock()
		w.broker.checkRefusal = refusal
		w.broker.mu.Unlock()
		w.broker.answered = func() {
			w.broker.answered = nil
			if meanwhile != nil {
				meanwhile()
			}
		}
		out, err := w.admin.CheckConnection(ctx, gen.CheckConnectionRequestObject{Connection: "work"})
		if err != nil {
			return gen.Connection{}, err
		}
		return gen.Connection(out.(gen.CheckConnection200JSONResponse)), nil
	}
	health := func(when, want string) {
		t.Helper()
		w.q(func(q *store.Queries) error {
			rows, err := q.ConnectionGet(w.ctx, string(w.wsp), c.Id)
			if err == nil && rows[0].Health+" "+rows[0].HealthCode != want {
				t.Errorf("%s: health %s %s, want %s", when, rows[0].Health, rows[0].HealthCode, want)
			}
			return err
		})
	}
	if _, err := check(w.as(), "", nil); err != nil {
		t.Fatal(err)
	}
	health("a check that worked", "ok ")
	if _, err := check(w.as(), grant.RefusalRequestMismatch, nil); kelso.CodeOf(err) != problem.Conflict {
		t.Errorf("an overtaken check answers %v", err)
	}
	health("an overtaken check", "ok ")
	sealed := base64.RawURLEncoding.EncodeToString(make([]byte, hpke.Overhead+16))
	got, err := check(w.as(), grant.RefusalAccountProbeFailed, func() {
		w.clock.Advance(time.Second)
		if _, err := w.admin.PutConnectionCredential(w.as(), gen.PutConnectionCredentialRequestObject{Connection: "work",
			Body: &gen.PutConnectionCredentialJSONRequestBody{Broker: string(w.broker.brk), Op: gen.Put, Slot: "default", Sealed: sealed, Number: testNumber}}); err != nil {
			t.Error(err)
		}
	})
	if err != nil || got.Health != gen.ConnectionHealthOk {
		t.Errorf("an answer after a newer credential: %s, %v", got.Health, err)
	}
	health("an answer after a newer credential", "ok ")
	if _, err := check(w.as(), grant.RefusalAccountProbeFailed, nil); err != nil {
		t.Fatal(err)
	}
	health("a check that failed", "failing "+grant.RefusalAccountProbeFailed)

	// A slot that the connection's record doesn't have gets the same code, and doesn't go away by checking again.
	w.q(func(q *store.Queries) error {
		rows, err := q.ConnectionGet(w.ctx, string(w.wsp), c.Id)
		if err != nil {
			return err
		}
		rec, err := brokerlocal.DecodeRecord(rows[0].Record)
		if err != nil {
			return err
		}
		rec.Slots = []string{"other"}
		obj, err := brokerlocal.Marshal(rec)
		if err != nil {
			return err
		}
		return routing.Reported(w.ctx, q, w.wsp, w.broker.brk, rec, obj, w.clock.Now())
	})
	if _, err := check(w.as(), grant.RefusalRequestMismatch, nil); err != nil {
		t.Errorf("a slot the record lacks: %v", err)
	}
	health("a slot the record lacks", "failing "+grant.RefusalRequestMismatch)
}

// Slack's app token opens the socket and calls nothing else: that the service takes it doesn't mean that the
// connection's own token works, nor the other way round.
func TestCheckOfAStreamSlotIsNoHealth(t *testing.T) {
	w := newWorld(t)
	preset := gen.ShortcutReadOnly
	if _, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "slack", Label: "chat", Shortcut: &preset}}); err != nil {
		t.Fatal(err)
	}
	// check answers with the health, the slot's state and how often the broker was asked.
	check := func(slot, refusal string) string {
		t.Helper()
		w.broker.mu.Lock()
		w.broker.checkRefusal = refusal
		before := len(w.broker.grants)
		w.broker.mu.Unlock()
		out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "chat", Body: &gen.ConnectionCheck{Slot: &slot}})
		if err != nil {
			t.Fatal(err)
		}
		c, state := gen.Connection(out.(gen.CheckConnection200JSONResponse)), "none"
		if sc := c.SlotCheck; sc != nil {
			state = sc.Slot + " " + string(sc.State)
			if sc.Code != nil {
				state += " " + *sc.Code
			}
		}
		return fmt.Sprintf("%s, %s, asked %d", c.Health, state, len(w.broker.grants)-before)
	}
	const failed = grant.RefusalAccountProbeFailed
	for i, s := range []struct {
		slot, refusal, want string
		wait                time.Duration
	}{
		{"default", failed, "failing, none, asked 1", 0},
		{"stream", "", "failing, stream accepted, asked 1", 0},
		{"stream", failed, "failing, stream accepted, asked 0", 0}, // within the interval: the slot's last outcome
		{"default", "", "ok, none, asked 1", admin.CheckInterval},
		{"stream", failed, "ok, stream unusable " + failed + ", asked 1", 0},
	} {
		w.clock.Advance(s.wait)
		if got := check(s.slot, s.refusal); got != s.want {
			t.Errorf("%d: %s, want %s", i, got, s.want)
		}
	}
}

// The broker is ahead of the gateway: it knows the connection's major, the gateway doesn't. So the gateway can't tell what
// a slot is, nor whether the broker tried it with the service: it says only that the broker has the credential, leaves the
// connection's health alone, and keeps the limit for everyone.
func TestCheckOfASlotOfAnUnknownMajor(t *testing.T) {
	w := newWorld(t)
	preset := gen.ShortcutReadOnly
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: "slack", Label: "chat", Shortcut: &preset}})
	if err != nil {
		t.Fatal(err)
	}
	con := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	w.holds(con.Id)
	rec := w.broker.records[con.Id]
	rec.Major = 99
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Id: con.Id, Object: obj, Label: "chat"}}}); err != nil {
		t.Fatal(err)
	}
	if got := w.get("chat").ConnectorMajor; got != 99 {
		t.Fatalf("major %d", got)
	}
	for _, slot := range []string{"mcp", "stream"} {
		before := len(w.broker.grants)
		for i := range 2 {
			out, err := w.admin.CheckConnection(w.as(), gen.CheckConnectionRequestObject{Connection: "chat", Body: &gen.ConnectionCheck{Slot: &slot}})
			if err != nil {
				t.Fatal(err)
			}
			c := gen.Connection(out.(gen.CheckConnection200JSONResponse))
			if c.Health != gen.ConnectionHealthUnknown || c.HealthCheckedAt != nil {
				t.Errorf("%s: health %s", slot, c.Health)
			}
			if c.SlotCheck == nil || c.SlotCheck.Slot != slot || c.SlotCheck.State != gen.ConnectionSlotCheckStateStored {
				t.Errorf("%s, check %d: %+v", slot, i+1, c.SlotCheck)
			}
		}
		if n := len(w.broker.grants) - before; n != 1 {
			t.Errorf("%s: the owner's two checks asked the broker %d times", slot, n)
		}
	}
}

// upgradedWorld is a gateway that knows two majors of a connector, whose uploads go to a server of each major's own, and
// a connection "work" that its broker's host has moved from the first to the second.
func upgradedWorld(t *testing.T, second func(*manifest.Manifest)) *world {
	t.Helper()
	c := github.Connector()
	mf, err := manifests.Get(c.ID, c.Major)
	if err != nil {
		t.Fatal(err)
	}
	var srcs []catalog.Source
	for major, uploads := range map[int]string{1: "uploads.github.com", 2: "uploads2.github.com"} {
		m, err := manifest.Decode([]byte(strings.ReplaceAll(string(mf.JSON), "uploads.github.com", uploads)))
		if err != nil {
			t.Fatal(err)
		}
		c.Major, m.Version = major, strconv.Itoa(major)+".0.0"
		if major == 2 && second != nil {
			second(&m)
		}
		srcs = append(srcs, catalog.Source{Connector: c, Manifest: m, Digest: mf.Digest})
	}
	reg, err := catalog.NewRegistry(srcs...)
	if err != nil {
		t.Fatal(err)
	}
	w := newWorldWith(t, func(cfg *admin.Config) { cfg.Registry = reg })
	major, preset := 1, gen.ShortcutReadOnly
	res, err := w.admin.CreateConnection(w.as(), gen.CreateConnectionRequestObject{Body: &gen.ConnectionCreate{
		BrokerGroup: "default", Connector: c.ID, Major: &major, Label: "work", Shortcut: &preset}})
	if err != nil {
		t.Fatal(err)
	}
	con := gen.Connection(res.(gen.CreateConnection201JSONResponse))
	if con.ConnectorMajor != 1 {
		t.Fatalf("made with major %d", con.ConnectorMajor)
	}
	w.holds(con.Id)
	rec := w.broker.records[con.Id]
	rec.Major = 2
	obj, err := brokerlocal.Marshal(rec)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := sendReport(routing.NewState(w.st.WithWorkspace, nil), w.ctx, w.wsp, w.broker.brk, 1, &brokerv1.StateReport{
		Changes: []*brokerv1.ChangeOutcome{{Status: "applied_locally", Kind: brokerv1.ChangeProposal_CREATE, Id: con.Id, Object: obj,
			Label: "work"}}}); err != nil {
		t.Fatal(err)
	}
	return w
}

// The broker's operator upgraded a connection to a major whose files go to another server. The servers a credential is
// sealed for are the record's, or the broker refuses every credential entered from then on.
func TestSealTargetAfterAMajorUpgrade(t *testing.T) {
	w := upgradedWorld(t, nil)
	target, err := w.admin.GetSealTarget(w.as(), gen.GetSealTargetRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if to := strings.Join(target.(gen.GetSealTarget200JSONResponse).Destination, "\n"); !strings.Contains(to, "https://uploads2.github.com") {
		t.Errorf("sealed for\n%s", to)
	}
}

// TestAMajorUpgradeReachesTheGateway: the upgrade on the broker's host comes back in the reported record. A gateway that
// kept the old major would offer the old major's ops and refresh the record to the old major's servers.
func TestAMajorUpgradeReachesTheGateway(t *testing.T) {
	w := upgradedWorld(t, func(m *manifest.Manifest) {
		m.Fence["default"] = append(slices.Clone(m.Fence["default"]), "https://uploads2.github.com/")
	})
	res, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	v := res.(gen.GetConnection200JSONResponse).Body
	if v.ConnectorMajor != 2 || v.ConnectorVersion == nil || *v.ConnectorVersion != "1.0.0" {
		t.Errorf("major %d, version %v; want major 2 and the version of the last refresh, 1.0.0", v.ConnectorMajor, v.ConnectorVersion)
	}
	plan, err := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	if to := fmt.Sprint(plan.(gen.GetConnectionRefresh200JSONResponse).Added); !strings.Contains(to, "uploads2.github.com") {
		t.Errorf("a refresh adds %s", to)
	}
}

// TestAMajorUpgradeThatAsksForMoreScopes: the record alone can't show that the new major's sign-in asks for more. The
// version of the old major does: without it the refresh counts the connection as current and nobody signs in again.
func TestAMajorUpgradeThatAsksForMoreScopes(t *testing.T) {
	w := upgradedWorld(t, func(m *manifest.Manifest) {
		for i := range m.Auth.Variants {
			if o := m.Auth.Variants[i].OAuth; o != nil {
				o.Scopes = append(slices.Clone(o.Scopes), "workflow")
			}
		}
	})
	res, err := w.admin.GetConnectionRefresh(w.as(), gen.GetConnectionRefreshRequestObject{Connection: "work"})
	if err != nil {
		t.Fatal(err)
	}
	plan := res.(gen.GetConnectionRefresh200JSONResponse)
	if len(plan.Added)+len(plan.Removed) != 0 {
		t.Fatalf("the record changes too: +%v -%v", plan.Added, plan.Removed)
	}
	if plan.UpToDate || !plan.SignInAgain || plan.FromVersion == nil || *plan.FromVersion != "1.0.0" || plan.ToVersion != "2.0.0" {
		t.Errorf("up to date %v, sign in again %v, from %v to %s; want a new sign-in, from 1.0.0 to 2.0.0",
			plan.UpToDate, plan.SignInAgain, plan.FromVersion, plan.ToVersion)
	}
}

// recordDigest is the record_digest a connection's view shows, as an adopting client reads it.
func (w *world) recordDigest(ref string) string {
	w.t.Helper()
	res, err := w.admin.GetConnection(w.as(), gen.GetConnectionRequestObject{Connection: ref})
	if err != nil {
		w.t.Fatal(err)
	}
	v := res.(gen.GetConnection200JSONResponse).Body
	if v.RecordDigest == nil {
		w.t.Fatalf("%s: no record_digest", ref)
	}
	return *v.RecordDigest
}
