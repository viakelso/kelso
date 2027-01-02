package audit

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
)

// Offline verification of an approval from an audit export (ADR-0027 §5): every evidence
// of every decision, passkey or upstream. The export is verified first (VerifyFile: entries, chain, checkpoints under
// the pinned keys); the decision is then checked against entries of that same verified export:
//
//	approval.decided (statement, evidence set, challenge, its creation, floor)
//	  → WebAuthn evidence → the decider's passkey.registered entry before the decision
//	  → upstream evidence → the upstream.key_seen entry before the decision holding the token's key,
//	                        the decider's upstream.linked entry before it (and no unlink in between),
//	                        the provider's client from the last settings.idp_changed entry before it
//	  → under floor_passkey (settings.confirmations_changed before it), a floor decision needs both kinds
//
// Times are the entries' own (the decision's time, never the verifier's clock), so a decision a year old verifies as
// it did on the day. An upstream decision is only as good as the provider key and the gateway's record of it: the
// key isn't anchored anywhere but in the gateway's log.

// Events the export verification reads, as the gateway writes them (gateway/internal/audit/identity_events.go).
const (
	eventUpstreamKeySeen       = "upstream.key_seen"
	eventUpstreamLinked        = "upstream.linked"
	eventUpstreamUnlinked      = "upstream.unlinked"
	eventSettingsIdPChanged    = "settings.idp_changed"
	eventSettingsConfirmations = "settings.confirmations_changed"
)

// Confirmation methods: of a decision as its evidence shows, and of the workspace as settings.confirmations_changed
// records it (ADR-0027 §1, §7, with floor_passkey "on" or "off").
const (
	MethodPasskey  = "passkey"          // confirmed by a passkey assertion
	MethodUpstream = "upstream"         // confirmed by a fresh sign-in at the provider
	MethodBoth     = "upstream+passkey" // a floor decision under floor_passkey: both
	MethodClient   = "client"           // a client app's signed decision (docs/design/35-client-approvals.md)
	floorPasskeyOn = "on"
	clientNote     = "a client decision is only as good as the app's key and the gateway's app.keys_seen record of it, which must precede the decision; the step-up it reports (amr, auth_time) is the app's claim, which nothing offline can check"
	upstreamNote   = "an upstream decision is only as good as the provider key and the gateway's upstream.key_seen record of it: the key isn't anchored anywhere else (ADR-0027 §5)"
)

// UpstreamDecision is the upstream half of a verified decision, for display.
type UpstreamDecision struct {
	Issuer     string    `json:"iss"`
	Subject    string    `json:"sub"`
	Client     string    `json:"client_id"`
	Challenge  string    `json:"challenge"`
	Kid        string    `json:"kid,omitempty"`
	Alg        string    `json:"alg"`
	Thumbprint string    `json:"thumbprint"`
	JWKSURI    string    `json:"jwks_uri,omitempty"`
	KeySeen    uint64    `json:"key_seen_entry"` // the upstream.key_seen entry whose key verified the token
	Linked     uint64    `json:"linked_entry"`   // the upstream.linked entry of the decider's link
	AuthTime   time.Time `json:"auth_time"`
	ACR        string    `json:"acr,omitempty"`
	AMR        []string  `json:"amr,omitempty"`
	// Published is set by --check-jwks: whether the provider still publishes the key at jwks_uri.
	Published *bool `json:"still_published,omitempty"`
}

// JWKSFetcher fetches a provider's published key set (--check-jwks, the one online step).
type JWKSFetcher func(ctx context.Context, uri string) ([]byte, error)

// ExportOptions configure VerifyApprovalExport.
type ExportOptions struct {
	// CheckJWKS, when set, asks each provider whether the key that verified an upstream decision is still published.
	CheckJWKS JWKSFetcher
}

// entryRecord is one present entry of the export the approval verification reads.
type entryRecord struct {
	seq  uint64
	body json.RawMessage
	f    entryFields
}

type entryFields struct {
	Kind      string    `json:"kind"`
	Event     string    `json:"event"`
	Time      time.Time `json:"time"`
	Approval  string    `json:"approval"`
	Decider   string    `json:"decider"`
	Decision  string    `json:"decision"`
	Statement []byte    `json:"statement"`
	Evidence  []byte    `json:"evidence"`
	// A client decision's members (35 Audit).
	Via            string          `json:"via"`
	App            string          `json:"app"`
	ClientDecision string          `json:"client_decision"`
	ClientKey      clientKey       `json:"client_key"`
	Keys           []clientKey     `json:"keys"` // app.keys_seen's key set
	Cred           string          `json:"credential_id"`
	Challenge      string          `json:"challenge"`
	Created        *time.Time      `json:"challenge_created_at"`
	Floor          bool            `json:"floor"`
	User           string          `json:"user"`
	PublicKey      []byte          `json:"public_key"`
	Alg            int             `json:"alg"`
	RPID           string          `json:"rp_id"`
	Origin         string          `json:"origin"`
	IdP            string          `json:"idp"`
	Iss            string          `json:"iss"`
	Sub            string          `json:"sub"`
	Kid            string          `json:"kid"`
	JWK            json.RawMessage `json:"jwk"`
	Thumb          string          `json:"thumbprint"`
	JWKSURI        string          `json:"jwks_uri"`
	ClientID       string          `json:"client_id"`
	Method         string          `json:"method"`
	FloorPK        string          `json:"floor_passkey"`
}

// clientKey is approval.decided's client_key: the key that verified a client decision.
type clientKey struct {
	Kid string          `json:"kid"`
	JKT string          `json:"jkt"`
	JWK json.RawMessage `json:"jwk"`
}

// verifyClient checks a client decision entry: the JWS verifies with the JWK the entry records and is the entry's
// decision over the entry's statement, which names the approval and the workspace (a reject may have none); and that key is one an
// app.keys_seen entry of keysSeen (the export's, before the decision) logged for the entry's app.
func verifyClient(seq uint64, f entryFields, at time.Time, workspace, approval string, keysSeen []entryRecord) (Decision, error) {
	out := Decision{Seq: seq, Decider: f.Decider, Decision: f.Decision, Method: MethodClient, App: f.App}
	if len(f.ClientKey.JWK) == 0 {
		return out, fmt.Errorf("%w: entry %d: the client decision's key isn't recorded", ErrApproval, seq)
	}
	d, err := evidence.VerifyClientDecisionFor(f.ClientDecision, f.ClientKey.JWK, evidence.ClientDecisionWant{
		App: f.App, Decider: f.Decider, Approval: approval, Decision: f.Decision, Statement: f.Statement,
		JKT: f.ClientKey.JKT, At: at})
	if err != nil {
		return out, err
	}
	var st evidence.Statement
	if d.STHash != nil {
		if st, err = evidence.DecodeStatement(f.Statement); err != nil {
			return out, err
		}
		if st.Aid != approval || st.Wsp != workspace {
			return out, reasonErr(evidence.ReasonDecisionMismatch, "the statement names another approval or workspace")
		}
		if f.Decision != decisionDeny {
			if st.Dec != f.Decision {
				return out, reasonErr(evidence.ReasonDecisionMismatch, "the entry records another decision than the statement")
			}
			out.ServiceAnswers = st.ServiceAnswers()
		}
	}
	anchored, replacedBy := appKeyLogged(keysSeen, f.App, d.Thumbprint)
	if !anchored {
		return out, fmt.Errorf("%w: entry %d: no app.keys_seen entry of the app logged the decision's key before it", ErrApproval, seq)
	}
	out.KeyReplacedBy = replacedBy
	out.ClientKey, out.AMR = d.Thumbprint, d.AMR
	if !d.AuthTime.IsZero() {
		t := d.AuthTime
		out.AuthTime = &t
	}
	if d.STHash == nil {
		return out, nil // as a deny on kelso's page, it has no statement to show
	}
	out.Op, out.Connection, out.Broker, out.Effects = st.Op, st.Con, st.Brk, st.Eff
	out.IssuedAt, out.ExpiresAt = unix(st.Iat), unix(st.Exp)
	return out, nil
}

// appKeyLogged reports whether an app.keys_seen entry of keysSeen (in log order) logged the key with thumbprint jkt
// for app, and the app's latest entry when that one no longer held it (0 otherwise). The thumbprint is computed from
// each logged JWK and must equal the entry's jkt.
func appKeyLogged(keysSeen []entryRecord, app, jkt string) (anchored bool, replacedBy uint64) {
	var latest uint64
	holds := false
	for _, r := range keysSeen {
		if r.f.App != app {
			continue
		}
		latest, holds = r.seq, false
		for _, k := range r.f.Keys {
			pub, err := evidence.ParseUpstreamKey(k.JWK)
			if err == nil && pub.Thumbprint() == k.JKT && k.JKT == jkt {
				anchored, holds = true, true
			}
		}
	}
	if anchored && !holds {
		replacedBy = latest
	}
	return anchored, replacedBy
}

// noStatementNote says what a client's reject without a statement proves.
func noStatementNote(seq uint64) string {
	return fmt.Sprintf("entry %d: this reject names no statement: it proves who rejected the approval and through which app, not what the request was", seq)
}

// rotatedNote flags a client decision made with a key its app's latest logged set no longer held.
func rotatedNote(seq, replacedBy uint64) string {
	return fmt.Sprintf("entry %d: the app's key set logged at entry %d no longer held the decision's key (rotated out before the decision): it verified with a set kelso still had cached, which it uses for up to an hour; check the app's key change", seq, replacedBy)
}

// collector reads the export's lines as the verifier consumes them (an io.Writer behind a TeeReader) and keeps the
// entries the approval verification needs. What it keeps counts only once the export verified.
type collector struct {
	approval string
	buf      []byte
	skip     bool // the current line is longer than tlog.MaxLineBytes: the verifier refuses it
	recs     []entryRecord
	sums     []decisionSummary // every approval.decided entry, of any approval
}

// decisionSummary is what the replay checks need of any approval.decided entry: the challenge it spent, the
// statement it confirmed (and the item of it, by approval and nonce), and the provider authentications it used. Its
// evidence isn't verified here: an entry that doesn't verify can only make another decision fail, never pass.
type decisionSummary struct {
	seq       uint64
	approval  string
	confirmed bool // it approves or answers
	challenge string
	st        [32]byte
	item      string // the confirmed item's approval and nonce (itemKey), when the evidence names one
	tokens    []tokenSummary
}

// decisionDeny is the decision that carries no evidence.
const decisionDeny = "deny"

type tokenSummary struct {
	iss, sub string
	idt      [32]byte
	authTime time.Time
}

func summarize(seq uint64, f entryFields) decisionSummary {
	s := decisionSummary{seq: seq, approval: f.Approval, confirmed: f.Decision != decisionDeny,
		challenge: f.Challenge, st: sha256.Sum256(f.Statement)}
	set, err := evidence.DecodeDecisionEvidence(f.Evidence)
	if err != nil {
		return s
	}
	if it, err := itemStatement(f.Statement, itemIndex(set[0])); err == nil {
		s.item = itemKey(it)
	}
	for _, it := range set {
		if it.Upstream == nil {
			continue
		}
		tok, err := evidence.ParseIDToken(it.Upstream.IDT)
		if err != nil {
			continue
		}
		s.tokens = append(s.tokens, tokenSummary{iss: it.Upstream.Iss, sub: it.Upstream.Sub,
			idt: sha256.Sum256([]byte(it.Upstream.IDT)), authTime: tok.Claims.AuthTime})
	}
	return s
}

var collected = []string{tlog.EventApprovalDecided, tlog.EventPasskeyRegistered, tlog.EventAppKeysSeen, eventUpstreamKeySeen,
	eventUpstreamLinked, eventUpstreamUnlinked, eventSettingsIdPChanged, eventSettingsConfirmations}

func (c *collector) Write(p []byte) (int, error) {
	n := len(p)
	for len(p) > 0 {
		i := bytes.IndexByte(p, '\n')
		chunk := p
		if i >= 0 {
			chunk = p[:i]
		}
		if !c.skip {
			if len(c.buf)+len(chunk) > tlog.MaxLineBytes {
				c.skip, c.buf = true, nil
			} else {
				c.buf = append(c.buf, chunk...)
			}
		}
		if i < 0 {
			break
		}
		if !c.skip {
			c.line(c.buf)
		}
		c.buf, c.skip, p = c.buf[:0], false, p[i+1:]
	}
	return n, nil
}

// flush handles a last line without a newline.
func (c *collector) flush() {
	if !c.skip && len(c.buf) > 0 {
		c.line(c.buf)
	}
}

func (c *collector) line(b []byte) {
	var l struct {
		Type    string          `json:"type"`
		Seq     uint64          `json:"seq"`
		Entry   json.RawMessage `json:"entry"`
		State   tlog.State      `json:"state"`
		Content json.RawMessage `json:"content"`
	}
	if json.Unmarshal(b, &l) != nil || l.Type != tlog.LineEntry || len(l.Entry) == 0 ||
		(l.State != tlog.StatePresent && l.State != "") {
		return
	}
	// Two parts that contradict each other fail the export's verification.
	body, err := tlog.Record{Entry: l.Entry, Content: l.Content}.Body()
	if err != nil {
		return
	}
	var f entryFields
	if json.Unmarshal(body, &f) != nil || !slices.Contains(collected, f.Event) {
		return
	}
	if f.Event == tlog.EventApprovalDecided {
		if len(f.Statement) == 0 {
			// The gateway logs the statement once, inside the evidence that signs it.
			if set, err := evidence.DecodeDecisionEvidence(f.Evidence); err == nil {
				f.Statement = set.Statement()
			}
		}
		c.sums = append(c.sums, summarize(l.Seq, f))
		if f.Approval != c.approval {
			return
		}
	}
	c.recs = append(c.recs, entryRecord{seq: l.Seq, body: slices.Clone(body), f: f})
}

// VerifyApprovalExport verifies an approval offline from an audit export (kelso audit verify --export's format):
// the export verifies under the log keys (as VerifyFile), and then every evidence of every decision on approval
// verifies against entries of the export that precede the decision. The export must reach back to those entries
// (the passkey's registration, the provider key's first use, the link, the provider's client); a whole export
// always does. Status is StatusPartial when the export couldn't be compared with the checkpoint verified before.
func VerifyApprovalExport(ctx context.Context, r io.Reader, log Log, st *config.AuditState, approval string, opts ExportOptions) (ApprovalResult, error) {
	res := ApprovalResult{Approval: approval, Origin: log.Origin, Decisions: []Decision{}}
	if approval == "" {
		return res, fmt.Errorf("%w: name the approval to verify from an export", ErrApproval)
	}
	if log.Workspace == "" {
		return res, fmt.Errorf("%w: the log origin %q names no workspace", ErrApproval, log.Origin)
	}
	c := &collector{approval: approval}
	fr, err := VerifyFile(io.TeeReader(r, c), log, st, FileOptions{})
	if err != nil {
		return res, err
	}
	c.flush()
	res.Checkpoint, res.Notes = fr.Checkpoint, fr.Notes
	if fr.Status == StatusFailed {
		msg := "the export doesn't verify"
		if len(fr.Report.Problems) > 0 {
			msg += ": " + fr.Report.Problems[0].String()
		}
		return res, fmt.Errorf("%w: %s", ErrApproval, msg)
	}
	var decisions []entryRecord
	for _, rec := range c.recs {
		if rec.f.Event == tlog.EventApprovalDecided {
			decisions = append(decisions, rec)
		}
	}
	if len(decisions) == 0 {
		return res, fmt.Errorf("%w: the export holds no decision of %s", ErrApproval, approval)
	}
	upstream, client := false, false
	for _, d := range decisions {
		if d.seq > fr.Checkpoint {
			res.Status = StatusPending
			return res, ErrApprovalPending
		}
		dec, err := verifyDecision(c.recs, c.sums, d, log.Workspace, approval)
		if err != nil {
			return res, fmt.Errorf("%w: entry %d: %w", ErrApproval, d.seq, err)
		}
		if dec.Upstream != nil {
			upstream = true
			if opts.CheckJWKS != nil {
				if err := checkPublished(ctx, opts.CheckJWKS, dec.Upstream); err != nil {
					return res, err
				}
				if !*dec.Upstream.Published {
					res.Notes = append(res.Notes, fmt.Sprintf("entry %d: the provider no longer publishes the key that signed the token (rotated or withdrawn): the decision still verifies against the key the log recorded", d.seq))
				}
			}
		}
		client = client || dec.Method == MethodClient
		if dec.Method == MethodClient && dec.IssuedAt.IsZero() {
			res.Notes = append(res.Notes, noStatementNote(d.seq))
		}
		if dec.KeyReplacedBy != 0 {
			res.Notes = append(res.Notes, rotatedNote(d.seq, dec.KeyReplacedBy))
		}
		res.Decisions = append(res.Decisions, dec)
	}
	if upstream {
		res.Notes = append(res.Notes, upstreamNote)
	}
	if client {
		res.Notes = append(res.Notes, clientNote)
	}
	res.Status, res.Anchored, res.OK = StatusOK, true, true
	if fr.Status == StatusPartial {
		res.Status, res.Anchored, res.OK = StatusPartial, false, false
	}
	return res, nil
}

// itemKey names a confirmed statement item: its approval and its nonce. The gateway builds each statement with a
// fresh nonce and spends it once, so no two entries confirm the same item.
func itemKey(s evidence.Statement) string {
	return s.Aid + "\x00" + string(s.Nonce)
}

// DecisionSkew is how far an approval.decided entry's time may lie past the statement's exp: the gateway refuses a
// decision at or after exp, and its entry is written in the same transaction, so the bound is the clock skew
// ADR-0027 §2.4 caps (evidence.UpstreamMaxSkew, 120 s) and nothing more lenient.
const DecisionSkew = evidence.UpstreamMaxSkew

// reasonErr is an evidence failure with its stable reason.
func reasonErr(r evidence.UpstreamReason, detail string) error {
	return &evidence.UpstreamError{Reason: r, Detail: detail}
}

// verifyDecision checks one approval.decided entry against the entries before it.
func verifyDecision(recs []entryRecord, sums []decisionSummary, d entryRecord, workspace, approval string) (Decision, error) {
	f := d.f
	if f.Via == MethodClient {
		var keysSeen []entryRecord
		for _, r := range recs {
			if r.seq < d.seq && r.f.Event == tlog.EventAppKeysSeen && r.f.Kind == tlog.KindAdmin {
				keysSeen = append(keysSeen, r)
			}
		}
		return verifyClient(d.seq, f, f.Time, workspace, approval, keysSeen)
	}
	out := Decision{Seq: d.seq, Decider: f.Decider, Decision: f.Decision}
	if f.Decision == decisionDeny {
		// A deny carries no statement or evidence; nothing to verify beyond the entry itself.
		return out, nil
	}
	set, err := evidence.DecodeDecisionEvidence(f.Evidence)
	if err != nil {
		return out, err
	}
	var (
		stmt  evidence.Statement
		batch bool
		kinds []evidence.Kind
	)
	for _, it := range set {
		var st []byte
		var who string
		if it.WebAuthn != nil {
			st, who = it.WebAuthn.ST, it.WebAuthn.Who
		} else {
			st, who = it.Upstream.ST, it.Upstream.Who
		}
		if !bytes.Equal(st, f.Statement) || who != f.Decider {
			return out, reasonErr(evidence.ReasonDecisionMismatch, "the evidence's statement or decider differs from the entry's")
		}
		kinds = append(kinds, it.Kind())
	}
	if len(set) == 2 && !sameIndex(set[0], set[1]) {
		return out, reasonErr(evidence.ReasonDecisionMismatch, "the two evidences confirm different batch items")
	}
	before := func(event string) []entryRecord {
		var out []entryRecord
		for _, r := range recs {
			if r.seq < d.seq && r.f.Event == event {
				out = append(out, r)
			}
		}
		return out
	}
	method, floorPK := MethodPasskey, false
	for _, r := range before(eventSettingsConfirmations) {
		if r.f.Method != "" {
			method = r.f.Method
		}
		if r.f.FloorPK != "" {
			floorPK = r.f.FloorPK == floorPasskeyOn
		}
	}
	// Floor-ness is the signed statement's (ADR-0027 §7), so an entry that leaves it out can't skip the check; an
	// entry that disagrees with the statement is refused after it.
	signed, err := itemStatement(f.Statement, itemIndex(set[0]))
	if err != nil {
		return out, err
	}
	if signed.Floor && floorPK && method == MethodUpstream && len(kinds) != 2 {
		return out, reasonErr(evidence.ReasonFloorEvidence, "a floor decision under floor_passkey needs both an upstream confirmation and a passkey assertion")
	}
	// floor_evidence is checked before the entry's floor is compared with the statement's, so a floor decision that
	// lacks an evidence is named as such even when its entry also leaves floor out.
	if f.Floor != signed.Floor {
		return out, reasonErr(evidence.ReasonDecisionMismatch, "the entry's floor differs from the signed statement's")
	}
	// The method is exclusive (ADR-0027 §1): passkey mode takes a passkey assertion alone, upstream mode an upstream
	// confirmation, with the floor passkey's assertion beside it at most.
	switch {
	case method == MethodPasskey && (len(kinds) != 1 || kinds[0] != evidence.KindWebAuthn):
		return out, reasonErr(evidence.ReasonMethod, "the workspace confirmed with passkeys at the decision (settings.confirmations_changed, passkey when none is recorded)")
	case method == MethodUpstream && kinds[0] != evidence.KindUpstream:
		return out, reasonErr(evidence.ReasonMethod, "the workspace confirmed upstream at the decision: a passkey assertion alone doesn't confirm")
	case method != MethodPasskey && method != MethodUpstream:
		return out, reasonErr(evidence.ReasonMethod, "the recorded confirmation method is unknown")
	}
	out.Floor = signed.Floor
	var (
		upEv   *evidence.UpstreamEvidence
		upAuth time.Time
	)
	for _, it := range set {
		if it.WebAuthn != nil {
			v, pk, err := verifyPasskeyItem(*it.WebAuthn, f, before(tlog.EventPasskeyRegistered))
			if err != nil {
				return out, err
			}
			stmt, batch = v.Statement, v.InBatch
			out.Passkey, out.Credential = pk, base64.RawURLEncoding.EncodeToString(it.WebAuthn.Cred)
			out.UV, out.SignCount = v.Flags&evidence.FlagUV != 0, v.SignCount
			continue
		}
		u, v, err := verifyUpstreamItem(*it.Upstream, f, before)
		if err != nil {
			return out, err
		}
		stmt, batch, out.Upstream = v.Statement, v.InBatch, u
		upEv, upAuth = it.Upstream, v.AuthTime
	}
	if err := checkReplay(sums, d, itemKey(stmt), upEv, upAuth); err != nil {
		return out, err
	}
	if stmt.Aid != approval || stmt.Wsp != workspace {
		return out, reasonErr(evidence.ReasonDecisionMismatch, "the statement names another approval or workspace")
	}
	if stmt.Dec != f.Decision {
		return out, reasonErr(evidence.ReasonDecisionMismatch, "the entry records another decision than the statement")
	}
	out.ServiceAnswers = stmt.ServiceAnswers()
	if f.Time.After(unix(stmt.Exp).Add(DecisionSkew)) {
		return out, reasonErr(evidence.ReasonStatementExpired, "the decision was logged after the statement's exp")
	}
	switch {
	case len(kinds) == 2:
		out.Method = MethodBoth
	case kinds[0] == evidence.KindUpstream:
		out.Method = MethodUpstream
	default:
		out.Method = MethodPasskey
	}
	out.InBatch, out.Op, out.Connection, out.Broker, out.Effects = batch, stmt.Op, stmt.Con, stmt.Brk, stmt.Eff
	out.IssuedAt, out.ExpiresAt = unix(stmt.Iat), unix(stmt.Exp)
	return out, nil
}

// checkReplay applies, across every decision of the export, the gateway's single-use rules (ADR-0027 §3), whatever
// the method: no earlier entry confirmed the same statement item (approval and nonce); the decision's
// challenge wasn't spent before for another statement or for the same approval; and its provider authentication was
// used by no earlier decision on its link (iss, sub): not the same token (the consumed set), and not another token
// with the same auth_time. Log order isn't the order the gateway accepted the tokens in (a floor decision's upstream
// half is accepted at the callback and logged at the passkey touch, ADR-0027 §7), so auth_times are compared for
// equality, never order. Entries of one batch decision share the challenge, the statement bytes and the token, so
// they don't count against each other; entries the export redacts aren't collected and don't count at all.
func checkReplay(sums []decisionSummary, d entryRecord, item string, up *evidence.UpstreamEvidence, authTime time.Time) error {
	st := sha256.Sum256(d.f.Statement)
	var idt [32]byte
	if up != nil {
		idt = sha256.Sum256([]byte(up.IDT))
	}
	for _, s := range sums {
		if s.seq >= d.seq {
			continue
		}
		if s.confirmed && s.item == item {
			return reasonErr(evidence.ReasonStatementReused, fmt.Sprintf("entry %d confirmed this statement before", s.seq))
		}
		if d.f.Challenge != "" && s.challenge == d.f.Challenge && (s.st != st || s.approval == d.f.Approval) {
			return reasonErr(evidence.ReasonChallengeReused, fmt.Sprintf("entry %d spent the challenge before", s.seq))
		}
		if up == nil {
			continue
		}
		for _, tk := range s.tokens {
			if tk.iss != up.Iss || tk.sub != up.Sub {
				continue
			}
			sibling := tk.idt == idt && s.challenge == d.f.Challenge && s.st == st
			if !sibling && (tk.idt == idt || tk.authTime.Equal(authTime)) {
				return reasonErr(evidence.ReasonAuthTimeReplay, fmt.Sprintf("entry %d used this authentication on the link before", s.seq))
			}
		}
	}
	return nil
}

// itemIndex is the batch index an evidence names, or nil for a single statement.
func itemIndex(e evidence.EvidenceItem) *uint {
	if e.WebAuthn != nil {
		return e.WebAuthn.I
	}
	return e.Upstream.I
}

// itemStatement decodes the statement an evidence confirms: st itself, or its batch item i.
func itemStatement(st []byte, i *uint) (evidence.Statement, error) {
	if i == nil {
		s, err := evidence.DecodeStatement(st)
		if err != nil {
			return s, reasonErr(evidence.ReasonStatement, "statement")
		}
		return s, nil
	}
	b, err := evidence.DecodeBatch(st)
	if err != nil || *i >= uint(len(b.Items)) {
		return evidence.Statement{}, reasonErr(evidence.ReasonStatement, "batch item")
	}
	return b.Items[*i], nil
}

func sameIndex(a, b evidence.EvidenceItem) bool {
	x, y := itemIndex(a), itemIndex(b)
	return (x == nil) == (y == nil) && (x == nil || *x == *y)
}

// verifyPasskeyItem verifies a WebAuthn evidence against a passkey.registered entry of the decider for its
// credential, made before the decision; the entry's credential_id, when present, must be the evidence's.
func verifyPasskeyItem(ev evidence.Evidence, f entryFields, passkeys []entryRecord) (evidence.Verified, uint64, error) {
	cred := base64.RawURLEncoding.EncodeToString(ev.Cred)
	if f.Cred != "" && subtle.ConstantTimeCompare([]byte(f.Cred), []byte(cred)) != 1 {
		return evidence.Verified{}, 0, reasonErr(evidence.ReasonDecisionMismatch, "the entry's credential differs from the evidence's")
	}
	lastErr := errors.New("no passkey.registered entry of the decider for this credential before the decision")
	for _, p := range passkeys {
		if p.f.User != f.Decider || p.f.Cred != cred {
			continue
		}
		v, err := evidence.VerifyAssertion(ev, evidence.Key{CredentialID: ev.Cred, COSEKey: p.f.PublicKey, Alg: p.f.Alg,
			RPID: p.f.RPID, Origin: p.f.Origin})
		if err != nil {
			lastErr = err
			continue
		}
		return v, p.seq, nil
	}
	return evidence.Verified{}, 0, fmt.Errorf("assertion: %w", lastErr)
}

// verifyUpstreamItem verifies an upstream evidence against the link, the client and the provider key the log
// recorded before the decision.
func verifyUpstreamItem(ev evidence.UpstreamEvidence, f entryFields, before func(string) []entryRecord) (*UpstreamDecision, evidence.UpstreamVerified, error) {
	var v evidence.UpstreamVerified
	if ev.CID != f.Challenge {
		return nil, v, reasonErr(evidence.ReasonDecisionMismatch, "the evidence's challenge differs from the entry's")
	}
	if f.Created == nil || f.Created.IsZero() {
		return nil, v, reasonErr(evidence.ReasonChallengeUnrecorded, "")
	}
	// The link: the last upstream.linked of the decider for (iss, sub), not unlinked since.
	var link *entryRecord
	for _, r := range before(eventUpstreamLinked) {
		if r.f.User == f.Decider && r.f.Iss == ev.Iss && r.f.Sub == ev.Sub {
			link = &r
		}
	}
	if link != nil {
		for _, r := range before(eventUpstreamUnlinked) {
			if r.seq > link.seq && r.f.User == f.Decider && r.f.Iss == ev.Iss && r.f.Sub == ev.Sub {
				link = nil
				break
			}
		}
	}
	if link == nil {
		return nil, v, reasonErr(evidence.ReasonLinkUnknown, "no link of the decider to this subject before the decision")
	}
	// The client is the last settings.idp_changed's for the link's provider. A new issuer removes every link (ADR-0027
	// §4), so the link must be under the provider's issuer and no change to another issuer may follow it, even one
	// the provider later returned from.
	client, issuer, moved := "", "", false
	for _, r := range before(eventSettingsIdPChanged) {
		if r.f.IdP == link.f.IdP {
			client, issuer = r.f.ClientID, r.f.Iss
			if r.seq > link.seq && r.f.Iss != link.f.Iss {
				moved = true
			}
		}
	}
	if client != "" && (moved || issuer != link.f.Iss) {
		return nil, v, reasonErr(evidence.ReasonLinkUnknown, "the provider's issuer changed after the link, which removes it")
	}
	if client == "" {
		return nil, v, reasonErr(evidence.ReasonClientUnknown, "no client recorded for the link's provider before the decision")
	}
	tok, err := evidence.ParseIDToken(ev.IDT)
	if err != nil {
		return nil, v, err
	}
	lk := evidence.UpstreamLink{Issuer: link.f.Iss, Subject: link.f.Sub, ClientID: client}
	var lastErr error
	for _, r := range before(eventUpstreamKeySeen) {
		if r.f.Iss != ev.Iss || (r.f.IdP != "" && r.f.IdP != link.f.IdP) || (tok.Kid != "" && r.f.Kid != tok.Kid) {
			continue
		}
		key, err := evidence.ParseUpstreamKey(r.f.JWK)
		if err == nil && key.Thumbprint() != r.f.Thumb {
			err = reasonErr(evidence.ReasonKey, "the recorded thumbprint isn't the key's")
		}
		if err == nil {
			v, err = evidence.VerifyUpstream(ev, key, lk, f.Time, *f.Created)
		}
		if err != nil {
			lastErr = err
			continue
		}
		return &UpstreamDecision{Issuer: v.Issuer, Subject: v.Subject, Client: client, Challenge: ev.CID, Kid: v.Kid,
			Alg: v.Alg, Thumbprint: v.Thumbprint, JWKSURI: r.f.JWKSURI, KeySeen: r.seq, Linked: link.seq,
			AuthTime: v.AuthTime, ACR: v.ACR, AMR: v.AMR}, v, nil
	}
	if lastErr == nil {
		lastErr = reasonErr(evidence.ReasonKeyUnknown, "no upstream.key_seen entry before the decision holds the token's key")
	}
	return nil, v, lastErr
}

// MaxJWKSBytes bounds a provider's key set fetched by --check-jwks (a safety bound on a remote document).
const MaxJWKSBytes = 1 << 20

// checkPublished asks the provider whether the key that verified u is still in its key set.
func checkPublished(ctx context.Context, fetch JWKSFetcher, u *UpstreamDecision) error {
	if u.JWKSURI == "" {
		return fmt.Errorf("%w: the upstream.key_seen entry names no jwks_uri to check", ErrApproval)
	}
	raw, err := fetch(ctx, u.JWKSURI)
	if err != nil {
		return fmt.Errorf("audit: --check-jwks: %w", err)
	}
	if len(raw) > MaxJWKSBytes {
		return errors.New("audit: --check-jwks: the provider's key set is too large")
	}
	var set struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(raw, &set); err != nil {
		return errors.New("audit: --check-jwks: the provider's key set isn't a JWK set")
	}
	found := false
	for _, k := range set.Keys {
		if key, err := evidence.ParseUpstreamKey(k); err == nil && key.Thumbprint() == u.Thumbprint {
			found = true
			break
		}
	}
	u.Published = &found
	return nil
}
