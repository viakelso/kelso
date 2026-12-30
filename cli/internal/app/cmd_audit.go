package app

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/internal/argv"
	"viakelso.com/kelso/cli/internal/clierr"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/cli/internal/output"
	"viakelso.com/kelso/pkg/brokerlog"
	"viakelso.com/kelso/pkg/gatewayid"
	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
	"viakelso.com/kelso/sdk/go/api"
)

// Error codes of the audit commands: a log or approval that doesn't verify, and one that verified but isn't tied to
// the checkpoint verified before (offline). Both exit 1, after the report. And an approval no checkpoint covers yet.
const (
	codeAuditInvalid = "audit_invalid"
	codeAuditPartial = "audit_partial"
	// codeAuditPending: an approval's entries are newer than the latest checkpoint; nothing is wrong, retry later
	// (exit 7).
	codeAuditPending = "audit_pending"
	// codeAuditWithheld: the gateway shows the caller an approval without its evidence, so nothing was verified.
	codeAuditWithheld = "audit_withheld"
)

func init() {
	register(&command{
		name:    "audit verify",
		summary: "Verify the audit log: entries, chain, Merkle roots and checkpoints, against the log keys pinned at login",
		// Online it fetches the gateway's latest checkpoint, proves it consistent with the last one verified, and checks
		// every entry since the last full verification (or from the first with --full). Offline it checks an export
		// file. Either way checkpoints count only when signed by a pinned key within its window.
		examples: []string{
			"kelso audit verify",
			"kelso audit verify --full",
			"kelso audit verify --since 18000",
			"kelso audit verify --export audit.jsonl",
			"kelso audit verify --export audit.jsonl --vkey 'kelso.example.org/t/wsp_…+1a2b3c4d+AX…'",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "full", Kind: argv.Bool, Help: "verify from the first entry, not from where the last verification ended"},
			{Name: "since", Kind: argv.Int, Help: "verify from this sequence number on, bound to the checkpoint's root through an inclusion proof (the chain starts from the gateway's value before it)"},
			{Name: "export", Kind: argv.String, Help: "verify this export file (JSON Lines) offline instead of the gateway's log"},
			{Name: "complete", Kind: argv.Bool, Help: "with --export: the export claims to reach the log's head (the checkpoint verified before must be in it)"},
			{Name: "vkey", Kind: argv.List, Help: "offline: trust these log keys (note verifier keys) instead of the ones pinned at login"},
			{Name: "expect", Kind: argv.List, Help: "when no log key is pinned yet: the log keys (note verifier keys) the gateway operator gave you; without it a terminal asks"},
			{Name: "repin", Kind: argv.Bool, Help: "the gateway serves another workspace's log than the pinned one (audit_origin_changed): pin its keys once you confirm them with --expect or on a terminal (the gateway identity alone does not count)"},
		}},
		run: runAuditVerify,
	})
	register(&command{
		name:    "audit verify-approval",
		summary: "Verify an approval: checkpoint, inclusion of its entries, the statement and every evidence of each decision (passkey, upstream or a client app's signed decision)",
		// An upstream decision (ADR-0027) verifies from an audit export: its ID token against the provider key the
		// log recorded (upstream.key_seen) before the decision, and the decider's link (upstream.linked). It is only
		// as good as that key and the gateway's record of it; --check-jwks asks the provider whether the key is
		// still published, the one online step. A client app's decision (35) verifies with the app key the log
		// recorded in the entry; the step-up it reports is the app's claim.
		examples: []string{
			"kelso audit verify-approval apr_01J…",
			"kelso audit verify-approval apr_01J… --save apr.json",
			"kelso audit verify-approval --evidence apr.json",
			"kelso audit verify-approval apr_01J… --export audit.jsonl",
			"kelso audit verify-approval apr_01J… --export audit.jsonl --check-jwks",
		},
		spec: argv.Spec{Args: []argv.Arg{{Name: "approval"}}, Flags: []argv.Flag{
			{Name: "evidence", Kind: argv.String, Help: "verify this saved evidence document offline instead of fetching it"},
			{Name: "export", Kind: argv.String, Help: "verify the approval offline from this audit export (JSON Lines): every evidence of each decision, passkey, upstream or client app, against the entries before it"},
			{Name: "check-jwks", Kind: argv.Bool, Help: "with --export: ask each provider whether the key that signed an upstream decision is still published (online)"},
			{Name: "save", Kind: argv.String, Help: "also write the fetched evidence document to this file (0600), to verify offline later"},
			{Name: "vkey", Kind: argv.List, Help: "offline: trust these log keys (note verifier keys) instead of the ones pinned at login"},
			{Name: "expect", Kind: argv.List, Help: "when no log key is pinned yet: the log keys (note verifier keys) the gateway operator gave you; without it a terminal asks"},
		}},
		run: runAuditVerifyApproval,
	})
	register(&command{
		name:    "audit reconcile",
		summary: "Compare a broker's signed receipts with the gateway's audit log: executions and polls the gateway hid, invented or logged as another op, connection or outcome",
		// Both sides are verified first, each against keys you hold: the receipt export against the broker's identity
		// key (bound to the broker id), the gateway's log in full against the pinned log keys. The comparison then runs
		// here, so a compromised gateway can't vouch for itself.
		examples: []string{
			"kelso-broker receipts export --out receipts.cbor   (on the broker host)",
			"kelso audit reconcile --broker brk_… --receipts receipts.cbor",
			"kelso audit reconcile --broker brk_… --receipts receipts.cbor --since 24h",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "broker", Kind: argv.String, Help: "the broker id (brk_…) the receipts are from; the export must be signed by its identity key"},
			{Name: "receipts", Kind: argv.String, Help: "the receipt export file (kelso-broker receipts export)"},
			{Name: "since", Kind: argv.String, Help: "compare only calls from this duration ago (24h) or RFC 3339 time on"},
			{Name: "grace", Kind: argv.String, Help: "how far apart the broker's and the gateway's clocks and logging may be (default 30s)"},
		}},
		run: runAuditReconcile,
	})
	register(&command{
		name:    "audit reset",
		summary: "Forget the audit checkpoint verified before (this removes rollback and fork detection until the next fetch)",
		examples: []string{
			"kelso audit reset",
			"kelso audit reset --confirm kelso.example.org/t/wsp_…",
		},
		spec: argv.Spec{Flags: []argv.Flag{
			{Name: "confirm", Kind: argv.String, Help: "the log origin, to confirm without a terminal"},
		}},
		run: runAuditReset,
	})
}

func runAuditReconcile(ctx context.Context, inv *invocation) error {
	broker, path := inv.str("broker"), inv.str("receipts")
	if broker == "" || path == "" {
		return clierr.Usage("give --broker brk_… and --receipts FILE (from `kelso-broker receipts export`)")
	}
	opts := audit.ReconcileOptions{Broker: broker}
	if v := inv.str("since"); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			opts.Since = time.Now().Add(-d)
		} else if t, err := time.Parse(time.RFC3339, v); err == nil {
			opts.Since = t
		} else {
			return clierr.Usage("--since takes a duration (24h) or an RFC 3339 time")
		}
	}
	if v := inv.str("grace"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil || d < 0 {
			return clierr.Usage("--grace takes a duration (30s)")
		}
		opts.Grace = d
		if d == 0 {
			opts.Grace = -1
		}
	}
	export, err := readFileLimit(path, brokerlog.MaxExportBytes)
	if err != nil {
		return err
	}
	s, log, err := inv.auditSession(ctx)
	if err != nil {
		return err
	}
	var res audit.ReconcileResult
	var rerr error
	err = s.store.UpdateAudit(ctx, func(st *config.AuditState) error {
		opts.Connections = s.readableConnections
		res, rerr = audit.Reconcile(ctx, s.client, log, st, export, opts)
		return nil
	})
	if err != nil {
		return err
	}
	if errors.Is(rerr, brokerlog.ErrExportFormat) {
		// The file, not the broker's log: nothing here says the log was changed.
		return clierr.New("receipts_unreadable", clierr.ExitOther, rerr.Error(),
			"check it is the whole file `kelso-broker receipts export` wrote (compare its sha256 on both hosts); "+
				"for a log larger than the limit, export a part with --since")
	}
	if errors.Is(rerr, audit.ErrReceipts) && errors.Is(rerr, brokerlog.ErrChainBroken) {
		return clierr.New("receipts_invalid", clierr.ExitOther, rerr.Error(),
			"the export decodes but its chain or signatures don't verify: export the receipts again on the broker "+
				"host; if it still fails, the broker's log was changed: keep it and investigate")
	}
	if errors.Is(rerr, audit.ErrReceipts) {
		return clierr.New("receipts_invalid", clierr.ExitOther, rerr.Error(), "")
	}
	if rerr != nil {
		return auditError(rerr)
	}
	for _, n := range res.Notes {
		inv.note("note: %s", n)
	}
	if err := inv.print(res, nil); err != nil {
		return err
	}
	switch res.Status {
	case audit.ReconcileOK:
		return nil
	case audit.ReconcileIncomplete:
		if res.Pending == 0 && res.Withheld > 0 {
			return clierr.New("reconcile_incomplete", clierr.ExitOther,
				fmt.Sprintf("%d receipt(s) belong to entries the gateway redacts for you and were not compared (withheld_receipts lists each with its connection)", res.Withheld),
				"the gateway says these connections are another member's: ask the owner whether they know these calls. If one is shared or your own whatever the gateway says, it is hiding what the broker did: treat it as compromised (docs/design/04, Response)")
		}
		if res.Undecided > 0 {
			msg := fmt.Sprintf("%d gateway entry(ies) without a receipt may be newer than the export and were not compared (undecided_entries)", res.Undecided)
			if res.Pending > 0 {
				msg += fmt.Sprintf(", and %d receipt(s) are newer than the gateway's checkpointed log (pending_grants)", res.Pending)
			}
			from := "without --from or --since"
			if res.NextSince != "" {
				from = "with --since " + res.NextSince + " or earlier (next_since)"
			}
			return clierr.New("reconcile_incomplete", clierr.ExitRetry, msg,
				"this file gives the same answer each time: wait a minute (longer than --grace), export the receipts again on the broker host "+from+
					", and run the command with the new file. It then finds each receipt or reports entry_without_receipt; an export that starts later would leave these entries out. If each new export has other undecided entries, compare the clocks of the two hosts")
		}
		return clierr.New("reconcile_incomplete", clierr.ExitRetry,
			fmt.Sprintf("%d receipt(s) are newer than the gateway's checkpointed log and were not compared (pending_grants)", res.Pending),
			"the gateway signs a checkpoint about a minute after its next call; run the command again then. A result that stays incomplete across checkpoints means the gateway does not log what the broker did: treat the gateway as compromised (docs/design/04, Response)")
	case audit.ReconcileInvalid:
		return clierr.New(codeAuditInvalid, clierr.ExitOther, "the audit log does not verify, so it was not compared with the receipts",
			"the report lists every problem; keep the export and tell the gateway operator")
	}
	return clierr.New("reconcile_mismatch", clierr.ExitOther,
		fmt.Sprintf("the broker's receipts and the gateway's audit log disagree (%d finding(s); first: %s)", len(res.Findings), res.Findings[0].Kind),
		"a receipt without an entry, an entry naming another op or connection than the receipt, or one redacted for you on a shared connection or your own (redacted_not_personal), is the gateway hiding or misdescribing what the broker did: treat the gateway as compromised (docs/design/04, Response); keep both files. A poll without a batch or summary (poll_unlogged) also has honest causes: a broker crash before a batch's ack, summaries dropped or lost while the tunnel was down or the session ended (both sides log these), or a tunnel outage still going on. Check the broker's connection and restarts at that time and the source's status, and run again after it reconnects; poll_unlogged that persists on a connected broker is the gateway hiding polls (docs/design/12, Polls). An entry without a receipt (entry_without_receipt) is a call the broker has no record of: the gateway invented it, or the broker's log lost it. Shortly before the export was taken it can also come from a broker older than this kelso, which dates a long export late: update the broker, or compare a newer export that reaches back before the entry, or use a --grace longer than the export took")
}

// readableConnections are the connections the user can see, removed ones included, with whether the gateway shows them
// the entries of each whole: a shared one's, or their own's (14 Shared and personal connections).
func (s *session) readableConnections(ctx context.Context) (map[string]audit.Connection, error) {
	me, err := s.api().GetMeWithResponse(ctx)
	if err := check(me, err, http.StatusOK); err != nil {
		return nil, err
	}
	user := me.JSON200.Principal
	if c := me.JSON200.Chain; c != nil && len(*c) > 0 {
		user = (*c)[0]
	}
	conns, err := s.listConnections(ctx, true)
	if err != nil {
		return nil, err
	}
	out := make(map[string]audit.Connection, len(conns))
	for _, c := range conns {
		out[c.ID] = audit.Connection{Label: output.Clean(c.Label), Owner: output.Clean(c.Owner),
			Readable: c.Scope == string(api.ConnectionScopeShared) || (c.Owner != "" && c.Owner == user)}
	}
	return out, nil
}

// readFileLimit reads a file the user names, refusing one larger than limit.
func readFileLimit(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return nil, clierr.Usage("cannot read " + output.Clean(path))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, clierr.Usage("cannot read " + output.Clean(path))
	}
	if int64(len(b)) > limit {
		return nil, clierr.Usage(output.Clean(path) + " is too large")
	}
	return b, nil
}

// maxEvidenceFile bounds an evidence document read from a file.
const maxEvidenceFile = kelso.MaxApprovalEvidenceBody

func runAuditVerify(ctx context.Context, inv *invocation) error {
	since := int64(0)
	if inv.res.Set["since"] {
		since, _ = inv.res.Values["since"].(int64)
		if since < 1 || uint64(since) > tlog.MaxTreeSize {
			return clierr.Usage("--since takes a sequence number from 1")
		}
	}
	if path := inv.str("export"); path != "" {
		if inv.flag("full") || since != 0 || inv.res.Set["expect"] {
			return clierr.Usage("--full and --since are for the gateway's log, not --export")
		}
		return inv.auditVerifyFile(path)
	}
	if inv.flag("complete") {
		return clierr.Usage("--complete needs --export")
	}
	if inv.flag("full") && since != 0 {
		return clierr.Usage("--full and --since exclude each other")
	}
	if inv.res.Set["vkey"] {
		return clierr.Usage("--vkey needs --export (online, the keys pinned at login count)")
	}
	if inv.flag("repin") && (inv.flag("full") || since != 0) {
		return clierr.Usage("--repin pins the new log's keys; verify it with a second run")
	}
	s, log, err := inv.auditSession(ctx)
	if err != nil {
		return err
	}
	var res audit.Result
	var verr error
	err = s.store.UpdateAudit(ctx, func(st *config.AuditState) error {
		// Verify changes st only in valid steps (an advanced checkpoint, a verified state), so it is saved whatever
		// the outcome.
		res, verr = audit.Verify(ctx, s.client, log, st, audit.VerifyOptions{Full: inv.flag("full"), Since: uint64(since)}) // #nosec G115 -- checked >= 1 above
		return nil
	})
	if err != nil {
		return err
	}
	if verr != nil {
		if errors.Is(verr, audit.ErrCheckpoint) {
			if err := inv.auditOriginChanged(ctx, s); err != nil {
				return err
			}
		}
		return auditError(verr)
	}
	return inv.auditReport(res)
}

// auditOriginChanged tells a checkpoint that doesn't verify because the gateway now serves another log (its
// workspace changed since the profile pinned its keys) from one that doesn't verify under the right log:
// discovery names the origin and keys it serves now. A new origin of the signed-in workspace is audit_origin_changed,
// with both origins and key ids and the way to repin; one of another workspace or host is audit_origin. nil when the
// origin is the pinned one or discovery can't tell.
func (inv *invocation) auditOriginChanged(ctx context.Context, s *session) error {
	d, err := inv.discover(ctx, s.hc, s.client.BaseURL())
	if err != nil || d == nil || d.AuditOrigin == "" || d.AuditOrigin == s.cfg.AuditOrigin {
		return nil
	}
	r, err := s.api().GetMeWithResponse(ctx)
	if err := check(r, err, http.StatusOK); err != nil {
		return nil //nolint:nilerr // the verification error stands
	}
	if err := audit.CheckOrigin(d.AuditOrigin, s.cfg.Gateway, r.JSON200.Workspace); err != nil {
		return auditError(err)
	}
	var newKeys []string
	if served, err := audit.ParsePublicKeys(d.PublicKeys); err == nil {
		for _, k := range audit.Pins(served) {
			newKeys = append(newKeys, audit.KeyHash(k.VKey))
		}
	}
	var oldKeys []string
	for _, k := range s.cfg.AuditKeys {
		oldKeys = append(oldKeys, audit.KeyHash(k.VKey))
	}
	return clierr.New("audit_origin_changed", clierr.ExitDenied,
		fmt.Sprintf("the profile pins the audit log %s (key %s), but the gateway now serves %s (key %s) for the signed-in "+
			"workspace: the gateway's workspace changed since this profile pinned its log",
			s.cfg.AuditOrigin, strings.Join(oldKeys, ", "), d.AuditOrigin, strings.Join(newKeys, ", ")),
		"compare the new key id with whoever runs the gateway (the web admin's Audit page shows it), then run "+
			"`kelso audit verify --repin` (off a terminal add --expect <log key>); the old pins and checkpoint stay as evidence until then")
}

func (inv *invocation) auditVerifyFile(path string) error {
	log, st, err := inv.offlineLog()
	if err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return clierr.Usage("cannot read " + output.Clean(path))
	}
	defer f.Close()
	res, err := audit.VerifyFile(f, log, st, audit.FileOptions{Complete: inv.flag("complete")})
	if err != nil {
		return auditError(err)
	}
	return inv.auditReport(res)
}

// auditReport prints a verification result and fails with audit_invalid when it found problems.
func (inv *invocation) auditReport(res audit.Result) error {
	for _, n := range res.Notes {
		inv.note("note: %s", n)
	}
	if err := inv.print(res, nil); err != nil {
		return err
	}
	switch res.Status {
	case audit.StatusOK:
		return nil
	case audit.StatusPartial:
		return partialError()
	}
	msg := "the audit log does not verify"
	if len(res.Report.Problems) > 0 {
		msg += ": " + res.Report.Problems[0].String()
	}
	return clierr.New(codeAuditInvalid, clierr.ExitOther, msg, "the report lists every problem; keep the export and tell the gateway operator")
}

// partialError ends a verification that found no problem but isn't tied to the checkpoint verified before.
func partialError() error {
	return clierr.New(codeAuditPartial, clierr.ExitOther,
		"verified against the log keys only: not tied to the checkpoint verified before (offline)",
		"run `kelso audit verify` online, which proves the gateway's log consistent with it")
}

func runAuditVerifyApproval(ctx context.Context, inv *invocation) error {
	apr := inv.str("approval")
	if path := inv.str("export"); path != "" {
		return inv.verifyApprovalExport(ctx, apr, path)
	}
	if inv.flag("check_jwks") {
		return clierr.Usage("--check-jwks needs --export")
	}
	if path := inv.str("evidence"); path != "" {
		if inv.res.Set["save"] || inv.res.Set["expect"] {
			return clierr.Usage("--save and --expect are for fetched evidence, not --evidence")
		}
		raw, err := readEvidence(path)
		if err != nil {
			return err
		}
		log, st, err := inv.offlineLog()
		if err != nil {
			return err
		}
		res, err := audit.VerifyApprovalFile(raw, log, st, apr)
		if err != nil {
			return auditError(err)
		}
		return inv.approvalReport(res)
	}
	if apr == "" {
		return clierr.Usage("name the approval (apr_…), or give --evidence FILE")
	}
	if inv.res.Set["vkey"] {
		return clierr.Usage("--vkey needs --evidence (online, the keys pinned at login count)")
	}
	s, log, err := inv.auditSession(ctx)
	if err != nil {
		return err
	}
	var (
		res  audit.ApprovalResult
		raw  []byte
		verr error
	)
	err = s.store.UpdateAudit(ctx, func(st *config.AuditState) error {
		res, raw, verr = audit.VerifyApproval(ctx, s.client, log, st, apr)
		return nil
	})
	if err != nil {
		return err
	}
	if path := inv.str("save"); path != "" && raw != nil {
		if err := writePrivate(path, raw); err != nil {
			return err
		}
	}
	if verr != nil {
		return auditError(verr)
	}
	return inv.approvalReport(res)
}

// verifyApprovalExport verifies an approval from an audit export offline (with --check-jwks the one online step).
func (inv *invocation) verifyApprovalExport(ctx context.Context, apr, path string) error {
	if inv.res.Set["evidence"] || inv.res.Set["save"] || inv.res.Set["expect"] {
		return clierr.Usage("--evidence, --save and --expect don't go with --export")
	}
	if apr == "" {
		return clierr.Usage("name the approval (apr_…) to verify from the export")
	}
	log, st, err := inv.offlineLog()
	if err != nil {
		return err
	}
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return clierr.Usage("cannot read " + output.Clean(path))
	}
	defer f.Close()
	var opts audit.ExportOptions
	if inv.flag("check_jwks") {
		opts.CheckJWKS = fetchJWKS
	}
	res, err := audit.VerifyApprovalExport(ctx, f, log, st, apr, opts)
	if err != nil {
		return auditError(err)
	}
	return inv.approvalReport(res)
}

// jwksTimeout bounds --check-jwks's request to a provider (a safety bound on an online step the user waits for).
const jwksTimeout = 15 * time.Second

// fetchJWKS fetches a provider's key set over HTTPS, following no redirect, reading at most audit.MaxJWKSBytes+1.
func fetchJWKS(ctx context.Context, uri string) ([]byte, error) {
	u, err := url.Parse(uri)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, errors.New("the recorded jwks_uri isn't an https URL")
	}
	ctx, cancel := context.WithTimeout(ctx, jwksTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch %s: %w", output.Clean(u.Host), err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("fetch %s: status %d", output.Clean(u.Host), resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, audit.MaxJWKSBytes+1))
}

func (inv *invocation) approvalReport(res audit.ApprovalResult) error {
	for _, n := range res.Notes {
		inv.note("note: %s", n)
	}
	if err := inv.print(res, nil); err != nil {
		return err
	}
	if res.Status == audit.StatusPartial {
		return partialError()
	}
	return nil
}

// auditSession opens the signed-in session and the pinned log. A gateway that had no checkpoint yet at login has
// no keys pinned, or the user didn't confirm them then; they are pinned now from discovery, over the same
// identity-verified connection login uses, after the user confirms them (--expect, or on a terminal).
func (inv *invocation) auditSession(ctx context.Context) (*session, audit.Log, error) {
	s, err := inv.open()
	if err != nil {
		return nil, audit.Log{}, err
	}
	repin := inv.flag("repin")
	if len(s.cfg.AuditKeys) == 0 || repin {
		d, err := inv.discover(ctx, s.hc, s.client.BaseURL())
		if err != nil {
			return nil, audit.Log{}, err
		}
		if s.trust != nil {
			d.verified = s.trust.Last()
		}
		r, err := s.api().GetMeWithResponse(ctx)
		if err := check(r, err, http.StatusOK); err != nil {
			return nil, audit.Log{}, err
		}
		cfg, err := s.store.Load()
		if err != nil {
			return nil, audit.Log{}, configError(err)
		}
		if repin {
			// Another workspace's log (audit_origin_changed): pinAudit pins its keys as at first use once --expect
			// or the user on a terminal confirms them (never the gateway identity's statement alone: the gateway
			// names the workspace); the old log's state stays in audit.json, ignored for the new origin. Keys of
			// the same workspace's log change only by rotation.
			switch {
			case d == nil || d.AuditOrigin == "":
				return nil, audit.Log{}, clierr.New("audit_origin", clierr.ExitDenied, "the gateway announces no audit log", "")
			case d.AuditOrigin == cfg.AuditOrigin:
				return nil, audit.Log{}, clierr.Usage("the gateway serves the pinned log (" + output.Clean(cfg.AuditOrigin) + "); there is nothing to repin")
			case cfg.AuditOrigin != "" && audit.WorkspaceOf(cfg.AuditOrigin) == r.JSON200.Workspace:
				return nil, audit.Log{}, clierr.New("audit_origin", clierr.ExitDenied,
					"the gateway serves the signed-in workspace's log under another origin ("+output.Clean(d.AuditOrigin)+
						"); keys of one workspace's log change only by rotation", "do not trust this log; tell whoever runs the gateway")
			}
			if cfg.AuditOrigin != "" {
				inv.note("Replacing the pins of %s:%s", cfg.AuditOrigin, keyLines(cfg.AuditKeys))
			}
		}
		changed, err := inv.pinAudit(ctx, s.store, cfg, d, r.JSON200.Workspace, inv.list("expect"), false)
		if err != nil {
			return nil, audit.Log{}, auditError(err)
		}
		if changed {
			if err := s.store.Save(cfg); err != nil {
				return nil, audit.Log{}, err
			}
		}
		s.cfg = cfg
	}
	log, err := audit.NewLog(s.cfg.AuditOrigin, s.cfg.AuditKeys)
	if err != nil {
		return nil, log, auditError(err)
	}
	return s, log, nil
}

func (inv *invocation) list(name string) []string {
	if !inv.res.Set[name] {
		return nil
	}
	v, _ := inv.res.Values[name].([]string)
	return v
}

// errKeysUnconfirmed: first-use audit log keys the user didn't confirm.
var errKeysUnconfirmed = clierr.New("audit_keys_unconfirmed", clierr.ExitDenied,
	"the gateway's audit log keys are not confirmed, so none is pinned",
	"compare them with the gateway operator and pass them with --expect (kelso login: --audit-key), or run on a terminal")

// pinAudit merges the audit log keys of a discovery document into cfg and reports whether cfg changed. The origin
// must be this gateway's log of the signed-in workspace (audit.CheckOrigin). Later keys must extend the pins
// (audit.MergePins: rotation checkpoints, windows that keep the stored checkpoint valid). The first keys are
// trusted on first use only after the user confirms them: every one listed in expect, or typed "yes" on a
// terminal after their fingerprints are shown. At kelso login (byStatement), where the user just confirmed the gateway
// identity, the identity's signed statement over exactly the served keys confirms them instead; an audit command
// checks the statement too but still asks for --expect or the terminal, as its --expect help says.
func (inv *invocation) pinAudit(ctx context.Context, st config.Store, cfg *config.Config, d *discovery, workspace string, expect []string, byStatement bool) (bool, error) {
	if d == nil || d.AuditOrigin == "" {
		return false, nil
	}
	served, err := audit.ParsePublicKeys(d.PublicKeys)
	if err != nil {
		return false, err
	}
	if len(served) == 0 {
		return false, nil // no checkpoint yet: pinned at the first audit command
	}
	if err := audit.CheckOrigin(d.AuditOrigin, cfg.Gateway, workspace); err != nil {
		return false, err
	}
	stored := ""
	if as, err := st.LoadAudit(); err == nil && as.Origin == d.AuditOrigin {
		stored = as.Checkpoint
	}
	// Pins of another workspace's log than the signed-in one (the gateway's workspace changed, and this is a new
	// sign-in to it) say nothing about this workspace's log: its keys are pinned as at first use, vouched for
	// like any first keys. Pins of this workspace under another origin stay a refusal (MergePins).
	pinnedOrigin, pinned := cfg.AuditOrigin, cfg.AuditKeys
	workspaceChanged := pinnedOrigin != "" && pinnedOrigin != d.AuditOrigin && audit.WorkspaceOf(pinnedOrigin) != workspace
	if workspaceChanged {
		pinnedOrigin, pinned = "", nil
	}
	keys, ch, err := audit.MergePins(pinnedOrigin, pinned, d.AuditOrigin, served, stored)
	if err != nil {
		return false, err
	}
	if !ch.Changed() {
		return false, nil
	}
	vouched := false
	if ch.First {
		// The gateway identity the CLI pinned vouches for the keys: no question to the user. A statement that is
		// there but doesn't vouch for exactly these keys is refused, never answered with a prompt. Replacing
		// another workspace's pins is never vouched for by the statement alone: the gateway names the workspace
		// (/me) and holds the identity key, so a compromised one could otherwise swap the pins at any sign-in.
		if workspaceChanged {
			inv.note("The profile pins %s, another workspace's log; the gateway now serves %s for the signed-in "+
				"workspace. Replacing the pins needs your confirmation.", cfg.AuditOrigin, d.AuditOrigin)
		}
		if d.AuditKeysStatement != "" && cfg.GatewayIdentity != "" && !workspaceChanged {
			if err := auditKeysVouched(cfg, d, keys); err != nil {
				return false, err
			}
			vouched = true
		}
		if !vouched || !byStatement || len(expect) > 0 {
			if vouched && len(expect) == 0 {
				inv.note("\nThe audit log keys are signed by the gateway identity %s.", cfg.GatewayIdentity)
			}
			if err := inv.confirmKeys(ctx, cfg.Gateway, d.AuditOrigin, keys, expect); err != nil {
				return false, err
			}
		}
	}
	if workspaceChanged {
		inv.note("The signed-in workspace's log is %s; the pins of %s, another workspace's log, are replaced:%s",
			d.AuditOrigin, cfg.AuditOrigin, keyLines(cfg.AuditKeys))
	}
	cfg.AuditOrigin, cfg.AuditKeys = d.AuditOrigin, keys
	switch {
	case ch.First && vouched:
		inv.note("Pinned %d audit log key(s) for %s, signed by the gateway identity %s:%s", len(keys), d.AuditOrigin, cfg.GatewayIdentity, keyLines(keys))
	case ch.First:
		inv.note("Pinned %d audit log key(s) for %s.", len(keys), d.AuditOrigin)
	default:
		if len(ch.Added) > 0 {
			inv.note("Pinned %d new audit log key(s) for %s, each vouched for by a pinned key (a key rotation):%s", len(ch.Added), d.AuditOrigin, keyLines(ch.Added))
		}
		if len(ch.Narrowed) > 0 {
			inv.note("%d pinned audit log key(s) were retired or disabled; their windows now end.", len(ch.Narrowed))
		}
	}
	return true, nil
}

// errAuditKeysStatement: the identity's statement doesn't vouch for the served keys.
var errAuditKeysStatement = clierr.New("audit_keys_mismatch", clierr.ExitDenied,
	"the gateway's audit log keys are not the ones its identity key signed; none is pinned",
	"do not trust this log; tell whoever runs the gateway")

// auditKeysVouched checks the gateway identity's audit keys statement against the pinned identity, this gateway's
// origin and exactly the served log origin and keys (windows included). The statement must be signed by the identity
// key this run's connection verified; after a rotation that is the new key, which the verified rotation chain leads
// to from the pinned one (the pin itself moves only after the command, persistRotation).
func auditKeysVouched(cfg *config.Config, d *discovery, keys []tlog.KeyPin) error {
	gid, err := gatewayid.ParseFingerprint(cfg.GatewayIdentity)
	if err != nil {
		return errAuditKeysStatement
	}
	raw, err := base64.RawURLEncoding.DecodeString(d.AuditKeysStatement)
	if err != nil {
		return errAuditKeysStatement
	}
	if d.verified == nil {
		return errAuditKeysStatement
	}
	a, err := gatewayid.VerifyAuditKeysChain(gid, d.verified.Discovery.IdentityChain, d.verified.Checked.IdentityPub, raw, cfg.Gateway)
	if err != nil || a.Log != d.AuditOrigin || len(a.Keys) != len(keys) {
		return errAuditKeysStatement
	}
	signed := map[gatewayid.AuditKey]bool{}
	for _, k := range a.Keys {
		signed[k] = true
	}
	for _, k := range keys {
		if !signed[gatewayid.AuditKey{VKey: k.VKey, From: k.From, Until: k.Until}] {
			return errAuditKeysStatement
		}
	}
	return nil
}

// confirmKeys asks the user to confirm first-use log keys the gateway identity didn't vouch for (a loopback http
// gateway, or one that serves no statement): all of expect must be exactly the served keys, or the user types "yes"
// on a terminal after comparing the key ids with the web admin's Audit page or the operator.
func (inv *invocation) confirmKeys(ctx context.Context, gateway, origin string, keys []tlog.KeyPin, expect []string) error {
	if len(expect) > 0 {
		served := map[string]bool{}
		for _, k := range keys {
			served[k.VKey] = true
		}
		want := map[string]bool{}
		for _, e := range expect {
			want[strings.TrimSpace(e)] = true
		}
		if !maps.Equal(served, want) {
			return clierr.New("audit_keys_mismatch", clierr.ExitDenied, "the gateway's audit log keys differ from the expected ones; none is pinned",
				"do not trust this log; check the keys with the gateway operator")
		}
		return nil
	}
	inv.note("\nThe audit log %s is signed by %s:%s\n", origin, plural(len(keys), "this key", "these keys"), keyLines(keys))
	if !inv.env.StdinTTY {
		return errKeysUnconfirmed
	}
	inv.note("Before trusting %s, check the key id on another device you trust:", plural(len(keys), "it", "them"))
	inv.note("  - the web admin at %s, Audit page, \"Log keys\" (shows the key id), or", gateway)
	inv.note("  - the gateway operator.")
	inv.note("Type yes if the key ids match, anything else to stop:")
	line, err := readLineContext(ctx, inv.env.Stdin)
	if err != nil {
		return err
	}
	if strings.TrimSpace(line) != "yes" {
		return errKeysUnconfirmed
	}
	return nil
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}

func keyLines(keys []tlog.KeyPin) string {
	var b strings.Builder
	for _, k := range keys {
		until := "in use"
		if k.Until != 0 {
			until = fmt.Sprintf("until %d", k.Until)
		}
		fmt.Fprintf(&b, "\n  key id %s  (checkpoints from %d, %s)\n    %s", audit.KeyHash(k.VKey), k.From, until, k.VKey)
	}
	return b.String()
}

// pinAfterLogin pins the audit log keys discovery served at login, for the signed-in workspace, and saves cfg. A
// refusal is a warning: the sign-in stands, and audit commands keep the old pins (or ask again on first use).
func (inv *invocation) pinAfterLogin(ctx context.Context, st config.Store, cfg *config.Config, d *discovery, workspace string) error {
	changed, err := inv.pinAudit(ctx, st, cfg, d, workspace, inv.list("audit_key"), true)
	switch {
	case errors.Is(err, errKeysUnconfirmed):
		inv.note("note: audit log keys not pinned yet: confirm them with `kelso login --audit-key …` or at the first `kelso audit` command on a terminal")
	case errors.Is(err, audit.ErrPinsChanged):
		inv.note("warning: %v; the pinned audit log keys are kept. This can mean a compromised gateway: tell whoever runs it", err)
	case err != nil:
		var ce *clierr.Error
		if errors.As(err, &ce) {
			return ce
		}
		inv.note("warning: %v; no audit log keys pinned", err)
	}
	if !changed {
		return nil
	}
	return st.Save(cfg)
}

func runAuditReset(ctx context.Context, inv *invocation) error {
	st, err := inv.configStore()
	if err != nil {
		return err
	}
	as, err := st.LoadAudit()
	if err != nil {
		return configError(err)
	}
	if as.Checkpoint == "" && as.Verified == nil {
		return inv.print(map[string]any{"reset": false, "reason": "no audit checkpoint is stored"}, nil)
	}
	size := uint64(0)
	if c, err := tlog.ParseCheckpoint(noteText(as.Checkpoint)); err == nil {
		size = c.Size
	}
	inv.note("Stored for %s: the checkpoint of size %d verified before. Every checkpoint the gateway serves must extend it, "+
		"so a gateway that rolls back or rewrites the log is detected. Resetting forgets it: the next checkpoint fetched "+
		"is taken as it is, and a rollback or rewrite done since is no longer detected.", as.Origin, size)
	switch {
	case inv.res.Set["confirm"]:
		if inv.str("confirm") != as.Origin {
			return clierr.New("cancelled", clierr.ExitDenied, "--confirm does not name the stored log origin; nothing reset", "")
		}
	case inv.env.StdinTTY:
		inv.note("Type the log origin (%s) to reset:", as.Origin)
		line, err := readLineContext(ctx, inv.env.Stdin)
		if err != nil {
			return err
		}
		if strings.TrimSpace(line) != as.Origin {
			return clierr.New("cancelled", clierr.ExitDenied, "the origin does not match; nothing reset", "")
		}
	default:
		return clierr.New("confirmation_required", clierr.ExitDenied, "resetting needs a confirmation", "pass --confirm <log origin>")
	}
	if err := st.UpdateAudit(ctx, func(a *config.AuditState) error { *a = config.AuditState{}; return nil }); err != nil {
		return err
	}
	return inv.print(map[string]any{"reset": true, "origin": as.Origin, "forgotten_checkpoint": size}, nil)
}

// noteText is the text of a signed note (before its signatures).
func noteText(signed string) string {
	if i := strings.Index(signed, "\n\n"); i >= 0 {
		return signed[:i+1]
	}
	return signed
}

// offlineLog is the log for offline verification: the --vkey keys (named by their origin), else the keys pinned at
// login; and the stored audit state, read without a lock (offline verification never changes it).
func (inv *invocation) offlineLog() (audit.Log, *config.AuditState, error) {
	st, err := inv.configStore()
	if err != nil {
		return audit.Log{}, nil, err
	}
	var origin string
	var pins []tlog.KeyPin
	if vkeys := inv.list("vkey"); len(vkeys) > 0 {
		for _, v := range vkeys {
			name, _, _ := strings.Cut(v, "+")
			if origin != "" && name != origin {
				return audit.Log{}, nil, clierr.Usage("every --vkey must name the same log origin")
			}
			origin = name
			pins = append(pins, tlog.KeyPin{VKey: v})
		}
	} else {
		cfg, err := st.Load()
		if err != nil {
			return audit.Log{}, nil, configError(err)
		}
		origin, pins = cfg.AuditOrigin, cfg.AuditKeys
	}
	log, err := audit.NewLog(origin, pins)
	if err != nil {
		return log, nil, auditError(err)
	}
	as, err := st.LoadAudit()
	if err != nil {
		return log, nil, configError(err)
	}
	return log, as, nil
}

func readEvidence(path string) ([]byte, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return nil, clierr.Usage("cannot read " + output.Clean(path))
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxEvidenceFile+1))
	if err != nil {
		return nil, clierr.Usage("cannot read " + output.Clean(path))
	}
	if len(b) > maxEvidenceFile {
		return nil, clierr.Usage(output.Clean(path) + " is too large for an evidence document")
	}
	return b, nil
}

// writePrivate writes a file the user named, 0600, refusing to replace an existing one.
func writePrivate(path string, b []byte) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // G304: the user names the file on their own command line
	if err != nil {
		return clierr.Usage("cannot create " + output.Clean(path) + " (it must not exist)")
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return clierr.New("io", clierr.ExitOther, "cannot write "+output.Clean(path), "")
	}
	return f.Close()
}

// auditError maps verification failures to stable codes.
func auditError(err error) error {
	var ce *clierr.Error
	switch {
	case errors.As(err, &ce):
		return ce
	case errors.Is(err, audit.ErrNoKeys):
		return clierr.New("audit_keys_missing", clierr.ExitDenied, "no audit log keys are pinned for this gateway",
			"run `kelso login` (offline: give --vkey)")
	case errors.Is(err, audit.ErrRollback):
		return clierr.New("audit_rollback", clierr.ExitOther, err.Error(), "keep audit.json and the gateway's answers; tell the gateway operator")
	case errors.Is(err, audit.ErrFork):
		return clierr.New("audit_fork", clierr.ExitOther, err.Error(), "keep audit.json and the gateway's answers; tell the gateway operator")
	case errors.Is(err, audit.ErrState):
		return clierr.New("audit_state", clierr.ExitOther, err.Error(),
			"keep audit.json and config.json as they are: they are the evidence; do not delete them to make this go away. Tell whoever runs the gateway")
	case errors.Is(err, audit.ErrOrigin):
		return clierr.New("audit_origin", clierr.ExitDenied, err.Error(), "the gateway announces another log than its own for your workspace: do not trust it")
	case errors.Is(err, audit.ErrPinsChanged):
		return clierr.New("audit_keys_changed", clierr.ExitDenied, err.Error(), "the pinned audit log keys are kept; tell whoever runs the gateway")
	case errors.Is(err, audit.ErrApprovalPending):
		return clierr.New(codeAuditPending, clierr.ExitRetry, err.Error(),
			"the gateway signs a checkpoint every minute or so; run the command again then (with --evidence: fetch the evidence again)")
	case errors.Is(err, audit.ErrEvidenceWithheld):
		return clierr.New(codeAuditWithheld, clierr.ExitDenied, err.Error(),
			"verify it from an audit export, which the gateway operator writes with `kelso-gateway admin audit-export --out FILE`: `kelso audit verify-approval APPROVAL --export FILE`")
	case errors.Is(err, audit.ErrCheckpoint), errors.Is(err, audit.ErrApproval), errors.Is(err, kelso.ErrAuditResponse):
		return clierr.New(codeAuditInvalid, clierr.ExitOther, err.Error(), "")
	}
	return err // the gateway's problems, network errors: clierr.From maps them
}
