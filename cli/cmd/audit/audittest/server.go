package audittest

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/evidence"
	"viakelso.com/kelso/pkg/tlog"
	kelso "viakelso.com/kelso/sdk/go"
)

// Server serves a Log on the audit routes of the OpenAPI document, in its wire format. The hooks play a gateway
// that lies: set them before or between requests.
type Server struct {
	mu  sync.Mutex
	log *Log

	// Latest, when set, is served as the latest checkpoint instead of the log's.
	Latest string
	// Edit, when set, may change each served entry (wire form) before it is sent.
	Edit func(seq uint64, wire map[string]any)
	// Withhold drops these entries from the entry listing.
	Withhold map[uint64]bool
	// Consistency, when set, answers consistency proofs instead of the log.
	Consistency func(from, to uint64) ([]tlog.Hash, error)
	// Inclusion, when set, replaces the inclusion proofs served.
	Inclusion func(seq, size uint64) []tlog.Hash

	requests []string
}

// NewServer serves l.
func NewServer(l *Log) *Server { return &Server{log: l, Withhold: map[uint64]bool{}} }

// SetLog makes the server serve another log (a fork, a rollback).
func (s *Server) SetLog(l *Log) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.log = l
}

// Requests returns the routes asked for, as "route?query".
func (s *Server) Requests() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.requests...)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func hashes(p []tlog.Hash) []string {
	out := make([]string, len(p))
	for i, h := range p {
		out[i] = b64(h[:])
	}
	return out
}

// Wire returns a record in the AuditEntry wire form, with an inclusion proof when proof is not nil.
func Wire(r tlog.Record, proof []tlog.Hash, size uint64) map[string]any {
	m := map[string]any{"seq": r.Seq, "kind": r.Kind, "time": r.Time, "commit": b64(r.Commit), "leaf": b64(r.Leaf),
		"prev": b64(r.Prev), "state": string(r.State)}
	if r.Entry != nil {
		m["entry"] = json.RawMessage(r.Entry)
	}
	if r.Salt != nil {
		m["salt"] = b64(r.Salt)
	}
	if r.Content != nil {
		m["content"] = json.RawMessage(r.Content)
	}
	if r.ContentSalt != nil {
		m["content_salt"] = b64(r.ContentSalt)
	}
	if r.Redacted {
		m["redacted"] = true
	}
	if proof != nil {
		m["inclusion"] = map[string]any{"leaf_index": r.Seq - 1, "tree_size": size, "hashes": hashes(proof)}
	}
	return m
}

func (s *Server) state() (*Log, string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	latest := s.Latest
	if latest == "" {
		latest = s.log.Latest()
	}
	return s.log, latest
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func problem(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"type": "about:blank", "title": code, "status": status, "code": code})
}

func uintParam(r *http.Request, name string) (uint64, bool) {
	v := r.URL.Query().Get(name)
	if v == "" {
		return 0, false
	}
	n, err := strconv.ParseUint(v, 10, 64)
	return n, err == nil
}

// Handler serves GET /v1/audit/checkpoints/latest, /v1/audit/entries, /v1/audit/proofs/consistency,
// /v1/audit/proofs/inclusion and /v1/audit/approvals/{approval}.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	record := func(r *http.Request) {
		s.mu.Lock()
		s.requests = append(s.requests, r.URL.Path+"?"+r.URL.RawQuery)
		s.mu.Unlock()
	}
	mux.HandleFunc("GET /v1/audit/checkpoints/latest", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		l, latest := s.state()
		if latest == "" {
			problem(w, http.StatusNotFound, "not_found")
			return
		}
		c, _ := tlog.Open(latest, l.Origin, keysOf(l))
		writeJSON(w, map[string]any{"origin": l.Origin, "tree_size": c.Size, "root_hash": b64(c.Root[:]),
			"signed_note": latest, "cosignatures": []string{}})
	})
	mux.HandleFunc("GET /v1/audit/entries", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		l, _ := s.state()
		since, _ := uintParam(r, "since_seq")
		limit, ok := uintParam(r, "limit")
		if !ok || limit == 0 || limit > 1000 {
			limit = 100
		}
		kind := r.URL.Query().Get("kind")
		bound := func(name string) (time.Time, bool) {
			v := r.URL.Query().Get(name)
			if v == "" {
				return time.Time{}, true
			}
			t, err := time.Parse(time.RFC3339Nano, v)
			return t, err == nil
		}
		from, ok1 := bound("since")
		to, ok2 := bound("until")
		if !ok1 || !ok2 || !from.IsZero() && !to.IsZero() && !from.Before(to) {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		items := []any{}
		recs := l.Records()
		complete := true
		var last uint64
		for _, rec := range recs {
			if rec.Seq <= since || s.withheld(rec.Seq) || kind != "" && string(rec.Kind) != kind ||
				!from.IsZero() && rec.Time.Before(from) || !to.IsZero() && !rec.Time.Before(to) {
				continue
			}
			if uint64(len(items)) == limit {
				complete = false
				break
			}
			last = rec.Seq
			m := Wire(rec, nil, 0)
			if s.Edit != nil {
				s.Edit(rec.Seq, m)
			}
			items = append(items, m)
		}
		page := map[string]any{"items": items, "complete": complete, "pending": 0}
		if !complete {
			page["next"] = strconv.FormatUint(last, 10) // the since_seq of the next page, as the gateway's
		}
		writeJSON(w, page)
	})
	mux.HandleFunc("GET /v1/audit/proofs/consistency", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		l, _ := s.state()
		from, ok1 := uintParam(r, "from")
		to, ok2 := uintParam(r, "to")
		if !ok1 || !ok2 || from == 0 || from > to || to > l.Size() {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		var p []tlog.Hash
		var err error
		if s.Consistency != nil {
			p, err = s.Consistency(from, to)
		} else {
			p, err = l.Consistency(from, to)
		}
		if err != nil {
			problem(w, http.StatusInternalServerError, "internal")
			return
		}
		writeJSON(w, map[string]any{"from": from, "to": to, "hashes": hashes(p)})
	})
	mux.HandleFunc("GET /v1/audit/proofs/inclusion", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		l, _ := s.state()
		seq, ok1 := uintParam(r, "seq")
		size, ok2 := uintParam(r, "size")
		if !ok1 || !ok2 || seq == 0 || seq > size || size > l.Size() {
			problem(w, http.StatusBadRequest, "invalid_input")
			return
		}
		var p []tlog.Hash
		if s.Inclusion != nil {
			p = s.Inclusion(seq, size)
		} else {
			p = l.Proof(seq, size)
		}
		writeJSON(w, map[string]any{"leaf_index": seq - 1, "tree_size": size, "hashes": hashes(p)})
	})
	mux.HandleFunc("GET /v1/audit/approvals/{approval}", func(w http.ResponseWriter, r *http.Request) {
		record(r)
		l, latest := s.state()
		doc, ok := Evidence(l, latest, r.PathValue("approval"))
		if !ok {
			problem(w, http.StatusNotFound, "not_found")
			return
		}
		writeJSON(w, doc)
	})
	return mux
}

func (s *Server) withheld(seq uint64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.Withhold[seq]
}

func keysOf(l *Log) *tlog.KeyPins {
	k, _ := tlog.NewKeyPins(l.Origin, l.Pins())
	return k
}

// Evidence builds the ApprovalEvidence document of approval against the signed checkpoint latest, as the gateway
// serves it: the approval.decided entries, the passkey.registered entries of their credentials, and inclusion
// proofs against the checkpoint.
func Evidence(l *Log, latest, approval string) (map[string]any, bool) {
	c, err := tlog.Open(latest, l.Origin, keysOf(l))
	if err != nil {
		return nil, false
	}
	size := c.Size
	proof := func(seq uint64) []tlog.Hash {
		if seq > size {
			return nil
		}
		return l.Proof(seq, size)
	}
	recs := l.Records()
	decisions := []any{}
	creds, apps := map[string]bool{}, map[string]bool{}
	for _, r := range recs {
		if r.Entry == nil || tlog.EntryField(r.Entry, "event") != tlog.EventApprovalDecided || tlog.EntryField(r.Entry, "approval") != approval {
			continue
		}
		if tlog.EntryField(r.Entry, "via") == "client" {
			apps[tlog.EntryField(r.Entry, "app")] = true
		}
		var f struct {
			Statement []byte `json:"statement"`
			Evidence  []byte `json:"evidence"`
		}
		_ = json.Unmarshal(r.Entry, &f)
		if set, err := evidence.DecodeDecisionEvidence(f.Evidence); err == nil && len(f.Statement) == 0 {
			f.Statement = set.Statement()
		}
		cred := tlog.EntryField(r.Entry, "credential_id")
		creds[cred] = true
		w := Wire(r, proof(r.Seq), size)
		decisions = append(decisions, map[string]any{"seq": r.Seq, "statement": b64(f.Statement), "evidence": b64(f.Evidence),
			"credential_id": cred, "inclusion": w["inclusion"], "entry": w})
	}
	if len(decisions) == 0 {
		return nil, false
	}
	passkeys := []any{}
	for _, r := range recs {
		if r.Entry != nil && tlog.EntryField(r.Entry, "event") == tlog.EventPasskeyRegistered && creds[tlog.EntryField(r.Entry, "credential_id")] {
			passkeys = append(passkeys, Wire(r, proof(r.Seq), size))
		}
	}
	appKeys := []any{}
	for _, r := range recs {
		if r.Entry != nil && tlog.EntryField(r.Entry, "event") == tlog.EventAppKeysSeen && apps[tlog.EntryField(r.Entry, "app")] {
			appKeys = append(appKeys, Wire(r, proof(r.Seq), size))
		}
	}
	return map[string]any{"approval": approval, "decisions": decisions, "passkeys": passkeys, "app_keys": appKeys,
		"checkpoint": map[string]any{"origin": l.Origin, "tree_size": size, "root_hash": b64(c.Root[:]),
			"signed_note": latest, "cosignatures": []string{}}}, true
}

// Source is an in-process audit source over the server's handler: every answer goes through the wire format and
// the SDK's decoders, as from a gateway.
type Source struct{ h http.Handler }

// Source returns the in-process source.
func (s *Server) Source() *Source { return &Source{h: s.Handler()} }

func (s *Source) get(ctx context.Context, path string) ([]byte, error) {
	req := httptest.NewRequestWithContext(ctx, http.MethodGet, path, nil)
	rec := httptest.NewRecorder()
	s.h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		return nil, kelso.ProblemFrom(rec.Result(), rec.Body.Bytes())
	}
	return rec.Body.Bytes(), nil
}

// AuditCheckpoint implements the audit source.
func (s *Source) AuditCheckpoint(ctx context.Context) (*kelso.AuditCheckpoint, error) {
	b, err := s.get(ctx, "/v1/audit/checkpoints/latest")
	if err != nil {
		return nil, err
	}
	var c struct {
		SignedNote string `json:"signed_note"`
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	return &kelso.AuditCheckpoint{SignedNote: c.SignedNote}, nil
}

// AuditConsistencyProof implements the audit source.
func (s *Source) AuditConsistencyProof(ctx context.Context, from, to uint64) ([]tlog.Hash, error) {
	b, err := s.get(ctx, fmt.Sprintf("/v1/audit/proofs/consistency?from=%d&to=%d", from, to))
	if err != nil {
		return nil, err
	}
	return decodeHashes(b)
}

func decodeHashes(b []byte) ([]tlog.Hash, error) {
	var p struct {
		Hashes []string `json:"hashes"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	out := make([]tlog.Hash, len(p.Hashes))
	for i, h := range p.Hashes {
		raw, err := base64.RawURLEncoding.DecodeString(h)
		if err != nil {
			return nil, err
		}
		if out[i], err = tlog.HashFrom(raw); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// AuditInclusionProof implements the audit source.
func (s *Source) AuditInclusionProof(ctx context.Context, seq, size uint64) ([]tlog.Hash, error) {
	b, err := s.get(ctx, fmt.Sprintf("/v1/audit/proofs/inclusion?seq=%d&size=%d", seq, size))
	if err != nil {
		return nil, err
	}
	return decodeHashes(b)
}

// AuditEntries implements the audit source.
func (s *Source) AuditEntries(ctx context.Context, since uint64, limit int) (*kelso.AuditEntryPage, error) {
	b, err := s.get(ctx, fmt.Sprintf("/v1/audit/entries?since_seq=%d&limit=%d", since, limit))
	if err != nil {
		return nil, err
	}
	var p struct {
		Items    []json.RawMessage `json:"items"`
		Complete bool              `json:"complete"`
	}
	if err := json.Unmarshal(b, &p); err != nil {
		return nil, err
	}
	page := &kelso.AuditEntryPage{Complete: p.Complete}
	for _, raw := range p.Items {
		r, err := kelso.ParseAuditRecord(raw)
		if err != nil {
			return nil, err
		}
		page.Records = append(page.Records, r)
	}
	return page, nil
}

// AuditApprovalEvidence implements the audit source.
func (s *Source) AuditApprovalEvidence(ctx context.Context, approval string) ([]byte, error) {
	return s.get(ctx, "/v1/audit/approvals/"+approval)
}
