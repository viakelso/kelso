package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/broker/internal/mcpclient"
	"viakelso.com/kelso/broker/internal/store"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
	"viakelso.com/kelso/pkg/mcpwire"
)

const (
	mcpContinuationMaxBytes       = 2 << 20
	mcpContinuationsPerConnection = 64
	defaultQuestionRetention      = 24 * time.Hour
	defaultQuestionTimeout        = 24 * time.Hour
)

var questionBounds = mcpclient.ConfirmationLimits{Bytes: mcpwire.MaxQuestionBytes, Questions: mcpwire.MaxQuestions, Choices: mcpwire.MaxChoices}

type remoteQuestion struct {
	record  *store.MCPContinuation
	round   *mcpclient.ConfirmationRound
	reply   mcpwire.Reply
	secrets [][]byte
}

func (q *remoteQuestion) clear() {
	if q == nil {
		return
	}
	if q.record != nil {
		q.record.Clear()
	}
	q.round.ClearState()
	for _, secret := range q.secrets {
		clear(secret)
	}
}

type storedMCPQuestion struct {
	RequestID int             `json:"request_id"`
	Question  json.RawMessage `json:"question"`
	Secrets   [][]byte        `json:"secrets,omitempty"`
}
type storedMCPResult struct {
	Status      brokerv1.ExecResult_Status `json:"status"`
	Refusal     string                     `json:"refusal,omitempty"`
	Detail      string                     `json:"detail,omitempty"`
	Unavailable bool                       `json:"unavailable,omitempty"`
	Result      json.RawMessage            `json:"result,omitempty"`
}

// SetServiceQuestions enables the broker's answering capability only after a gateway confirms that the complete
// person-answering path is available. Live questions additionally require the original bounded response stream.
func (e *Executor) SetServiceQuestions(version uint32, retention time.Duration) {
	if retention <= 0 {
		retention = defaultQuestionRetention
	}
	e.questionRetention.Store(int64(retention))
	e.serviceQuestions.Store(version == mcpwire.Protocol)
}
func (e *Executor) questionKeep() time.Duration {
	if n := e.questionRetention.Load(); n > 0 {
		return time.Duration(n)
	}
	return defaultQuestionRetention
}

func questionRefusal(code string) error { return &OutboundError{Code: code} }

// prepareQuestion performs no service request. A duplicate answer can return a known result or unknown outcome,
// but cannot move a durable dispatched row back to pending. Retrieval is a separate, signed, result-only request.
func (e *Executor) prepareQuestion(ctx context.Context, c *brokerv1.McpCall, ck *checked, srv *manifest.MCP) (*remoteQuestion, *storedMCPResult, error) {
	if len(c.GetReply()) == 0 {
		return nil, nil, nil
	}
	if !e.serviceQuestions.Load() {
		return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
	}
	reply, err := mcpwire.ReadReply(c.GetReply())
	if err != nil {
		return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
	}
	record, err := e.c.State.Store().MCPContinuation(ctx, ck.g.Con, reply.Continuation)
	if err != nil {
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	q := &remoteQuestion{record: record, reply: reply}
	good := false
	defer func() {
		if !good {
			q.clear()
		}
	}()
	b := record.Binding
	if b.Connection != ck.g.Con || b.Server != c.GetServer() || b.Endpoint != srv.URL || b.Tool != c.GetTool() || b.Requester != ck.g.Chain.Leaf || b.Consumer != ck.g.Act.Consumer || b.Operation != ck.g.Act.Op || b.Chain != hashOrZero(ck.g.Chain.H) || b.Use != ck.g.Act.Use || !bytes.Equal(b.Arguments[:], ck.g.Act.AH) || hex.EncodeToString(b.Question[:]) != reply.QuestionDigest || b.Slot != ck.slot && b.Slot != ck.signIn {
		return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
	}
	if b.Descriptor != hashOrZero(ck.g.Act.DH) || b.Account != sha256.Sum256([]byte(ck.rec.Account)) {
		return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
	}
	lineage, _, err := e.c.State.Store().MCPLineage(ctx, b.Connection, b.Slot)
	if err != nil || lineage != b.Lineage {
		return nil, nil, questionRefusal(grant.RefusalCredentialMissing)
	}
	var scopes []string
	if ck.tool != nil {
		scopes = ck.tool.op.Scopes
	}
	call := Call{Grant: ck.g, Scopes: scopes}
	whom, use := call.Asks()
	if err := e.c.State.PermitSlot(ctx, b.Connection, b.Slot, whom, use); err != nil {
		return nil, nil, NotPermitted(err)
	}
	var answer [32]byte
	if reply.Mode == "answer" {
		h, _ := grant.JSONHash(c.GetReply())
		answer = [32]byte(h)
	} else {
		decoded, _ := hex.DecodeString(reply.AnswerDigest)
		copy(answer[:], decoded)
	}
	if record.Stage == store.MCPPending && b.Protocol != mcpclient.StatelessVersion && b.Run != e.c.State.Run() || record.Stage == store.MCPEnded && record.Answer == ([32]byte{}) {
		good = true
		return q, &storedMCPResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed, Detail: "service_question_no_response"}, nil
	}
	if record.Stage != store.MCPPending {
		if answer != record.Answer {
			return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
		}
		if record.Stage == store.MCPDispatched {
			good = true
			return q, &storedMCPResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalUpstreamError}, nil
		}
		material := record.Material()
		defer clear(material)
		var result storedMCPResult
		if json.Unmarshal(material, &result) != nil || result.Status != brokerv1.ExecResult_OK && result.Status != brokerv1.ExecResult_REFUSED && result.Status != brokerv1.ExecResult_FAILED && result.Status != brokerv1.ExecResult_UNKNOWN_OUTCOME {
			return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
		}
		if result.Unavailable {
			// Without the response the interrupted connector cannot finish. A missing retained body says nothing
			// about whether the original action took place, and must never make that action eligible to repeat.
			result = storedMCPResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionResultUnavailable}
		}
		good = true
		return q, &result, nil
	}
	if reply.Mode != "answer" {
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	if !e.c.Now().Before(time.UnixMilli(record.Deadline)) {
		if b.Protocol != mcpclient.StatelessVersion {
			good = true
			return q, &storedMCPResult{Status: brokerv1.ExecResult_UNKNOWN_OUTCOME, Refusal: grant.RefusalServiceQuestionClosed, Detail: "service_question_no_response"}, nil
		}
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionExpired)
	}
	material := record.Material()
	defer clear(material)
	var held storedMCPQuestion
	if json.Unmarshal(material, &held) != nil {
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	q.secrets = held.Secrets
	q.round, err = mcpclient.ReadConfirmation(held.Question, questionBounds)
	if err != nil || !bytes.Equal(q.round.Digest, b.Question[:]) {
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	q.round.RequestID = held.RequestID
	pending := questionView(q.round, record.ID, time.UnixMilli(record.Deadline), true, srv)
	if pending.CheckAnswer(reply) != nil {
		return nil, nil, questionRefusal(grant.RefusalRequestMismatch)
	}
	if err := e.c.State.Store().ClaimMCPContinuation(ctx, q.record, answer); err != nil {
		if errors.Is(err, store.ErrMCPExpired) {
			return nil, nil, questionRefusal(grant.RefusalServiceQuestionExpired)
		}
		if errors.Is(err, store.ErrMCPClaimed) {
			later, readErr := e.c.State.Store().MCPContinuation(ctx, ck.g.Con, reply.Continuation)
			if readErr == nil {
				stage := later.Stage
				later.Clear()
				// These stages never return to pending: rereading can retrieve an outcome but cannot dispatch.
				if stage != store.MCPPending {
					return e.prepareQuestion(ctx, c, ck, srv)
				}
			}
		}
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	q.record.Clear()
	q.record, err = e.c.State.Store().MCPContinuation(ctx, ck.g.Con, reply.Continuation)
	if err != nil {
		return nil, nil, questionRefusal(grant.RefusalServiceQuestionClosed)
	}
	good = true
	return q, nil, nil
}

func hashOrZero(raw []byte) [32]byte { var h [32]byte; copy(h[:], raw); return h }

func questionView(round *mcpclient.ConfirmationRound, id string, deadline time.Time, local bool, srv *manifest.MCP) mcpwire.Pending {
	p := mcpwire.Pending{V: mcpwire.Protocol, Continuation: id, QuestionDigest: hex.EncodeToString(round.Digest), Deadline: deadline.UnixMilli(), LocalTimeout: local}
	for _, q := range round.Questions {
		view := mcpwire.Question{Message: q.Message, Title: q.Title, Description: q.Description, FieldTitle: q.FieldTitle, FieldDescription: q.FieldDescription}
		for _, c := range q.Choices {
			choice := mcpwire.Choice{Label: c.Label, Description: c.Description, Lifetime: "unknown"}
			if srv.Confirmations != nil {
				if info, ok := srv.Confirmations.Choices[c.Value]; ok {
					choice.Lifetime, choice.Memory = info.Lifetime, info.Memory
				}
			}
			view.Choices = append(view.Choices, choice)
		}
		p.Questions = append(p.Questions, view)
	}
	return p
}

// holdQuestion seals opaque state before exporting the service's words. It refuses a question containing a held
// credential, rather than redacting words that a person would then sign without seeing their original meaning.
func (e *Executor) holdQuestion(ctx context.Context, round *mcpclient.ConfirmationRound, c *brokerv1.McpCall, ck *checked, srv *manifest.MCP, slot string, definition []byte, clean func([]byte) bool, number uint32, lineage [32]byte, generation uint64, started time.Time, protocol string, secrets [][]byte) ([]byte, error) {
	defer round.ClearState()
	if number > 8 {
		return nil, &OutboundError{Code: grant.RefusalServiceQuestionLimit, Detail: "mcp_question_max_rounds"}
	}
	deadline, local := started.Add(defaultQuestionTimeout), true
	if srv.Confirmations != nil && srv.Confirmations.ExpiresAfter != "" {
		duration, _ := time.ParseDuration(srv.Confirmations.ExpiresAfter)
		if duration > 0 {
			deadline, local = started.Add(duration), false
		}
	}
	// The temporary id has the same encoded length as the store's eventual random id, so the public bound can be
	// checked without leaving an orphan round when service text is too large or contains a credential.
	view := questionView(round, "00000000000000000000000000000000", deadline, local, srv)
	view.Live = protocol != mcpclient.StatelessVersion
	exported, err := view.Encode()
	if err != nil {
		return nil, &OutboundError{Code: grant.RefusalServiceQuestionLimit, Detail: "mcp_question_max_bytes"}
	}
	if !clean(exported) {
		return nil, questionRefusal(grant.RefusalServiceQuestionContainsCredential)
	}
	material := round.MaterialForStorage()
	defer clear(material)
	sealed, err := json.Marshal(storedMCPQuestion{RequestID: round.RequestID, Question: material, Secrets: secrets})
	if err != nil {
		return nil, err
	}
	defer clear(sealed)
	if lineage == ([32]byte{}) {
		return nil, questionRefusal(grant.RefusalCredentialMissing)
	}
	b := store.MCPBinding{Account: sha256.Sum256([]byte(ck.rec.Account)), Round: number, Connection: ck.g.Con, Slot: slot, Server: c.GetServer(), Endpoint: srv.URL, Protocol: protocol, Tool: c.GetTool(), Requester: ck.g.Chain.Leaf, Consumer: ck.g.Act.Consumer, Use: ck.g.Act.Use, Operation: ck.g.Act.Op, Chain: hashOrZero(ck.g.Chain.H), Descriptor: hashOrZero(ck.g.Act.DH), Definition: hashOrZero(definition), Arguments: hashOrZero(ck.g.Act.AH), Question: hashOrZero(round.Digest), Lineage: lineage, Generation: generation}
	if protocol != mcpclient.StatelessVersion {
		b.Run = e.c.State.Run()
	}
	id, err := e.c.State.Store().PutMCPContinuation(ctx, b, sealed, deadline, mcpContinuationMaxBytes, mcpContinuationsPerConnection, e.questionKeep())
	if err != nil {
		detail := "mcp_continuation_max_bytes"
		if errors.Is(err, store.ErrMCPContinuationsPerConnection) {
			detail = "mcp_continuations_per_connection"
		}
		if !errors.Is(err, store.ErrInvalid) {
			return nil, questionRefusal(grant.RefusalStoreUnavailable)
		}
		return nil, &OutboundError{Code: grant.RefusalServiceQuestionLimit, Detail: detail}
	}
	view.Continuation = id
	return view.Encode()
}

func (e *Executor) callWithQuestion(ctx context.Context, sess *mcpclient.Session, tools []json.RawMessage, c *brokerv1.McpCall, ck *checked, srv *manifest.MCP, slot string, clean func([]byte) bool, q *remoteQuestion, identity func() ([32]byte, uint64), secrets func() [][]byte) ([]byte, error) {
	var definition []byte
	for _, tool := range tools {
		_, name, err := manifest.ToolDefinition(tool)
		if err == nil && name == c.GetTool() {
			definition, err = manifest.ToolDefinitionHash(tool)
			if err != nil {
				return nil, err
			}
		}
	}
	var result mcpclient.ConfirmationResult
	started := e.c.Now()
	var err error
	if q != nil {
		if !pinned(tools, c.GetTool(), q.record.Binding.Definition[:]) {
			return nil, errDefinitionChanged
		}
		answers := make(map[string]mcpclient.ConfirmationAnswer, len(q.round.Questions))
		for i, question := range q.round.Questions {
			answer := q.reply.Answers[i]
			answers[question.ID] = mcpclient.ConfirmationAnswer{Action: answer.Action, Choice: answer.Choice}
		}
		result, err = sess.ContinueTool(ctx, c.GetTool(), c.GetArguments(), ck.write, q.round, answers)
	} else {
		result, err = sess.CallToolForPerson(ctx, c.GetTool(), c.GetArguments(), ck.write)
	}
	if err != nil {
		return nil, err
	}
	if result.Question != nil {
		number := uint32(1)
		if q != nil {
			number = q.record.Binding.Round + 1
		}
		lineage, generation := identity()
		return e.holdQuestion(ctx, result.Question, c, ck, srv, slot, definition, clean, number, lineage, generation, started, sess.Protocol(), secrets())
	}
	return result.Result, nil
}

// keepQuestionResult runs before the tunnel sends a known reply. The fresh result-only request authenticates the
// retained bytes again with a new receipt; no service request is needed to recover a lost tunnel delivery.
func (e *Executor) keepQuestionResult(ctx context.Context, q *remoteQuestion, frame *brokerv1.ExecResult) {
	if q == nil || q.record == nil || q.record.Stage != store.MCPDispatched {
		return
	}
	material, err := json.Marshal(storedMCPResult{Status: frame.GetStatus(), Refusal: frame.GetRefusal(), Detail: frame.GetRefusalDetail(), Result: frame.GetMcp().GetResult()})
	if err != nil {
		return
	}
	defer func() { clear(material) }()
	if len(material) > mcpContinuationMaxBytes {
		clear(material)
		material, _ = json.Marshal(storedMCPResult{Status: frame.GetStatus(), Unavailable: true})
	}
	if err := e.c.State.Store().EndMCPContinuation(context.WithoutCancel(ctx), q.record, material, mcpContinuationMaxBytes, e.questionKeep()); err != nil {
		// The immediate result remains known. If it is lost, the durable dispatched state reports unknown, never retry.
		e.c.Log.Warn("MCP continuation result could not be retained", "connection", q.record.Binding.Connection)
	}
}
