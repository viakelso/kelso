package core

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"time"

	"viakelso.com/kelso/pkg/grant"
)

const MaxJournalSteps = 1000

var (
	ErrJournalLimit       = errors.New("service_call_journal_max_bytes exceeded")
	ErrJournalParallel    = errors.New("service_call_journal_parallel_steps: this call cannot be held")
	ErrJournalChanged     = errors.New("service_call_journal_changed: no further step was sent")
	ErrJournalUnknown     = errors.New("service_call_journal_unknown: an earlier step has no known result")
	ErrJournalWaiting     = errors.New("service_call_journal_waiting: a person's answer is required")
	ErrJournalPersistence = errors.New("service_call_journal_persistence: the interrupted call cannot continue")
)

// JournalOutput is a checked step's private outcome and runtime metadata. Data may be service content; callers
// never log it, and every durable snapshot is sealed with the workspace data key. Waiting denotes a service question,
// not an operation result. Its exact bytes stay in Held when the response is dispatched.
type JournalOutput struct {
	Data    json.RawMessage `json:"data"`
	Meta    json.RawMessage `json:"meta,omitempty"`
	Waiting bool            `json:"waiting,omitempty"`
}
type JournalPhase uint8

const (
	JournalFresh JournalPhase = iota
	JournalAnswer
	JournalRecover
)

type JournalRequest struct {
	Phase JournalPhase
	Held  *JournalOutput
}

type journalStep struct {
	Kind   string         `json:"kind"`
	Key    [32]byte       `json:"key"`
	State  string         `json:"state"` // intent, complete, waiting
	Output JournalOutput  `json:"output"`
	Held   *JournalOutput `json:"held,omitempty"`
}
type journalSnapshot struct {
	V       int           `json:"v"`
	Started time.Time     `json:"started"`
	Steps   []journalStep `json:"steps"`
}

// CallJournal keeps ordinary calls in bounded memory only. Once a question is held, RestoreCallJournal supplies a
// sealed-store writer. Each new intent is then committed before its callback; a missing result is never replayed as
// permission to repeat the effect. Concurrent ordinary steps still run, but their trace cannot be used to hold a call.
type CallJournal struct {
	mu         sync.Mutex
	snapshot   func() *journalSnapshot
	maxBytes   int
	bytes      int
	position   int
	active     int
	discarded  bool
	parallel   bool
	stopped    bool
	restored   bool
	ready      bool
	recovery   bool
	dispatched bool
	persist    func(context.Context, []byte) error
}

func NewCallJournal(started time.Time, maxBytes int) *CallJournal {
	state := journalSnapshot{V: 1, Started: started}
	return &CallJournal{snapshot: func() *journalSnapshot { return &state }, maxBytes: maxBytes, discarded: maxBytes <= 0}
}

// RestoreCallJournal opens only a quiescent, bounded journal. Authorization to send the person's response is set
// separately, after the current access, policy and consent checks; restoring a row is never such authorization.
func RestoreCallJournal(raw []byte, maxBytes int, persist func(context.Context, []byte) error) (*CallJournal, error) {
	if maxBytes <= 0 || len(raw) > maxBytes || persist == nil {
		return nil, ErrJournalLimit
	}
	if _, err := grant.JSONHash(raw); err != nil {
		return nil, ErrJournalChanged
	}
	var saved journalSnapshot
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&saved) != nil || saved.V != 1 || saved.Started.IsZero() || len(saved.Steps) > MaxJournalSteps {
		return nil, ErrJournalChanged
	}
	if err := validJournal(saved); err != nil {
		return nil, err
	}
	return &CallJournal{snapshot: func() *journalSnapshot { return &saved }, maxBytes: maxBytes, bytes: len(raw), restored: true, persist: persist}, nil
}

func validJournal(saved journalSnapshot) error {
	waiting := false
	for _, step := range saved.Steps {
		if step.Kind == "" || step.Key == ([32]byte{}) || waiting {
			return ErrJournalChanged
		}
		switch step.State {
		case "complete":
			if step.Output.Waiting {
				return ErrJournalChanged
			}
		case "waiting":
			if !step.Output.Waiting {
				return ErrJournalChanged
			}
			waiting = true
		case "intent":
			waiting = true
		default:
			return ErrJournalChanged
		}
	}
	return nil
}

// AnswerReady is called only after a person's bound decision and the fresh execution checks. It is not stored in
// the snapshot, so a process restart cannot turn the question into an automatically selected response.
func (j *CallJournal) AnswerReady()   { j.mu.Lock(); j.ready = true; j.mu.Unlock() }
func (j *CallJournal) RecoveryReady() { j.mu.Lock(); j.recovery = true; j.mu.Unlock() }
func (j *CallJournal) Durable() bool  { j.mu.Lock(); defer j.mu.Unlock(); return j.restored }

// Dispatched reports whether a request may have left since the journal was restored.
func (j *CallJournal) Dispatched() bool { j.mu.Lock(); defer j.mu.Unlock(); return j.dispatched }
func (j *CallJournal) Started() time.Time {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.snapshot().Started
}

func cloneJournalOutput(out JournalOutput) JournalOutput {
	out.Data = bytes.Clone(out.Data)
	out.Meta = bytes.Clone(out.Meta)
	return out
}
func (j *CallJournal) encodedLocked(allowActive bool) ([]byte, error) {
	if j.discarded {
		return nil, ErrJournalLimit
	}
	if j.parallel || j.active > 0 && !allowActive {
		return nil, ErrJournalParallel
	}
	if err := validJournal(*j.snapshot()); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(j.snapshot())
	if err != nil {
		return nil, ErrJournalChanged
	}
	if len(raw) > j.maxBytes {
		return nil, ErrJournalLimit
	}
	return raw, nil
}

// CanWait reports whether the step being sent could still be held for a person, as Snapshot decides afterwards.
func (j *CallJournal) CanWait() bool {
	j.mu.Lock()
	defer j.mu.Unlock()
	return !j.discarded && !j.parallel && j.active <= 1
}

// Snapshot is an owned copy for the workspace seal. A trace that overflowed or contained concurrent effects cannot
// be used to reconstruct an interrupted operation. An ordinary call is unaffected by losing its optional trace.
func (j *CallJournal) Snapshot() ([]byte, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	return j.encodedLocked(false)
}

func (j *CallJournal) persistLocked(ctx context.Context) error {
	if !j.restored {
		return nil
	}
	raw, err := j.encodedLocked(true)
	if err != nil {
		return err
	}
	defer clear(raw)
	if err := j.persist(ctx, raw); err != nil {
		return ErrJournalPersistence
	}
	return nil
}

// Step reuses an exact completed step without invoking send. JournalAnswer is allowed only for the held step
// whose person answered; its callback attaches that bound response. Other unresolved intents stop.
// A known refused response belongs in Output; an error is reserved for an outcome the caller cannot record as known.
func (j *CallJournal) Step(ctx context.Context, kind string, key [32]byte, send func(JournalRequest) (JournalOutput, error)) (JournalOutput, error) {
	j.mu.Lock()
	if j.stopped {
		j.mu.Unlock()
		return JournalOutput{}, ErrJournalWaiting
	}
	if kind == "" || key == ([32]byte{}) {
		j.mu.Unlock()
		return JournalOutput{}, ErrJournalChanged
	}
	if j.restored && j.active > 0 {
		j.mu.Unlock()
		return JournalOutput{}, ErrJournalParallel
	}
	if j.discarded && !j.restored {
		j.mu.Unlock()
		return j.untraced(send)
	}
	index := len(j.snapshot().Steps)
	request := JournalRequest{Phase: JournalFresh}
	if j.restored && j.position < len(j.snapshot().Steps) {
		index = j.position
		step := &j.snapshot().Steps[index]
		if step.Kind != kind || step.Key != key {
			j.mu.Unlock()
			return JournalOutput{}, ErrJournalChanged
		}
		switch step.State {
		case "complete":
			out := cloneJournalOutput(step.Output)
			j.position++
			j.mu.Unlock()
			return out, nil
		case "intent":
			if !j.recovery || step.Held == nil {
				j.mu.Unlock()
				return JournalOutput{}, ErrJournalUnknown
			}
			held := cloneJournalOutput(*step.Held)
			request = JournalRequest{Phase: JournalRecover, Held: &held}
		case "waiting":
			if !j.ready {
				j.mu.Unlock()
				return JournalOutput{}, ErrJournalWaiting
			}
			held := cloneJournalOutput(step.Output)
			step.Held = &held
			request = JournalRequest{Phase: JournalAnswer, Held: &held}
			step.Output = JournalOutput{}
			step.State = "intent"
		}
	} else {
		if len(j.snapshot().Steps) >= MaxJournalSteps {
			if j.restored {
				j.mu.Unlock()
				return JournalOutput{}, ErrJournalLimit
			}
			j.discarded = true
			j.snapshot().Steps = nil
			j.mu.Unlock()
			return j.untraced(send)
		}
		j.snapshot().Steps = append(j.snapshot().Steps, journalStep{Kind: kind, Key: key, State: "intent"})
	}
	if err := j.persistLocked(ctx); err != nil {
		j.mu.Unlock()
		return JournalOutput{}, err
	}
	if j.active > 0 {
		j.parallel = true
	}
	j.active++
	j.mu.Unlock()
	out, err := send(request)
	j.mu.Lock()
	defer j.mu.Unlock()
	j.active--
	if out.Waiting {
		j.stopped = true
	}
	if err != nil {
		return out, err
	}
	if j.discarded {
		return out, nil
	}
	j.bytes += len(out.Data) + len(out.Meta) + len(kind) + 128
	if j.restored && j.bytes > j.maxBytes {
		return out, errors.Join(ErrJournalUnknown, ErrJournalLimit)
	}
	if !j.restored && j.bytes > j.maxBytes {
		j.discarded = true
		j.snapshot().Steps = nil
		return out, nil
	}
	step := &j.snapshot().Steps[index]
	step.Output = cloneJournalOutput(out)
	step.Held = nil
	step.State = "complete"
	if out.Waiting {
		step.State = "waiting"
	}
	if j.restored {
		j.position = index + 1
	}
	if err := j.persistLocked(ctx); err != nil {
		return out, errors.Join(ErrJournalUnknown, err)
	}
	return out, nil
}

type callJournalKey struct{}

func WithCallJournal(ctx context.Context, journal *CallJournal) context.Context {
	return context.WithValue(ctx, callJournalKey{}, journal)
}
func CallJournalFrom(ctx context.Context) *CallJournal {
	j, _ := ctx.Value(callJournalKey{}).(*CallJournal)
	return j
}

func (j *CallJournal) untraced(send func(JournalRequest) (JournalOutput, error)) (JournalOutput, error) {
	out, err := send(JournalRequest{Phase: JournalFresh})
	if out.Waiting {
		j.mu.Lock()
		j.stopped = true
		j.mu.Unlock()
	}
	return out, err
}

// Discard loses only an ordinary call's optional trace; it never broadens what an interrupted call can send.
func (j *CallJournal) Discard() {
	j.mu.Lock()
	j.discarded = true
	j.snapshot().Steps = nil
	j.mu.Unlock()
}

// Finish refuses changed connector code that returns without reaching the held request. Completed responses
// alone do not prove that the interrupted operation finished; its exact ordered journal must have been consumed.
func (j *CallJournal) Finish() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.restored {
		return nil
	}
	if j.active > 0 {
		return ErrJournalUnknown
	}
	if j.position != len(j.snapshot().Steps) {
		return ErrJournalChanged
	}
	return nil
}

// BeforeDispatch binds the exact grant that may leave to the durable intent. It is called after signing and the
// audit-start record, before the broker request. A recovered result still accounts for the original grant whose
// answer was lost, rather than replacing that execution with the result lookup's grant.
func (j *CallJournal) BeforeDispatch(ctx context.Context, meta json.RawMessage) error {
	j.mu.Lock()
	defer j.mu.Unlock()
	if !j.restored {
		return nil
	}
	if j.active != 1 || j.position >= len(j.snapshot().Steps) {
		return ErrJournalChanged
	}
	step := &j.snapshot().Steps[j.position]
	if step.State != "intent" {
		return ErrJournalChanged
	}
	j.dispatched = true
	if step.Held != nil {
		step.Held.Meta = append(json.RawMessage(nil), meta...)
	} else {
		step.Output.Meta = append(json.RawMessage(nil), meta...)
	}
	return j.persistLocked(ctx)
}
