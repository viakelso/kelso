package core

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

func stepKey(label string) [32]byte { return sha256.Sum256([]byte(label)) }
func journalData(label string) JournalOutput {
	raw, _ := json.Marshal(label)
	return JournalOutput{Data: raw}
}
func journalWaiting() JournalOutput { out := journalData("question"); out.Waiting = true; return out }
func savedCall(t *testing.T) []byte {
	t.Helper()
	j := NewCallJournal(time.Now(), 1<<20)
	for _, label := range []string{"first write", "held tool"} {
		_, err := j.Step(t.Context(), "mcp", stepKey(label), func(JournalRequest) (JournalOutput, error) {
			if label == "held tool" {
				return journalWaiting(), nil
			}
			return journalData("first result"), nil
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	raw, err := j.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A completed write is replayed from its exact checked request. Only the held step gets an explicit response;
// committing intent before the callback means a crash never sends that response a second time.
func TestAResumedJournalDoesNotRepeatEarlierWrites(t *testing.T) {
	raw := savedCall(t)
	var persisted []byte
	j, err := RestoreCallJournal(raw, 1<<20, func(_ context.Context, b []byte) error { persisted = append([]byte(nil), b...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	j.AnswerReady()
	sent := 0
	prior, err := j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) { sent++; return JournalOutput{}, nil })
	if err != nil || string(prior.Data) != `"first result"` || sent != 0 {
		t.Fatal("earlier write repeated", err)
	}
	_, err = j.Step(t.Context(), "mcp", stepKey("held tool"), func(request JournalRequest) (JournalOutput, error) {
		sent++
		if request.Phase != JournalAnswer || request.Held == nil || !request.Held.Waiting {
			t.Fatal("lost exact held step")
		}
		if len(persisted) == 0 {
			t.Fatal("dispatch intent was not committed first")
		}
		return JournalOutput{}, errors.New("reply lost")
	})
	if err == nil || sent != 1 {
		t.Fatal("missing uncertain response")
	}
	restored, err := RestoreCallJournal(persisted, 1<<20, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	restored.AnswerReady()
	_, _ = restored.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated first write")
		return JournalOutput{}, nil
	})
	_, err = restored.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated uncertain response")
		return JournalOutput{}, nil
	})
	if !errors.Is(err, ErrJournalUnknown) {
		t.Fatal("unknown step became dispatchable", err)
	}
}

// A separate recovery path can ask only for a retained result, with the original held question available for binding.
func TestARecoveredJournalRequestsTheResultInsteadOfAnotherAnswer(t *testing.T) {
	raw := savedCall(t)
	var intent []byte
	j, _ := RestoreCallJournal(raw, 1<<20, func(_ context.Context, b []byte) error { intent = append([]byte(nil), b...); return nil })
	j.AnswerReady()
	_, _ = j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) { return JournalOutput{}, nil })
	_, _ = j.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) { return JournalOutput{}, ErrJournalUnknown })
	recovered, err := RestoreCallJournal(intent, 1<<20, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	recovered.RecoveryReady()
	_, _ = recovered.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) { t.Fatal("replayed write"); return JournalOutput{}, nil })
	_, err = recovered.Step(t.Context(), "mcp", stepKey("held tool"), func(request JournalRequest) (JournalOutput, error) {
		if request.Phase != JournalRecover || request.Held == nil {
			t.Fatal("recovery became another answer")
		}
		return journalData("retained result"), nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestAJournalRefusesADifferentRequestBeforeSending(t *testing.T) {
	j, err := RestoreCallJournal(savedCall(t), 1<<20, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = j.Step(t.Context(), "mcp", stepKey("another write"), func(JournalRequest) (JournalOutput, error) { t.Fatal("changed step sent"); return JournalOutput{}, nil })
	if !errors.Is(err, ErrJournalChanged) {
		t.Fatal("changed request accepted", err)
	}
}

// Losing the optional in-memory trace must not fail an ordinary operation or create a database write. A later
// question is refused with its named bound, rather than replaying effects whose history no longer fits.
func TestAnOrdinaryCallOutlivingItsJournalStillRuns(t *testing.T) {
	j := NewCallJournal(time.Now(), 64)
	sent := 0
	for _, label := range []string{"first", "second"} {
		_, err := j.Step(t.Context(), "http", stepKey(label), func(JournalRequest) (JournalOutput, error) { sent++; return journalData("ordinary result"), nil })
		if err != nil {
			t.Fatal(err)
		}
	}
	if sent != 2 {
		t.Fatal("ordinary step suppressed")
	}
	if _, err := j.Snapshot(); !errors.Is(err, ErrJournalLimit) {
		t.Fatal("discarded trace became holdable", err)
	}
}

func TestARestoredQuestionWaitsForAPerson(t *testing.T) {
	j, _ := RestoreCallJournal(savedCall(t), 1<<20, func(context.Context, []byte) error { return nil })
	_, _ = j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) { return JournalOutput{}, nil })
	_, err := j.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("restoration selected an answer")
		return JournalOutput{}, nil
	})
	if !errors.Is(err, ErrJournalWaiting) {
		t.Fatal("question no longer waits", err)
	}
}

func TestAQuestionStopsFurtherStepsEvenIfTheCallerIgnoresIt(t *testing.T) {
	for _, limit := range []int{32, 1 << 20} {
		j := NewCallJournal(time.Now(), limit)
		_, err := j.Step(t.Context(), "mcp", stepKey("question"), func(JournalRequest) (JournalOutput, error) { return journalWaiting(), nil })
		if err != nil {
			t.Fatal(err)
		}
		_, err = j.Step(t.Context(), "http", stepKey("later write"), func(JournalRequest) (JournalOutput, error) {
			t.Fatal("sent after a question")
			return JournalOutput{}, nil
		})
		if !errors.Is(err, ErrJournalWaiting) {
			t.Fatal("question was ignored", err)
		}
	}
}

// A connector can ignore an error, but its uncertain earlier effect can never become a resumable prefix.
func TestAJournalWithAnUncertainPrefixCannotBeHeld(t *testing.T) {
	j := NewCallJournal(time.Now(), 1<<20)
	_, _ = j.Step(t.Context(), "http", stepKey("lost write"), func(JournalRequest) (JournalOutput, error) {
		return JournalOutput{}, ErrJournalUnknown
	})
	_, _ = j.Step(t.Context(), "mcp", stepKey("question after loss"), func(JournalRequest) (JournalOutput, error) {
		return journalWaiting(), nil
	})
	if _, err := j.Snapshot(); !errors.Is(err, ErrJournalChanged) {
		t.Fatal("uncertain prefix was held", err)
	}
}

func TestAJournalPersistenceFailureSendsNothing(t *testing.T) {
	j, err := RestoreCallJournal(savedCall(t), 1<<20, func(context.Context, []byte) error { return errors.New("store unavailable") })
	if err != nil {
		t.Fatal(err)
	}
	j.AnswerReady()
	_, _ = j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) { t.Fatal("repeated write"); return JournalOutput{}, nil })
	_, err = j.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("sent without durable intent")
		return JournalOutput{}, nil
	})
	if !errors.Is(err, ErrJournalPersistence) {
		t.Fatal("uncommitted intent was allowed", err)
	}
}

func TestAResumedJournalMustReachItsHeldRequestBeforeItCanFinish(t *testing.T) {
	j, err := RestoreCallJournal(savedCall(t), 1<<20, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	j.AnswerReady()
	_, err = j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated first write")
		return JournalOutput{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := j.Finish(); !errors.Is(err, ErrJournalChanged) {
		t.Fatal("unfinished held call became success", err)
	}
}

func TestAnOversizedResultAfterDispatchStaysUnknownAndDoesNotMakeTheResponsePendingAgain(t *testing.T) {
	raw := savedCall(t)
	var persisted []byte
	limit := len(raw) + 512
	j, err := RestoreCallJournal(raw, limit, func(_ context.Context, b []byte) error { persisted = append([]byte(nil), b...); return nil })
	if err != nil {
		t.Fatal(err)
	}
	j.AnswerReady()
	_, err = j.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated first write")
		return JournalOutput{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	sent := 0
	_, err = j.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) {
		sent++
		return journalData(string(make([]byte, limit))), nil
	})
	if !errors.Is(err, ErrJournalUnknown) || !errors.Is(err, ErrJournalLimit) || sent != 1 {
		t.Fatal("a result that could not be kept became a definite action failure", err)
	}
	recovered, err := RestoreCallJournal(persisted, limit, func(context.Context, []byte) error { return nil })
	if err != nil {
		t.Fatal(err)
	}
	recovered.AnswerReady()
	_, _ = recovered.Step(t.Context(), "mcp", stepKey("first write"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated first write")
		return JournalOutput{}, nil
	})
	_, err = recovered.Step(t.Context(), "mcp", stepKey("held tool"), func(JournalRequest) (JournalOutput, error) {
		t.Fatal("repeated an answered tool call")
		return JournalOutput{}, nil
	})
	if !errors.Is(err, ErrJournalUnknown) {
		t.Fatal("oversized result restored permission to dispatch", err)
	}
}

// A service is told that it may ask only while the call could be held. Beside another step it couldn't, nor afterwards:
// their order is lost.
func TestACallWithParallelStepsCannotWait(t *testing.T) {
	j := NewCallJournal(time.Now(), 1<<20)
	step := func(label string, send func()) {
		if _, err := j.Step(t.Context(), "mcp", stepKey(label), func(JournalRequest) (JournalOutput, error) { send(); return journalData("ok"), nil }); err != nil {
			t.Error(err)
		}
	}
	step("alone", func() {
		if !j.CanWait() {
			t.Error("a single step can't wait")
		}
		step("beside it", func() {
			if j.CanWait() {
				t.Error("one of two parallel steps would be held")
			}
		})
	})
	if j.CanWait() {
		t.Error("a call whose order is lost would be held")
	}
	if _, err := j.Snapshot(); !errors.Is(err, ErrJournalParallel) {
		t.Error("CanWait and Snapshot disagree", err)
	}
}
