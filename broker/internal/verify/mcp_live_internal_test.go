package verify

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/grant"
)

func TestAHeldServiceStreamOutlivesOnlyItsCompletedTunnelRequest(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	parent, cancel := context.WithCancel(context.Background())
	entry := &liveSession{connection: "connection", life: newLiveLifetime(parent), ending: context.Background()}
	if err := e.holdLive("first", entry, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	cancel()
	if entry.life.ctx.Err() != nil {
		t.Fatal("completed tunnel request closed the held service stream")
	}
	next, stop := context.WithCancel(context.Background())
	got, err := e.takeLive(next, "first", "connection")
	if err != nil || got != entry {
		t.Fatal("held stream could not be claimed")
	}
	if _, err := e.takeLive(next, "first", "connection"); !errors.Is(err, errLiveSessionLost) {
		t.Fatal("held stream had two owners")
	}
	stop()
	select {
	case <-entry.life.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("resumed call escaped its current timeout")
	}
}

func TestLiveServiceSocketsHaveABoundPerStoreAndShutdownClosesThem(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	var entries []*liveSession
	for i := 0; i < 256; i++ {
		entry := &liveSession{connection: fmt.Sprint(i), life: newLiveLifetime(context.Background()), ending: context.Background()}
		if err := e.holdLive(fmt.Sprint(i), entry, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		entries = append(entries, entry)
	}
	extra := &liveSession{connection: "extra", life: newLiveLifetime(context.Background()), ending: context.Background()}
	defer extra.life.end()
	err := e.holdLive("extra", extra, time.Now().Add(time.Hour))
	var refusal *OutboundError
	if !errors.As(err, &refusal) || refusal.Code != grant.RefusalServiceQuestionLimit || refusal.Detail != "mcp_live_sessions" {
		t.Fatal("waiting sockets escaped the named bound", err)
	}
	e.CloseServiceQuestions()
	for _, entry := range entries {
		if entry.life.ctx.Err() == nil {
			t.Fatal("broker shutdown left a service stream open")
		}
	}
}

func TestAServiceStreamDeadlineClosesTheOriginalRequest(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	entry := &liveSession{connection: "connection", life: newLiveLifetime(context.Background()), ending: context.Background()}
	if err := e.holdLive("question", entry, time.Now()); err != nil {
		t.Fatal(err)
	}
	select {
	case <-entry.life.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("question expiry left the original request alive")
	}
	if _, err := e.takeLive(context.Background(), "question", "connection"); !errors.Is(err, errLiveSessionLost) {
		t.Fatal("expired socket accepted an answer")
	}
}

func TestAClosedServiceStreamDoesNotOccupyAWaitingSlot(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	ended, end := context.WithCancel(context.Background())
	entry := &liveSession{connection: "connection", life: newLiveLifetime(context.Background()), ending: ended}
	if err := e.holdLive("question", entry, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	end()
	select {
	case <-entry.life.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("ended response occupied a waiting slot")
	}
	if _, err := e.takeLive(context.Background(), "question", "connection"); !errors.Is(err, errLiveSessionLost) {
		t.Fatal("ended response could still be claimed")
	}
}

func TestALiveEndNoticeNeverWaitsForAFullReportChannel(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}, questionEnds: make(chan *brokerv1.ServiceQuestionEnd, 1)}
	defer e.CloseServiceQuestions()
	e.questionEnds <- &brokerv1.ServiceQuestionEnd{}
	ended, end := context.WithCancel(context.Background())
	entry := &liveSession{connection: "connection", life: newLiveLifetime(context.Background()), ending: ended}
	if err := e.holdLive("question", entry, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	end()
	select {
	case <-entry.life.ctx.Done():
	case <-time.After(time.Second):
		t.Fatal("a full report channel kept a service stream alive")
	}
}

func TestOneConnectionCannotTakeEveryWaitingPlace(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	hold := func(id, connection string) error {
		entry := &liveSession{connection: connection, life: newLiveLifetime(context.Background()), ending: context.Background()}
		t.Cleanup(entry.life.end)
		return e.holdLive(id, entry, time.Now().Add(time.Hour))
	}
	for i := range 16 {
		if err := hold(fmt.Sprint(i), "busy"); err != nil {
			t.Fatal(err)
		}
	}
	if e.liveRoom("busy") || !e.liveRoom("other") {
		t.Fatal("elicitation would be advertised without room, or refused with room")
	}
	var refusal *OutboundError
	if err := hold("one more", "busy"); !errors.As(err, &refusal) || refusal.Detail != "mcp_live_sessions" {
		t.Fatal("one connection held more than its share", err)
	}
	if err := hold("another connection's", "other"); err != nil {
		t.Fatal("a busy connection starved another", err)
	}
}

// The gateway has the same deadline and shows the question as expired: a notice would call it lost.
func TestADeadlineIsNotReported(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}, questionEnds: make(chan *brokerv1.ServiceQuestionEnd, 1)}
	entry := &liveSession{connection: "connection", life: newLiveLifetime(context.Background()), ending: context.Background()}
	if err := e.holdLive("question", entry, time.Now()); err != nil {
		t.Fatal(err)
	}
	entry.sent(Sent)
	select {
	case <-entry.life.ctx.Done():
	case <-time.After(5 * time.Second):
		t.Fatal("the deadline left the original request alive")
	}
	e.CloseServiceQuestions() // waits for the watcher
	if len(e.questionEnds) != 0 {
		t.Fatal("the deadline was reported as an ending")
	}
}

func TestADroppedQuestionWhoseAnswerIsOnItsWayGoesOn(t *testing.T) {
	e := &Executor{c: Config{Now: time.Now}}
	defer e.CloseServiceQuestions()
	entry := &liveSession{connection: "connection", life: newLiveLifetime(context.Background()), ending: context.Background()}
	if err := e.holdLive("question", entry, time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.takeLive(context.Background(), "question", "connection"); err != nil {
		t.Fatal(err)
	}
	e.DropServiceQuestion("question")
	if entry.life.ctx.Err() != nil {
		t.Fatal("dropping ended an answer that was on its way")
	}
	entry.life.end()
}
