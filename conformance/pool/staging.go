package pool

import (
	"testing"
	"time"
)

// StagingDecision contains only the durable outcome needed to settle a gateway session.
type StagingDecision struct {
	Generation   uint64
	Status, Code string
}

// StagingTarget exercises the broker's staging boundary without exposing credentials. Every case gets its own store.
// Begin uses a new session for the same personal connection and account. Restart reopens its durable store.
type StagingTarget struct {
	Begin                 func(session string) StagingDecision
	Stage, Activate, Drop func(session string, generation uint64) StagingDecision
	Destroy               func(upTo uint64)
	Live                  func() bool
	Advance               func(time.Duration)
	Restart               func()
}

// RunStaging covers decisions both the broker and a gateway must preserve after a lost answer.
// It does not enable public Connect routes or replace their browser/session tests.
func RunStaging(t *testing.T, makeTarget func(*testing.T) StagingTarget) {
	for _, first := range []string{"activate", "drop", "destroy", "deadline"} {
		for _, activationFirst := range []bool{false, true} {
			name := first + " before activation"
			if activationFirst {
				name = "activation before " + first
			}
			t.Run(name, func(t *testing.T) {
				target := makeTarget(t)
				begun := target.Begin("cse_race")
				n := begun.Generation
				if n == 0 || begun.Status != "begun" {
					t.Fatalf("begin: %+v", begun)
				}
				if got := target.Begin("cse_race"); got != begun {
					t.Fatalf("begin changed: %+v", got)
				}
				if got := target.Stage("cse_race", n); got.Status != "staged" {
					t.Fatalf("stage: %+v", got)
				}
				if target.Live() {
					t.Fatal("stage became usable")
				}
				if got := target.Stage("cse_race", n); got.Status != "staged" {
					t.Fatalf("repeated stage: %+v", got)
				}
				target.Restart()
				if activationFirst {
					if got := target.Activate("cse_race", n); got.Status != "activated" {
						t.Fatalf("activate: %+v", got)
					}
				}
				switch first {
				case "activate":
					target.Activate("cse_race", n)
				case "drop":
					target.Drop("cse_race", n)
				case "destroy":
					target.Destroy(n)
				case "deadline":
					target.Advance(5 * time.Minute)
				}
				got := target.Activate("cse_race", n)
				if activationFirst || first == "activate" {
					if got.Status != "activated" {
						t.Fatalf("lost committed activation: %+v", got)
					}
				} else if got.Status == "activated" || target.Live() {
					t.Fatalf("retired attempt became live: %+v", got)
				}
				target.Restart()
				if repeated := target.Activate("cse_race", n); repeated != got {
					t.Fatalf("restart changed outcome: %+v != %+v", repeated, got)
				}
			})
		}
	}
}
