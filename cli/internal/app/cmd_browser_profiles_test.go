package app

import (
	"strings"
	"testing"
	"time"

	"viakelso.com/kelso/cli/internal/fakegw/gen"
)

// Creation chooses a sole worker and ordinary defaults; pause is touch-free, while resume and new sites require it.
func TestBrowserProfileCommandsManageTheWholeLife(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.g.ProfileWorkers = []gen.BrowserProfileWorker{{Id: "brh_home", Name: "home", Scope: "personal"}}
	r := h.run("browser", "profiles", "create", "shop")
	if r.code != 0 {
		t.Fatalf("create: %d %s", r.code, r.err)
	}
	v := h.g.Profiles[0]
	body := h.g.StepUpRequests[0].Body.(map[string]any)
	if body["worker"] != "brh_home" {
		t.Fatal("automatic worker was not bound into the passkey review")
	}
	if v.Label != "shop" || v.Worker != "brh_home" || len(v.Hosts) != 1 || v.Hosts[0] != "*" || len(h.g.StepUpRequests) != 1 {
		t.Fatalf("defaults %+v, steps %d", v, len(h.g.StepUpRequests))
	}
	for _, action := range []string{"list", "show"} {
		args := []string{"browser", "profiles", action}
		if action == "show" {
			args = append(args, "shop")
		}
		r = h.run(args...)
		if r.code != 0 || !strings.Contains(r.out, "shop") {
			t.Fatalf("%s: %d %s", action, r.code, r.err)
		}
	}
	if len(h.g.StepUpRequests) != 1 {
		t.Fatal("listing or reading asked for a touch")
	}
	r = h.run("browser", "profiles", "pause", "shop")
	if r.code != 0 || h.g.Profiles[0].Status != "disabled" || len(h.g.StepUpRequests) != 1 {
		t.Fatalf("pause: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "resume", "shop")
	if r.code != 0 || h.g.Profiles[0].Status != "active" || len(h.g.StepUpRequests) != 2 {
		t.Fatalf("resume: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "set", "shop", "--hosts", "shop.example,files.example")
	if r.code != 0 || len(h.g.Profiles[0].Hosts) != 2 || len(h.g.StepUpRequests) != 3 || !strings.Contains(r.err, "next session") {
		t.Fatalf("sites: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "set", "shop", "--hosts", "shop.example", "--name", "store")
	if r.code != 0 || h.g.Profiles[0].Label != "store" || len(h.g.StepUpRequests) != 3 {
		t.Fatalf("narrow and rename: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "delete", "store")
	if r.code != 0 || h.g.Profiles[0].Status != "removed" || h.g.Profiles[0].DeletionRequestedAt == nil || h.g.Profiles[0].DeletedAt != nil || !strings.Contains(r.err, "Data deletion is unconfirmed") {
		t.Fatalf("delete: %d %s", r.code, r.err)
	}
	last := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	if !strings.Contains(h.g.StepUpSummaries[len(h.g.StepUpSummaries)-1], "cookies and site storage") || !strings.Contains(h.g.StepUpSummaries[len(h.g.StepUpSummaries)-1], "cannot be undone") {
		t.Fatal("deletion review omitted destruction warning")
	}
	if last.Method != "DELETE" || last.Params == nil || (*last.Params)["profile"] != v.Id {
		t.Fatalf("deletion did not bind the shown profile id: %+v", last)
	}
	r = h.run("browser", "profiles", "dismiss", v.Id)
	if r.code != 0 || h.g.Profiles[0].DismissedAt == nil || h.g.Profiles[0].DeletedAt != nil || len(h.g.StepUpRequests) != 4 {
		t.Fatalf("put away: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "list")
	if r.code != 0 || strings.Contains(r.out, "store") {
		t.Fatalf("put-away profile still listed: %s %s", r.out, r.err)
	}
}

// Missing and ambiguous workers stop before creation or a passkey prompt; selecting a worker is explicit.
func TestBrowserProfileCreateExplainsWorkerSelectionBeforeTouch(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	r := h.run("browser", "profiles", "create", "shop")
	if r.code != 3 || !strings.Contains(r.err, "kelso browser setup") || len(h.g.StepUpRequests) != 0 || len(h.g.Profiles) != 0 {
		t.Fatalf("no worker: %d %s", r.code, r.err)
	}
	h.g.ProfileWorkers = []gen.BrowserProfileWorker{{Id: "brh_home", Name: "home", Scope: "personal"}, {Id: "brh_other", Name: "other", Scope: "shared"}}
	r = h.run("browser", "profiles", "create", "shop")
	if r.code != 2 || !strings.Contains(r.err, "choose --worker") || !strings.Contains(r.err, "home") || !strings.Contains(r.err, "other") || len(h.g.StepUpRequests) != 0 {
		t.Fatalf("ambiguous worker: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "create", "shop", "--worker", "home")
	if r.code != 0 || h.g.Profiles[0].Worker != "brh_home" {
		t.Fatalf("selected worker: %d %s", r.code, r.err)
	}
}

// A release requires an explicit risk acceptance and the shown uncertain run, not only a profile name.
func TestBrowserProfileReleaseRequiresTheShownRunAndWarning(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.g.Profiles = []gen.BrowserProfile{{Id: "con_one", Label: "shop", Scope: "personal", Status: "active", CanManage: true, CanRelease: true, Uncertain: []gen.BrowserProfileUncertain{{Run: "run_one"}}}}
	r := h.run("browser", "profiles", "release", "shop")
	if r.code != 2 || !strings.Contains(r.err, "overwrite or mix") || len(h.g.StepUpRequests) != 0 {
		t.Fatalf("without warning: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "release", "shop", "--accept-risk", "--run", "run_one")
	if r.code != 0 || h.g.Profiles[0].Uncertain[0].ReleasedBy == nil {
		t.Fatalf("release: %d %s", r.code, r.err)
	}
	if sr := h.g.StepUpRequests[0]; sr.Route != "/v1/browser-profiles/{profile}/release" || sr.Params == nil || (*sr.Params)["profile"] != "con_one" {
		t.Fatalf("release bound to %+v", sr)
	}
}

// A sign-in binds the profile and destructive choice to the passkey, opens only a nonsecret page, and does not claim an unconfirmed save.
func TestBrowserProfileSignInUsesOnlyANonsecretPage(t *testing.T) {
	h := newHarness(t)
	h.loginAdmin()
	h.g.StepUpAfter = 1
	h.g.Profiles = []gen.BrowserProfile{{Id: "con_person", Label: "personal", Worker: "brh_home", Status: "active"}}
	empty := h.run("browser", "profiles", "finish-sign-in", "personal")
	if empty.code != 0 || !strings.Contains(empty.err, "no sign-in session") {
		t.Fatalf("empty finish: %d %s", empty.code, empty.err)
	}
	r := h.run("browser", "profiles", "sign-in", "personal", "--keep-sign-ins", "--length", "20m")
	if r.code != 0 || !strings.Contains(r.err, "/browser-profiles/con_person") {
		t.Fatalf("start: %d %s", r.code, r.err)
	}
	step := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	body := step.Body.(map[string]any)
	if body["clean"] != false || body["length_s"] != float64(1200) || step.Params == nil || (*step.Params)["profile"] != "con_person" {
		t.Fatalf("wrong review: %+v", step)
	}
	r = h.run("browser", "profiles", "sign-in-status", "personal")
	if r.code != 0 || !strings.Contains(r.out, "brs_person") {
		t.Fatalf("status: %d %s %s", r.code, r.out, r.err)
	}
	r = h.run("browser", "profiles", "finish-sign-in", "personal")
	if r.code != 0 || !strings.Contains(r.err, "Save is unconfirmed") {
		t.Fatalf("finish: %d %s", r.code, r.err)
	}
	if len(h.g.StepUpRequests) != 1 {
		t.Fatal("reading or ending asked for another touch")
	}
}

// An unused profile starts empty without a question. On one that a browser ran on, a person chooses, or a flag does; without
// either nothing starts.
func TestBrowserProfileSignInChoosesNothingSilently(t *testing.T) {
	used := func(v bool, state string) gen.BrowserPersonSession {
		s := gen.BrowserPersonSession{Used: &v}
		if state != "" {
			s.State = &state
		}
		return s
	}
	for name, c := range map[string]struct {
		now    gen.BrowserPersonSession
		flags  []string
		answer string
		clean  any // nil: not sent
		refuse string
	}{
		"unused":                 {now: used(false, "")},
		"own session running":    {now: used(true, "person")},
		"used, no terminal":      {now: used(true, "ended"), refuse: "--start-empty"},
		"used, start empty":      {now: used(true, "ended"), flags: []string{"--start-empty"}, clean: true},
		"used, keep":             {now: used(true, "ended"), flags: []string{"--keep-sign-ins"}, clean: false},
		"used, both flags":       {now: used(true, "ended"), flags: []string{"--start-empty", "--keep-sign-ins"}, refuse: "choose one of"},
		"used, asked, empty":     {now: used(true, ""), answer: "\n1\n", clean: true},
		"used, asked, keep":      {now: used(true, ""), answer: "2\n", clean: false},
		"used, asked, no answer": {now: used(true, ""), answer: "\n", refuse: "cancelled"},
	} {
		t.Run(name, func(t *testing.T) {
			h := newHarness(t)
			h.loginAdmin()
			h.g.StepUpAfter = 1
			h.g.Profiles = []gen.BrowserProfile{{Id: "con_person", Label: "personal", Worker: "brh_home", Status: "active"}}
			c.now.Session, c.now.EndsAt = new("brs_running"), new(time.Now().Add(20*time.Minute))
			h.g.PersonSignIns = map[string]gen.BrowserPersonSession{"con_person": c.now}
			h.g.PersonSignInKeeps = true
			args := append([]string{"browser", "profiles", "sign-in", "personal"}, c.flags...)
			var r result
			if c.answer != "" {
				h.tty, h.envs = true, map[string]string{"KELSO_PROMPTS": "plain"}
				r = h.runTTYIn(c.answer, args...)
			} else {
				r = h.run(args...)
			}
			if c.refuse != "" {
				if r.code == 0 || !strings.Contains(r.err, c.refuse) || len(h.g.StepUpRequests) != 0 {
					t.Fatalf("%d, %d confirmations: %s", r.code, len(h.g.StepUpRequests), r.err)
				}
				return
			}
			if r.code != 0 || len(h.g.StepUpRequests) != 1 {
				t.Fatalf("%d, %d confirmations: %s", r.code, len(h.g.StepUpRequests), r.err)
			}
			if joined := strings.Contains(r.out, "brs_running"); joined != (name == "own session running") {
				t.Errorf("joined %v: %s", joined, r.out)
			}
			if got := h.g.StepUpRequests[0].Body.(map[string]any)["clean"]; got != c.clean {
				t.Errorf("clean %v, not %v", got, c.clean)
			}
		})
	}
}
