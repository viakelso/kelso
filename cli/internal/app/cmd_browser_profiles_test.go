package app

import (
	"strings"
	"testing"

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
	if r.code != 2 || h.g.Profiles[0].Status != "active" || len(h.g.StepUpRequests) != 3 {
		t.Fatalf("unconfirmed deletion: %d %s", r.code, r.err)
	}
	r = h.run("browser", "profiles", "delete", "store", "--yes")
	if r.code != 0 || h.g.Profiles[0].Status != "removed" || h.g.Profiles[0].DeletionRequestedAt == nil || h.g.Profiles[0].DeletedAt != nil || !strings.Contains(r.err, "Data deletion is unconfirmed") {
		t.Fatalf("delete: %d %s", r.code, r.err)
	}
	last := h.g.StepUpRequests[len(h.g.StepUpRequests)-1]
	if last.Method != "DELETE" || last.Params == nil || (*last.Params)["profile"] != v.Id {
		t.Fatalf("deletion did not bind the shown profile id: %+v", last)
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
