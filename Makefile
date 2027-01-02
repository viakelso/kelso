# kelso build and check entry points. `make check` is the merge gate (CONTRIBUTING.md).
#
#   make tools      build the pinned tools into .bin/ (tools/<name>/go.mod)
#   make generate   regenerate everything generated (proto, sqlc, manifests, OpenAPI server and TS types) and tidy
#   make check      everything below, in five parallel lanes after a serial prelude; fails on the first error
#                   (CHECK_JOBS=1 runs the lanes one after another; FORCE=1 also runs the stamped prelude steps)
#   make check-part PART=lint  one part of check, as a CI job runs it (.github/workflows/check.yml)
#   make check-changed  the checks for what the branch changes against main (BASE=<ref>), to iterate with; PLAN=1
#                   prints them (scripts/check-changed.sh)
#   make test-timing  the tests that need a build without -race: the CPU time of screening, and a damaged memory of the
#                   browser host (part of check)
#   make notices    the third-party notices of a release, into .bin (part of check: fails when a dependency has no licence)
#   make check-names    fail on a private name in a tracked file; the list is outside the repository, in the file
#                   KELSO_BANNED_NAMES_FILE names (part of check: skipped with a notice without a list)
#   make check-secrets  gitleaks over the full history and the working tree (part of check)
#   make webadmin   build the web admin and copy it into the gateway, which embeds it (before building a release)
#   make build      the three binaries for this machine, with the web admin, into dist/bin (try kelso from source)
#   make local-release  everything an installation on this machine from source needs, in dist/release: no registry, no
#                   other build step before it
#   make dist       a local, unsigned release in dist/release that deploy/install.sh installs (scripts/dist.sh)
#   make e2e-real   the web admin's Playwright suite against a real `kelso-gateway serve` (part of check)
#   make mcp-conformance  the official MCP conformance suite against /mcp and `kelso mcp`, offline (part of check)
#   make sdk-ts-dev the TypeScript SDK's app pieces against the dev stack (conformance/cmd/kelso-dev; part of check)
#   make e2e-install  make dist installed for real, as root, on Ubuntu LTS and Debian stable containers with systemd
#                   (docker; DISTROS=ubuntu or debian for one; not part of check, see deploy/e2e-install/README.md)
#   make pg-up      start the throwaway test Postgres (docker or rootless podman); prints its DSN
#   make pg-down    remove it
#   make pg-clean   remove it and the test Postgres containers of checkouts that no longer exist (ALL=1: every one)
#
# Database tests read KELSO_TEST_PG. When it isn't set, `make test` and `make check` start this checkout's test
# Postgres and remove it when they exit, pass or fail; a container started with `make pg-up` is left running. One
# server serves every package and lane of a run: each test gets a database or a schema of its own
# (conformance/testkit.NewDB and NewMigratedDB).

SHELL := /usr/bin/env bash
.SHELLFLAGS := -euo pipefail -c
# Without these flags a recipe line goes on after a failed command, and a failed test would pass. The make 3.81 of
# macOS ignores .SHELLFLAGS. A make that lists the oneshell feature knows them; 3.82 does too, but doesn't list it.
ifeq ($(filter oneshell,$(.FEATURES)),)
$(error GNU make 4.0 or newer is needed, and this is $(MAKE_VERSION). On macOS: brew install make, then put $$(brew --prefix make)/libexec/gnubin first in PATH)
endif
.DEFAULT_GOAL := check

ROOT    := $(abspath .)
BIN     := $(ROOT)/.bin
MODULES := api pkg broker browser gateway screen connectors cli sdk/go conformance
TOOLS   := lint vuln sqlc buf protoc oapi actionlint

# Starts the test Postgres for the rest of a recipe line when KELSO_TEST_PG is unset (and removes it when the line's
# shell exits, unless it was already running), and exports its DSN. Sub-makes inherit the variable, so they share it.
WITH_PG = if [ -z "$${KELSO_TEST_PG:-}" ]; then \
	  if ! scripts/pg.sh running; then trap '$(CURDIR)/scripts/pg.sh down' EXIT; trap 'exit 130' INT TERM; fi; \
	  KELSO_TEST_PG=$$(scripts/pg.sh up); export KELSO_TEST_PG; \
	fi

# The go.mod toolchain lines select Go 1.27.5 (auto-downloaded by any go >= 1.21). -race needs cgo.
export CGO_ENABLED ?= 1
# Without -trimpath the directory of a package is part of its key in the Go build cache, so each worktree compiles
# everything again. It comes first, so that the caller's own flags are kept and win. scripts/vet.sh: what it does to vet.
export GOFLAGS := $(strip -trimpath $(filter-out -trimpath,$(shell go env GOFLAGS)))
# Put the selected toolchain first on PATH, so tools that run `go` themselves (govulncheck, golangci-lint) see the
# same version as the build, not an older system go.
GOROOT_SELECTED := $(shell go env GOROOT)
export PATH := $(GOROOT_SELECTED)/bin:$(PATH)

.PHONY: browser-sign-in browser-container browser-worker browser-image tools generate gen-proto gen-sqlc gen-manifests gen-openapi gen-sdk gen-ts gen-writeonly gen-webadmin gen-connect tidy \
        check check-part check-prelude check-lane-leaks check-lane-go check-lane-test check-lane-web check-lane-stack \
        fmt vet lint test test-packages test-hooks test-timing vuln brokerdeps buf-lint gencheck gencheck-always nobinaries notenant ci-guard docker-seccomp check-names check-secrets web web-static web-e2e web-install webadmin webadmin-always \
        e2e-real sdk-ts-dev check-changed links \
        pg-up pg-down pg-clean clean build dist local-release mcp-conformance release-dry verify-release e2e-install \
        actionlint notices release-tool e2e-latency milestone-gate release-gate

# ---------------------------------------------------------------------------------------------------------------
# Tools
# ---------------------------------------------------------------------------------------------------------------

TOOL_STAMP := $(BIN)/.stamp
$(TOOL_STAMP): $(foreach t,$(TOOLS),tools/$(t)/go.mod tools/$(t)/go.sum)
	@mkdir -p $(BIN)
	@for t in $(TOOLS); do (cd tools/$$t && GOWORK=off GOFLAGS= go build -trimpath -o $(BIN)/ tool); done
	@touch $@

# shellcheck is a Haskell binary: fetched from its release, checked against the SHA-256 pinned in the script.
$(BIN)/shellcheck: tools/shellcheck/fetch.sh
	@tools/shellcheck/fetch.sh $(BIN)
	@touch $@

# gitleaks too (make check-secrets).
$(BIN)/gitleaks: tools/gitleaks/fetch.sh
	@tools/gitleaks/fetch.sh $(BIN)
	@touch $@

tools: $(TOOL_STAMP) $(BIN)/shellcheck $(BIN)/gitleaks

# ---------------------------------------------------------------------------------------------------------------
# Generate
# ---------------------------------------------------------------------------------------------------------------

generate: gen-proto gen-sqlc gen-manifests gen-openapi gen-sdk gen-ts gen-writeonly gen-webadmin gen-connect tidy

gen-proto: tools
	cd api && $(BIN)/buf generate

gen-sqlc: tools
	cd gateway/internal/store && $(BIN)/sqlc generate -f sqlc.yaml

gen-manifests:
	cd api && go run ./internal/cmd/manifestgen manifests

gen-openapi: tools
	cd gateway/internal/httpapi && $(BIN)/oapi-codegen -config oapi-codegen.yaml ../../../api/openapi/kelso.v1.yaml
	cd api && go run ./internal/cmd/splitgen ../gateway/internal/httpapi/gen/api.gen.go

# The Go SDK client and the CLI's fake gateway (server interfaces) from the same OpenAPI document.
gen-sdk: tools
	cd sdk/go/api && $(BIN)/oapi-codegen -config oapi-codegen.models.yaml ../../../api/openapi/kelso.v1.yaml && \
		$(BIN)/oapi-codegen -config oapi-codegen.client.yaml ../../../api/openapi/kelso.v1.yaml
	cd api && go run ./internal/cmd/splitgen ../sdk/go/api/client.gen.go
	cd cli/internal/fakegw/gen && $(BIN)/oapi-codegen -config oapi-codegen.yaml ../../../../api/openapi/kelso.v1.yaml
	cd api && go run ./internal/cmd/splitgen ../cli/internal/fakegw/gen/api.gen.go

gen-ts: web-install
	cd web && pnpm --filter @kelso/sdk-ts gen

# The SDKs carry no copy of the OpenAPI document: a step-up binds its writeOnly properties by digest, so they get each route's paths.
gen-writeonly:
	cd api && go run ./internal/cmd/writeonlygen ../sdk/go/writeonly_gen.go ../web/packages/sdk-ts/src/gen/writeonly.ts

# The gateway sends the web admin's security headers; their one source is the admin's own file.
gen-webadmin:
	cp web/apps/admin/security-headers.json gateway/internal/webadmin/security-headers.json

# The connect page's script, which seals a pasted token in the customer's browser. The gateway embeds it.
gen-connect: web-install
	cd web && pnpm --filter @kelso/admin gen:connect

tidy:
	@for m in $(MODULES); do (cd $$m && go mod tidy); done
	@for t in $(TOOLS); do (cd tools/$$t && GOWORK=off GOFLAGS= go mod tidy); done

# ---------------------------------------------------------------------------------------------------------------
# Check
# ---------------------------------------------------------------------------------------------------------------

# The steps are those of the lanes below, every one of them. The prelude checks the Markdown links (links), then
# writes the tree (gencheck regenerates every generated file and tidies the modules; webadmin rebuilds the admin the
# gateway embeds), so it runs alone before anything reads the tree. gencheck and webadmin are skipped when their
# inputs are unchanged since they last passed in this checkout (scripts/stamp.sh: a hash of the inputs' content);
# FORCE=1 runs them anyway, and so does CI. Then five lanes run in parallel, the steps of each in order: the leak
# checks (check-names, check-secrets), which are short and depend on no other step's result, the Go
# analysis (CPU), the tests, the web checks with the admin's mock Playwright suite, and the end-to-end stacks
# (e2e-real, sdk-ts-dev, mcp-conformance). Every line a lane prints is shown as it comes, prefixed with the lane's
# name ([leaks], [go], [test], [web], [stack]); a failing step stops its lane and fails check once the other lanes are done.
# All share one Postgres. At the end, pass or fail, check prints how long each step took (scripts/checktimes.sh).
CHECK_JOBS ?= 5
check:
	@$(WITH_PG); \
	start=$$(date +%s%3N); mkdir -p $(BIN); export CHECK_TIMES=$(BIN)/check-times.$$$$; : >"$$CHECK_TIMES"; rc=0; \
	{ $(MAKE) --no-print-directory check-prelude && \
	  $(MAKE) --no-print-directory -j$(CHECK_JOBS) check-lane-leaks check-lane-go check-lane-test check-lane-web check-lane-stack; } || rc=$$?; \
	scripts/checktimes.sh report "$$CHECK_TIMES" "$$start"; rm -f "$$CHECK_TIMES"; \
	if [ "$$rc" -ne 0 ]; then echo "make check: FAILED"; exit "$$rc"; fi; \
	echo "make check: OK"

# The steps of the prelude and the lanes that CI runs as jobs of their own, on a machine each, with make check-part.
# scripts/ci-guard.mjs fails when a PART_ list has no job, so a step added here runs in CI too.
PART_prelude  := links tools web-install gencheck webadmin
PART_lint     := ci-guard docker-seccomp notenant fmt vet buf-lint lint actionlint
PART_analysis := nobinaries brokerdeps vuln notices release-tool
PART_stack    := e2e-real sdk-ts-dev mcp-conformance
PART ?=
check-part:
	@$(if $(PART_$(PART)),,echo "usage: make check-part PART=<$(patsubst PART_%,%,$(filter PART_%,$(.VARIABLES)))>"; exit 2;) \
	start=$$(date +%s%3N); mkdir -p $(BIN); export CHECK_TIMES=$(BIN)/check-times.$$$$; : >"$$CHECK_TIMES"; rc=0; \
	( $(call STEPS,$(PART),$(PART_$(PART))) ) || rc=$$?; \
	scripts/checktimes.sh report "$$CHECK_TIMES" "$$start"; rm -f "$$CHECK_TIMES"; exit "$$rc"

# Runs the steps $(2) in order as sub-makes (with the extra arguments $(3)), each timed for check's table under the
# lane name $(1); the first failing step stops the loop.
STEPS = for s in $(2); do $(ROOT)/scripts/checktimes.sh run $(1) $$s $(MAKE) --no-print-directory $(3) $$s || exit; done

check-prelude:
	@$(call STEPS,prelude,$(PART_prelude))

# Relative links in Markdown and their #anchors, and invisible characters (scripts/linkcheck.mjs, after its tests).
# First in the prelude: it takes about a second and needs nothing installed but node.
links:
	@node --test --test-reporter=dot scripts/linkcheck.test.mjs
	@node scripts/linkcheck.mjs

# Private names and secrets. A lane of their own, so that no other failure keeps them from running, and theirs stops
# nothing else.
check-lane-leaks:
	@{ $(call STEPS,leaks,check-names check-secrets); } $(call LANE,leaks)

# The Go analysis lane yields the CPU (nice): it has no clock to beat. The tests and the web lane don't: end-to-end
# tests in both bound delivery, gaps and page actions in wall time. A niced web lane got next to no CPU while the
# tests compiled, and the admin's Playwright tests timed out there (CHECK_E2E_WORKERS bounds what its browsers take).
CHECK_NICE ?= 10
# Prefixes each line of a lane's output with the lane's name as the line comes (the shell's pipefail keeps the lane's
# exit status). A bash loop, not awk: mawk, the awk of Debian and Ubuntu without gawk, reads its input in blocks, so
# a lane would print only when it ends and lose what it held when interrupted. The last line counts without a
# newline. A lane's steps run one after another, each in a sub-make of its own.
LANE = 2>&1 | while IFS= read -r l || [ -n "$$l" ]; do printf '[%s] %s\n' '$(1)' "$$l"; done

check-lane-go:
	@nice -n $(CHECK_NICE) bash -c '$(call STEPS,go,$(PART_lint) $(PART_analysis))' $(call LANE,go)

check-lane-test:
	@{ $(call STEPS,test,test test-timing); } $(call LANE,test)

# The admin's mock Playwright suite runs with CHECK_E2E_WORKERS browsers, not half the cores: next to the tests, six
# browsers sharing what CPU is left took the phone tests past their 30 s timeout (web/apps/admin/playwright.config.ts).
# Its time budgets are hang detectors sized for an idle machine; CHECK_E2E_SLOW multiplies them, since check
# oversubscribes the CPU on purpose (KELSO_E2E_SLOW).
CHECK_E2E_WORKERS ?= 3
CHECK_E2E_SLOW ?= 3
check-lane-web:
	@KELSO_E2E_WORKERS=$${KELSO_E2E_WORKERS:-$(CHECK_E2E_WORKERS)} KELSO_E2E_SLOW=$${KELSO_E2E_SLOW:-$(CHECK_E2E_SLOW)} bash -c '$(call STEPS,web,web)' $(call LANE,web)

# Its own lane, not after the web checks, which made the web lane the longest by minutes. webadmin ran in the
# prelude: e2e-real uses that build (WEBADMIN_BUILT), so the gateway the test lane compiles embeds the same files
# throughout.
check-lane-stack:
	@bash -c '$(call STEPS,stack,$(PART_stack),WEBADMIN_BUILT=1)' $(call LANE,stack)

# The checks for what the branch changes against BASE (default main), for iterating; make check is the gate. See
# scripts/check-changed.sh for which change runs what. PLAN=1 prints the plan without running it.
check-changed: tools
	@if [ -n "$(PLAN)" ]; then scripts/check-changed.sh; else $(WITH_PG); scripts/check-changed.sh; fi

fmt:
	@out=$$(gofmt -l $(MODULES) | grep -v '/gen/' || true); \
	if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	@for m in $(MODULES); do (cd $$m && go mod tidy -diff >/dev/null) || { echo "go mod tidy needed in $$m"; exit 1; }; done

# "tenant" only where scripts/no-tenant.allow keeps it (docs/design/29: the name is workspace).
notenant:
	@scripts/no-tenant.sh

# No build output in the tree: a tracked file over 2 MiB, or an executable that is a compiled binary, fails. So does a
# tracked file that .gitignore ignores.
nobinaries:
	@node --test --test-reporter=dot scripts/nobinaries.test.mjs
	@node scripts/nobinaries.mjs

# The CI jobs leave nothing of check out: every Go package is in exactly one test shard (scripts/test-shards.txt), and
# the workflow runs every shard and step and waits for every job.
ci-guard:
	@node --test --test-reporter=dot scripts/ci-guard.test.mjs scripts/makefile.test.mjs \
		scripts/check-changed.test.mjs scripts/vet.test.mjs scripts/pull-image.test.mjs
	@node scripts/ci-guard.mjs

# The copy of Docker's default seccomp profile is the pinned one.
docker-seccomp:
	@scripts/docker-seccomp.sh

# Private names in tracked files, also inside encoded and compressed data (scripts/check-names.mjs, after its tests).
# The list is private itself: KELSO_BANNED_NAMES_FILE names a file outside the repository. Without it the check is
# skipped with a notice, or fails with KELSO_REQUIRE_BANNED_NAMES=1. What it finds is
# printed as file:line and the entry's number only.
check-names:
	@node --test --test-reporter=dot scripts/check-names.test.mjs
	@node scripts/check-names.mjs

# Secrets in the full history of HEAD and in the working tree (scripts/check-secrets.sh, .gitleaks.toml).
# Needs only gitleaks, not the other tools, so that a CI job can run it alone.
check-secrets: $(BIN)/gitleaks
	@scripts/check-secrets.sh

vet:
	@for m in $(MODULES); do echo "vet $$m"; (cd $$m && $(ROOT)/scripts/vet.sh ./...); done
	@echo "vet conformance (kelso_e2e)"; cd conformance && $(ROOT)/scripts/vet.sh -tags kelso_e2e ./...
	@echo "vet broker (kelso_e2e)"; cd broker && $(ROOT)/scripts/vet.sh -tags kelso_e2e ./cmd/kelso-broker/
	@echo "vet gateway (kelso_e2e)"; cd gateway && $(ROOT)/scripts/vet.sh -tags kelso_e2e ./cmd/kelso-gateway/

# --allow-parallel-runners: golangci-lint otherwise takes a machine-wide lock, so make check in parallel worktrees fails.
lint: tools
	@for m in $(MODULES); do echo "lint $$m"; (cd $$m && $(BIN)/golangci-lint run --allow-parallel-runners --config $(ROOT)/.golangci.yml ./...); done
	@echo "lint conformance (kelso_e2e)"; cd conformance && $(BIN)/golangci-lint run --allow-parallel-runners --build-tags kelso_e2e --config $(ROOT)/.golangci.yml ./...
	@echo "lint broker (kelso_e2e)"; cd broker && $(BIN)/golangci-lint run --allow-parallel-runners --build-tags kelso_e2e --config $(ROOT)/.golangci.yml ./cmd/kelso-broker/
	@echo "lint gateway (kelso_e2e)"; cd gateway && $(BIN)/golangci-lint run --allow-parallel-runners --build-tags kelso_e2e --config $(ROOT)/.golangci.yml ./cmd/kelso-gateway/

buf-lint: tools
	cd api && $(BIN)/buf lint && $(BIN)/buf format --diff --exit-code

brokerdeps:
	scripts/brokerdeps.sh

# Every module's packages in one go test, which schedules them all at once (-p, GOMAXPROCS packages), conformance's
# first: its end-to-end packages are the longest, so they start before the short ones fill the slots.
TEST_PKGS := ./conformance/... $(foreach m,$(filter-out conformance,$(MODULES)),./$(m)/...)
test:
	@$(WITH_PG); $(MAKE) --no-print-directory test-packages; $(MAKE) --no-print-directory test-hooks

# SHARD=<name> tests one shard of scripts/test-shards.txt, as a CI job does. The end-to-end packages build their race
# binaries in TestMain, inside go test's -timeout; on a machine with few cores and no build cache that alone takes
# minutes, so their shards first run no test, which fills the cache. The shard with screen ends with test-timing, when
# nothing else takes the CPU it measures.
SHARD ?=
test-packages:
	@$(WITH_PG); pkgs="$(TEST_PKGS)"; \
	if [ -n "$(SHARD)" ]; then pkgs=$$(node scripts/ci-guard.mjs packages "$(SHARD)" | tr '\n' ' '); fi; \
	case "$(SHARD)" in e2e-*) echo "build the binaries of $(SHARD)"; go test -race -run '^$$' $$pkgs ;; esac; \
	echo "test $(or $(SHARD),$(MODULES))"; go test -race -count=1 -timeout 20m $$pkgs; \
	case "$(SHARD)" in rest) $(MAKE) --no-print-directory test-timing ;; esac

# The image of a browser session, for this machine (browser/image).
browser-image:
	scripts/browser-image.sh

# Not part of check: real containers with a real browser (Docker 28 or later, about 4 GB of memory).
browser-container:
	scripts/docker-seccomp.sh fetch
	cd browser && $(ROOT)/scripts/vet.sh -tags kelso_container ./internal/containers && go test -tags kelso_container -count=1 -timeout 20m -v ./internal/containers

# Not part of check: kelso-browserd in its own container with a real browser (Docker 28 or later, about 2 GB of memory).
browser-worker:
	cd browser && $(ROOT)/scripts/vet.sh -tags kelso_container ./cmd/kelso-browserd && go test -tags kelso_container -count=1 -timeout 20m -v ./cmd/kelso-browserd

# Opt-in person sign-in, save and agent reuse with Chromium and Neko, on the isolated local test page.
browser-sign-in:
	scripts/docker-seccomp.sh fetch
	@$(WITH_PG); \
	cd gateway && $(ROOT)/scripts/vet.sh -tags kelso_container ./internal/browsers && go test -tags kelso_container -count=1 -timeout 20m -v -run '^TestPersonSignInWithChromiumAndNeko$$' ./internal/browsers

# The tests of the hooks that only the kelso_e2e builds of the broker and the gateway have.
test-hooks:
	@$(WITH_PG); \
	echo "test broker (kelso_e2e)"; (cd broker && go test -race -count=1 -tags kelso_e2e -run '^TestE2E' ./cmd/kelso-broker/); \
	echo "test gateway (kelso_e2e)"; cd gateway && go test -race -count=1 -tags kelso_e2e -run '^TestE2E' ./cmd/kelso-gateway/

# The tests of the screening's CPU time (screen/*/linear_test.go), which -race would make ten times as long. They are
# built only without it, so `make test` doesn't have them. The whole module runs: no list of names to forget one in.
# And the browser host's memory on a damaged file (browser/internal/memory/damage_linux_test.go), where -race ends the test.
test-timing:
	@echo "test screen, browser/internal/memory (without -race)"; go test -count=1 -timeout 5m ./screen/... ./browser/internal/memory

vuln: tools
	@for m in $(MODULES); do echo "govulncheck $$m"; (cd $$m && $(BIN)/govulncheck ./...); done

# Generated files must be up to date: regenerating changes nothing in the working tree. Skipped when the generators'
# inputs and outputs are unchanged since it last passed here (scripts/stamp.sh; FORCE=1 or CI runs it anyway).
gencheck:
	@scripts/stamp.sh gencheck $(MAKE) --no-print-directory gencheck-always

gencheck-always:
	@before=$$(git status --porcelain --untracked-files=all | sort; git diff | sha256sum); \
	$(MAKE) --no-print-directory generate >/dev/null; \
	after=$$(git status --porcelain --untracked-files=all | sort; git diff | sha256sum); \
	if [ "$$before" != "$$after" ]; then echo "make generate changed files; commit the regenerated output:"; git status --short; exit 1; fi

# pnpm always runs from inside the package directory, never with -C from the root: corepack picks the pnpm version from
# the nearest package.json above the working directory, and the root has none, so `pnpm -C web` from here runs
# corepack's default pnpm, which refuses the version web/package.json pins.
#
# pnpm install once per change of the lockfile or a manifest (a stamp in node_modules, which pnpm leaves alone), so
# the targets that need it don't install again.
WEB_INSTALL_STAMP := web/node_modules/.kelso-install
web-install: $(WEB_INSTALL_STAMP)
$(WEB_INSTALL_STAMP): web/pnpm-lock.yaml web/pnpm-workspace.yaml web/package.json $(wildcard web/apps/*/package.json web/packages/*/package.json)
	cd web && pnpm install --frozen-lockfile --prefer-offline >/dev/null
	@touch $@

web: web-install
	cd web && pnpm check

# The two halves of make web, for CI: everything but the admin's Playwright suite, and that suite on a build of its
# own (WEB_SHARD=1/2 runs one of two shards).
web-static: web-install
	cd web && pnpm -r --workspace-concurrency=1 --filter '!@kelso/admin' check && pnpm --filter @kelso/admin check:static

WEB_SHARD ?=
web-e2e: web-install
	cd web/apps/admin && pnpm build >/dev/null && pnpm e2e:install && pnpm e2e $(if $(WEB_SHARD),--shard=$(WEB_SHARD))

# The admin's production build, copied where the gateway embeds it (gateway/internal/webadmin/static). The directory
# keeps its committed README.md; everything else in it is the build and is ignored by git.
# Skipped when the admin's sources and the files in static are unchanged since the last build here (scripts/stamp.sh;
# FORCE=1 or CI builds anyway).
webadmin: web-install
	@scripts/stamp.sh webadmin $(MAKE) --no-print-directory webadmin-always

webadmin-always: web-install
	cd web/apps/admin && pnpm build >/dev/null
	find gateway/internal/webadmin/static -mindepth 1 -maxdepth 1 ! -name README.md -exec rm -rf {} +
	cp -R web/apps/admin/dist/. gateway/internal/webadmin/static/

# The latency probe (conformance/e2e/apps TestLatency): every event type against its caps after an
# idle hour on the fake clock, about 6 minutes under -race, and the second of wall time over a working stream or
# long-poll (TestPushLatency). Not part of check: run it on a quiet host. With KELSO_E2E_GATE=1 it also fails
# while a known defect still skips a test (TestOpenDefects, conformance/e2e/apps/latency_gate_test.go).
e2e-latency:
	@$(WITH_PG); \
	cd conformance && KELSO_E2E_GATE=1 KELSO_E2E_LATENCY=1 go test -race -count=1 -timeout 30m \
	  -run '^(TestLatency|TestPushLatency|TestOpenDefects)$$' -v ./e2e/apps/

# The gate a milestone is tagged on: every app flow, the latency
# probe, and no known defect left in the registry, so a tag can't go green on skips. Run it after make check.
milestone-gate:
	@$(WITH_PG); \
	cd conformance && KELSO_E2E_GATE=1 KELSO_E2E_LATENCY=1 go test -race -count=1 -timeout 40m ./e2e/apps/

# The admin's production build against a real gateway, a fresh database, and the real broker and CLI binaries
# (gateway/cmd/kelso-gateway TestWebAdminAgainstRealGateway runs web/apps/admin/e2e-real).
e2e-real: web-install
	@$(WITH_PG); \
	$(if $(WEBADMIN_BUILT),,$(MAKE) --no-print-directory webadmin;) \
	(cd web/apps/admin && pnpm e2e:install >/dev/null); \
	cd gateway && KELSO_WEB_E2E=1 go test -count=1 -timeout 15m -run '^TestWebAdminAgainstRealGateway$$' ./cmd/kelso-gateway/

# The TypeScript SDK's app pieces (web/packages/sdk-ts/src/app) against the dev stack: conformance/cmd/kelso-dev's
# TestSDKTSAgainstDevStack starts the gateway, a broker and the fakes, registers a test app and runs
# web/packages/sdk-ts/test/app/devstack.test.ts against them. And its sample of a product with managed workspaces
# against the fake gateway: conformance/cmd/kelso-fake-managed's TestSampleProduct.
sdk-ts-dev: web-install
	@$(WITH_PG); \
	cd conformance && go test -tags kelso_e2e -count=1 -timeout 20m ./cmd/kelso-dev/ ./cmd/kelso-fake-managed/

# ---------------------------------------------------------------------------------------------------------------
# Build from source (no release is published yet)
# ---------------------------------------------------------------------------------------------------------------

# VERSION names the build; a release (make release-dry, the release workflow) takes it from the v* tag instead. A local build is
# v0.0.0-dev.<commit time, UTC>.g<commit>[.dirty]: the commit time makes builds of later commits newer for the
# installer's upgrade check (SemVer pre-release order), and .dirty marks a tree with uncommitted changes.
VERSION ?= $(shell v=v0.0.0-dev.$$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S 2>/dev/null || echo 0).g$$(git rev-parse --short=12 HEAD 2>/dev/null || echo unknown); \
	if [ -n "$$(git status --porcelain 2>/dev/null)" ]; then v=$$v.dirty; fi; echo $$v)

# kelso-gateway, kelso-broker and kelso for this machine, static, the gateway with the web admin embedded.
build: webadmin
	@mkdir -p dist/bin
	cd gateway && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION)" -o $(ROOT)/dist/bin/ ./cmd/kelso-gateway
	cd broker && CGO_ENABLED=0 go build -trimpath -ldflags "-X main.version=$(VERSION) -X main.commit=$$(git rev-parse HEAD 2>/dev/null || echo unknown)" -o $(ROOT)/dist/bin/ ./cmd/kelso-broker
	cd cli && CGO_ENABLED=0 go build -trimpath -ldflags "-X viakelso.com/kelso/cli/internal/app.Version=$(VERSION)" -o $(ROOT)/dist/bin/ ./cmd/kelso
	@echo "built $(VERSION) into dist/bin"

# A local release: binaries per platform, the compose files, SHA256SUMS and the manifest install.sh reads. Unsigned
# (install with --insecure-skip-verify); KELSO_DIST_REGISTRY=<your registry> also pushes images for --mode compose.
dist: webadmin
	scripts/dist.sh dist/release $(VERSION)

# What an installation on this machine needs and nothing else: this machine's binaries, the CLI among them, and, when
# Docker runs here, the two images for --mode compose, which stay in this Docker.
local-release: webadmin
	@arch=$$(go env GOARCH); host=$$(go env GOOS)/$$arch; platforms="linux/$$arch"; images=local; \
	if [ "$$host" != "$$platforms" ]; then platforms="$$platforms $$host"; fi; \
	if ! docker info >/dev/null 2>&1; then \
	  images=; echo "Docker doesn't answer here, so this release has no images: only --mode binary can install it."; \
	fi; \
	KELSO_DIST_REGISTRY= KELSO_DIST_IMAGES=$$images KELSO_DIST_PLATFORMS="$$platforms" scripts/dist.sh dist/release $(VERSION)

# The official MCP conformance suite (pinned with its lockfile in tools/mcp-conformance) against the gateway's /mcp
# and `kelso mcp`, at both revisions kelso serves, offline, with conformance/mcp/expected-failures.json as the
# baseline (conformance/e2e TestMCPConformance; about a minute and a half). conformance/mcp's tests run again first with
# the suite installed, so the baseline is checked against the pinned requirement sets (they skip in `make test` on a
# clean checkout, which runs before this). MCP_CONFORMANCE_OUT=<dir> keeps results.
mcp-conformance:
	cd tools/mcp-conformance && pnpm install --frozen-lockfile --prefer-offline --ignore-scripts >/dev/null
	cd conformance && KELSO_MCP_CONFORMANCE=1 go test -count=1 ./mcp/
	@$(WITH_PG); \
	cd conformance && KELSO_MCP_CONFORMANCE=1 KELSO_MCP_CONFORMANCE_OUT="$(if $(MCP_CONFORMANCE_OUT),$(abspath $(MCP_CONFORMANCE_OUT)))" \
	  go test -count=1 -timeout 15m -run '^TestMCPConformance$$' ./e2e/

# The reproducible release (scripts/release/build.sh): HEAD's commit built twice, from
# two copies in different directories, as a different user name, umask, time zone and locale, and every digest
# compared; the first build is kept in dist/releases/<version> with its manifest, SBOMs and provenance, then
# scripts/release/sign-dry.sh signs it with the local Sigstore stand-in and a throwaway maintainer key and verifies it
# as kelso verify and the installer do (scripts/release/signing.md). VERSION=… names the build; by default the
# v* tag on HEAD, else a dev version. Nothing is published. Needs the toolchain pinned in scripts/release/build.env.
release-dry:
	$(if $(filter command line environment,$(origin VERSION)),KELSO_RELEASE_VERSION=$(VERSION)) scripts/release/build-dry.sh

# The gate of an internal milestone tag: make check, then every milestone
# flow with no known defect left (milestone-gate), then the reproducible build, signed and verified (release-dry), in
# that order. Tag only after it passes; release-dry and scripts/release don't run the first two
# themselves.
release-gate:
	$(MAKE) check FORCE=1
	$(MAKE) milestone-gate
	$(MAKE) release-dry

# Rebuilds release VERSION from its tag and compares every digest with the release in RELEASE (default
# dist/releases/VERSION): every digest equal, or each difference, and then it fails. The signatures are checked by
# kelso verify (scripts/release/signing.md).
RELEASE ?=
verify-release:
	@[ "$(origin VERSION)" = "command line" ] || [ "$(origin VERSION)" = "environment" ] || { echo "usage: make verify-release VERSION=vX.Y.Z [RELEASE=dir]"; exit 2; }
	scripts/release/build-verify.sh $(VERSION) $(RELEASE)

# The workflows (.github/workflows) linted with the pinned actionlint, whose run: blocks go through the pinned
# shellcheck. Its pyflakes pass is off (no Python in the workflows), so nothing else installed changes the result.
actionlint: tools
	$(BIN)/actionlint -shellcheck=$(BIN)/shellcheck -pyflakes= .github/workflows/*.yml

# The third-party notices a release carries (scripts/notices.sh), for the platforms scripts/release/build.sh builds, so
# that a dependency without a licence file fails here and not in the release build.
notices: web-install
	@mkdir -p $(BIN)
	scripts/notices.sh $(BIN)/THIRD_PARTY_NOTICES.txt linux/amd64 linux/arm64 darwin/amd64 darwin/arm64 windows/amd64

# The release packer (scripts/release/buildtool) is its own module outside go.work, so that the build tool never
# shares a dependency graph with what it builds; this is fmt, vet, lint, test and vuln for it, and shellcheck for the
# release scripts, the installer a release ships (deploy/install.sh, POSIX sh) and the other scripts/*.sh.
release-tool: tools
	$(BIN)/shellcheck -x -P SCRIPTDIR scripts/*.sh scripts/release/*.sh tools/shellcheck/fetch.sh tools/gitleaks/fetch.sh deploy/install.sh
	@out=$$(gofmt -l scripts/release/buildtool); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi
	cd scripts/release/buildtool && export GOWORK=off GOFLAGS=; go mod tidy -diff >/dev/null && go vet ./... && \
	  $(BIN)/golangci-lint run --allow-parallel-runners --config $(ROOT)/.golangci.yml ./... && \
	  go test -race -count=1 ./... && $(BIN)/govulncheck ./...

# make dist's release installed with deploy/install.sh as root on fresh distribution hosts (containers with systemd
# as PID 1), then the first run, every hinted host command, a reboot, an upgrade and a refused downgrade
# (deploy/e2e-install/README.md). Needs docker; CI runs it when the installer or the host commands change, and nightly.
DISTROS ?=
e2e-install:
	scripts/e2e-install.sh $(DISTROS)

# ---------------------------------------------------------------------------------------------------------------
# Test Postgres
# ---------------------------------------------------------------------------------------------------------------

pg-up:
	@scripts/pg.sh up

pg-down:
	@scripts/pg.sh down

pg-clean:
	@scripts/pg.sh clean $(if $(ALL),all)

clean:
	rm -rf $(BIN) dist
