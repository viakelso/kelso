package mcp

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Leg is a way the suite reaches kelso's MCP surface.
type Leg string

// The legs.
const (
	// LegHTTP is the gateway's /mcp through the authenticating Relay.
	LegHTTP Leg = "http"
	// LegStdio is `kelso mcp` through the Bridge.
	LegStdio Leg = "stdio"
)

// Legs lists every leg.
var Legs = []Leg{LegHTTP, LegStdio}

// Revisions are the MCP revisions kelso serves: the pinned one and the previous one it answers statelessly
// (gateway/internal/mcpserver Revision and legacyRevision). Each has the suite's frozen requirement set.
var Revisions = []string{"2026-07-28", "2025-11-25"}

// KnownLeg reports whether l is a leg.
func KnownLeg(l Leg) bool { return slices.Contains(Legs, l) }

// KnownRevision reports whether rev is a revision kelso serves.
func KnownRevision(rev string) bool { return slices.Contains(Revisions, rev) }

// Kind is why a required scenario, or one check of it, may fail against kelso. Each says what is tested doesn't
// apply to kelso's MCP surface; something that applies is never an expected failure.
type Kind string

// The kinds.
const (
	// KindFixture: the scenario calls the suite's reference fixture by name (test_simple_text, test_simple_prompt,
	// test://… resources). kelso's tools are the visible ops of the principal's connections and its built-in kelso_
	// tools; it can't serve the fixture's tools without serving tools that aren't ops.
	KindFixture Kind = "fixture"
	// KindNotOffered: the scenario tests a capability kelso's surface doesn't offer by design (prompts, resources,
	// completion, logging, sampling, elicitation, roots from the server; 13 MCP surface). The gateway answers those
	// methods with method-not-found, as the protocol says for capabilities not declared.
	KindNotOffered Kind = "not-offered"
	// KindTransport: on the stdio leg only, the scenario tests HTTP transport behaviour (headers, status codes,
	// Origin, streams), which there is the test Bridge's and not kelso's; the HTTP leg runs it against the gateway.
	KindTransport Kind = "transport"
	// KindDesign: one check (never a whole scenario) that a documented design choice of kelso, which the revision
	// permits, makes fail or warn; the reason names the choice and why the revision allows it.
	KindDesign Kind = "design"
)

// Expectation is one expected failure: a scenario, or one check of it ("scenario:check-id"), that may fail on the
// given legs and revisions, with the reason it doesn't apply to kelso.
type Expectation struct {
	Scenario  string   `json:"scenario"`
	Legs      []Leg    `json:"legs"`
	Revisions []string `json:"revisions"`
	Kind      Kind     `json:"kind"`
	Reason    string   `json:"reason"`
}

// Core lists the scenarios that test what kelso's MCP surface is: the stateless protocol, the handshake of the
// previous revision, tool listing, caching hints and, on the HTTP leg, the transport and its DNS-rebinding
// protection. A core scenario is never an expected failure as a whole, except KindTransport on the stdio leg; one
// of its checks may be, with a kind and a reason, so that the others still count.
var Core = []string{
	"server-stateless", "server-initialize", "ping", "tools-list", "caching",
	"dns-rebinding-protection", "server-sse-multiple-streams",
}

//go:embed expected-failures.json
var expectedFailuresJSON []byte

// ExpectedFailures returns the checked-in expected failures, validated.
func ExpectedFailures() ([]Expectation, error) { return ParseExpectations(expectedFailuresJSON) }

// MaxExpectations bounds the file: there are fewer scenarios than this in any requirement set.
const MaxExpectations = 512

// scenarioName is a scenario id, optionally with ":check-id"; the suite's ids are lower-case words with '-', '_'
// and '/' (auth/…).
var scenarioName = regexp.MustCompile(`^[a-z0-9][a-z0-9_/-]{0,99}(:[a-zA-Z0-9][a-zA-Z0-9_.-]{0,99})?$`)

// ParseExpectations parses and validates an expected-failures document: a JSON array of Expectation, unknown fields
// refused. Every entry needs a scenario of the suite's shape, known legs and revisions, a kind and a reason;
// KindTransport is for the stdio leg alone and KindDesign for single checks alone; a Core scenario may be listed
// whole only as KindTransport; and no scenario may be listed twice for the same leg and revision, nor both whole
// and by check.
func ParseExpectations(b []byte) ([]Expectation, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var exps []Expectation
	if err := dec.Decode(&exps); err != nil {
		return nil, fmt.Errorf("expected failures: %w", err)
	}
	if dec.More() {
		return nil, errors.New("expected failures: trailing data")
	}
	if len(exps) > MaxExpectations {
		return nil, fmt.Errorf("expected failures: more than %d entries", MaxExpectations)
	}
	seen := map[string]bool{}
	for i, e := range exps {
		where := fmt.Sprintf("expected failures entry %d (%s)", i, strconv.Quote(e.Scenario))
		if !scenarioName.MatchString(e.Scenario) {
			return nil, fmt.Errorf("%s: not a scenario id", where)
		}
		if strings.TrimSpace(e.Reason) == "" || len(e.Reason) > 1000 {
			return nil, fmt.Errorf("%s: a reason of 1 to 1000 characters is required", where)
		}
		if len(e.Legs) == 0 || len(e.Revisions) == 0 {
			return nil, fmt.Errorf("%s: legs and revisions are required", where)
		}
		for _, l := range e.Legs {
			if !KnownLeg(l) {
				return nil, fmt.Errorf("%s: unknown leg %q", where, l)
			}
		}
		for _, r := range e.Revisions {
			if !KnownRevision(r) {
				return nil, fmt.Errorf("%s: unknown revision %q", where, r)
			}
		}
		scenario, check, _ := strings.Cut(e.Scenario, ":")
		switch e.Kind {
		case KindFixture, KindNotOffered:
		case KindTransport:
			if !slices.Equal(e.Legs, []Leg{LegStdio}) {
				return nil, fmt.Errorf("%s: kind transport applies to the stdio leg alone", where)
			}
		case KindDesign:
			if check == "" {
				return nil, fmt.Errorf("%s: kind design names one check (scenario:check-id), never a whole scenario", where)
			}
		default:
			return nil, fmt.Errorf("%s: kind %q is none of fixture, not-offered, transport, design", where, e.Kind)
		}
		if slices.Contains(Core, scenario) && check == "" && e.Kind != KindTransport {
			return nil, fmt.Errorf("%s: a core scenario can't be an expected failure as a whole; name the check", where)
		}
		for _, l := range e.Legs {
			for _, r := range e.Revisions {
				whole := string(l) + " " + r + " " + scenario
				key := whole + ":" + check
				if seen[key] || (check == "" && seen[whole+":*"]) || (check != "" && seen[whole+":"]) {
					return nil, fmt.Errorf("%s: listed twice, or both whole and by check, for %s %s", where, l, r)
				}
				seen[key] = true
				if check != "" {
					seen[whole+":*"] = true
				}
			}
		}
	}
	return exps, nil
}

// BaselineYAML renders the entries for one leg and revision in the suite's --expected-failures format. Scenario ids
// are validated to a safe alphabet by ParseExpectations; they are quoted anyway.
func BaselineYAML(exps []Expectation, leg Leg, rev string) []byte {
	var b bytes.Buffer
	b.WriteString("# Generated by conformance/mcp from expected-failures.json for leg " + string(leg) + ", revision " + rev + ".\n")
	var names []string
	for _, e := range exps {
		if slices.Contains(e.Legs, leg) && slices.Contains(e.Revisions, rev) {
			names = append(names, e.Scenario)
		}
	}
	if len(names) == 0 {
		b.WriteString("server: []\n")
		return b.Bytes()
	}
	b.WriteString("server:\n")
	for _, n := range names {
		b.WriteString("  - " + strconv.Quote(n) + "\n")
	}
	return b.Bytes()
}
