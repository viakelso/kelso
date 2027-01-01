package tokens_test

import (
	"slices"
	"testing"
	"time"

	"viakelso.com/kelso/api/problem"
	"viakelso.com/kelso/gateway/internal/audit"
	"viakelso.com/kelso/gateway/internal/core"
	"viakelso.com/kelso/gateway/internal/store"
	"viakelso.com/kelso/gateway/internal/store/storetest"
	"viakelso.com/kelso/gateway/internal/tokens"
	"viakelso.com/kelso/gateway/internal/tokens/tokenstest"
)

const dayS = int32(86400)

func (e *env) limiter() *tokens.AccessLimiter {
	return tokens.NewAccessLimiter(e.st, e.audit, e.clock.Now).Under(&limitRule{})
}

func (e *env) ask(want tokens.AccessLimits) tokens.LimitsState {
	e.t.Helper()
	s, err := e.limiter().Ask(e.ctx, e.wsp, want)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

func (e *env) apply(asked tokens.AccessLimits) tokens.LimitsState {
	e.t.Helper()
	s, err := e.limiter().Apply(e.ctx, e.wsp, asked)
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// A stricter limit of each kind ends nothing when a gateway starts with it, says how many accesses it would end, and ends them once
// the host applies it. What its person keeps ends only by a maximum.
func TestAStricterLimitWaitsForTheHost(t *testing.T) {
	std := tokens.DefaultAccessLimits
	for name, c := range map[string]struct {
		want     tokens.AccessLimits
		keptToo  bool // whether it ends also an access that its person keeps
		wantCode problem.Code
	}{
		"default":      {tokens.AccessLimits{IdleDefault: 2 * dayS}, false, problem.AuthorizationInactive},
		"maximum":      {tokens.AccessLimits{IdleDefault: std.IdleDefault, IdleMax: 2 * dayS}, true, problem.AuthorizationInactive},
		"greatest age": {tokens.AccessLimits{IdleDefault: std.IdleDefault, AgeMax: 2 * dayS}, true, problem.AuthorizationExpired},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			old, oldKey, p := e.device(allScope)
			kept, keptKey, kp := e.device(allScope)
			fresh, freshKey, _ := e.device(allScope)
			for _, f := range []core.FamilyID{p.Family, kp.Family} {
				e.usedBefore(f, 5*day, daySec)
				storetest.AgeFamily(t, e.db, string(f), 5*day)
			}
			storetest.KeepAccess(t, e.db, string(kp.Family))
			lives := func(when string, wantOld, wantKept problem.Code) {
				t.Helper()
				if _, err := e.verify(old.AccessToken, oldKey, "/v1"); code(err) != wantOld {
					t.Errorf("%s, not used: %v, want %q", when, err, wantOld)
				}
				if _, err := e.verify(kept.AccessToken, keptKey, "/v1"); code(err) != wantKept {
					t.Errorf("%s, kept by its person: %v, want %q", when, err, wantKept)
				}
				if _, err := e.verify(fresh.AccessToken, freshKey, "/v1"); err != nil {
					t.Errorf("%s, in use: %v", when, err)
				}
			}
			if s := e.ask(c.want); s.Holds != std || s.Asked != c.want || !s.Waits() {
				t.Errorf("a start: %+v", s)
			}
			ends := int64(1)
			keptCode := problem.Code("")
			if c.keptToo {
				ends, keptCode = 2, c.wantCode
			}
			if s, err := e.limiter().Show(e.ctx, e.wsp); err != nil || s.Holds != std || s.Ends != ends {
				t.Errorf("shown: %+v (%v), want %d to end", s, err, ends)
			}
			// Only looked at: a verify here would be a use.
			for _, f := range []core.FamilyID{p.Family, kp.Family} {
				if e.familyOf(f).RevokedAt != nil {
					t.Errorf("ended before the host applied it")
				}
			}
			if _, err := e.limiter().Apply(e.ctx, e.wsp, std); code(err) != problem.Conflict {
				t.Errorf("applying what isn't asked for any more: %v", err)
			}
			if s := e.apply(c.want); s.Ends != ends || s.Holds != c.want || s.Waits() {
				t.Errorf("applied: %+v, want %d ended", s, ends)
			}
			lives("after", c.wantCode, keptCode)
			if n := slices.IndexFunc(e.audit.Entries(), func(a core.AuditEntry) bool { return a.Event == audit.EventSettingsAccessLimitsChanged }); n < 0 {
				t.Error("not in the audit log")
			} else if f := e.audit.Entries()[n].Fields; f["ended"] != ends || f["from"] != std || f["to"] != c.want {
				t.Errorf("audit: %v", f)
			}
			if s := e.ask(std); s.Holds != std {
				t.Errorf("taken back: %+v", s)
			}
			lives("taken back", c.wantCode, keptCode)
		})
	}
}

// A slip that is taken back before the host applied it leaves no trace, a second gateway with the same settings asks for nothing new,
// and a workspace without any access takes stricter ones at once.
func TestWhoAsksForWhichLimits(t *testing.T) {
	e := setup(t)
	strict, std := tokens.AccessLimits{IdleDefault: 5 * dayS, AgeMax: 90 * dayS}, tokens.DefaultAccessLimits
	if s := e.ask(strict); s.Holds != strict || s.Waits() {
		t.Errorf("before the first access: %+v", s)
	}
	e.ask(std)
	e.device(allScope)
	for range 2 {
		if s := e.ask(strict); s.Holds != std || !s.Waits() {
			t.Errorf("after the first access: %+v", s)
		}
	}
	// One looser and one stricter at once: each goes its own way.
	mixed := tokens.AccessLimits{IdleDefault: 60 * dayS, IdleMax: 90 * dayS}
	if s := e.ask(mixed); s.Holds != (tokens.AccessLimits{IdleDefault: 60 * dayS}) || !s.Waits() {
		t.Errorf("one of each: %+v", s)
	}
	if s := e.ask(tokens.AccessLimits{IdleDefault: 60 * dayS}); s.Waits() {
		t.Errorf("taken back: %+v", s)
	}
}

// A looser limit brings no access back, also one that nobody has marked yet. What was exchanged from a living one and had ended
// alone works again.
func TestALooserLimitBringsNoAccessBack(t *testing.T) {
	e := setup(t)
	over, overKey, op := e.device(allScope)
	near, nearKey, np := e.device(allScope)
	other, err := e.resourceExchange(near.AccessToken, nearKey, near.AccessToken, issuer+"/mcp", "")
	if err != nil {
		t.Fatal(err)
	}
	storetest.PassTime(t, e.db, 32*day)
	e.usedBefore(np.Family, 20*day, daySec)
	if _, err := e.verify(other.AccessToken, nearKey, "/mcp"); code(err) != problem.Unauthenticated {
		t.Errorf("exchanged, and over alone: %v", err)
	}
	if s := e.ask(tokens.AccessLimits{IdleDefault: 90 * dayS}); s.Waits() || s.Ends != 0 {
		t.Errorf("a looser limit: %+v", s)
	}
	if _, err := e.verify(over.AccessToken, overKey, "/v1"); code(err) != problem.AuthorizationInactive {
		t.Errorf("over under the old limit: %v", err)
	}
	if e.familyOf(op.Family).RevokedAt == nil {
		t.Errorf("not marked")
	}
	if _, err := e.verify(near.AccessToken, nearKey, "/v1"); err != nil {
		t.Errorf("living under the old limit: %v", err)
	}
	if _, err := e.verify(other.AccessToken, nearKey, "/mcp"); err != nil {
		t.Errorf("exchanged from a living one: %v", err)
	}
}

// No change of a limit touches what was exchanged or lent under an access in use, though nobody renewed it for longer than the limit:
// neither the last of several exchanged tokens, which stands for those above it, nor a watch, which is use of the access.
func TestAChangeOfLimitsLeavesWhatALivingAccessGave(t *testing.T) {
	for name, want := range map[string]tokens.AccessLimits{
		"longer": {IdleDefault: 90 * dayS}, "never": {}, "a maximum": {IdleDefault: 30 * dayS, IdleMax: 365 * dayS},
	} {
		t.Run(name, func(t *testing.T) {
			e := setup(t)
			login, k, p := e.device(allScope)
			last, families := login, []core.FamilyID{}
			for i, resource := range []string{"/mcp", "/v1", "/mcp"} {
				next, err := e.resourceExchange(last.AccessToken, k, last.AccessToken, issuer+resource, "")
				if err != nil {
					t.Fatalf("exchange %d: %v", i, err)
				}
				q, err := e.verify(next.AccessToken, k, resource)
				if err != nil {
					t.Fatal(err)
				}
				last, families = next, append(families, q.Family)
			}
			agent, ak := e.agent(p, "helper")
			lent := e.mustExchange(login.AccessToken, agent, ak, exch{})
			families = append(families, e.mustVerify(lent.AccessToken, ak).Family)
			storetest.WatchSources(t, e.db, string(e.wsp), string(e.owner))
			for _, f := range families {
				storetest.AddWatch(t, e.db, string(e.wsp), string(e.owner), string(f), "src_a", false)
			}
			storetest.PassTime(t, e.db, 20*day)
			last = e.mustRefreshAt(k, last.RefreshToken)
			storetest.PassTime(t, e.db, 12*day)
			e.usedBefore(p.Family, day, daySec)

			s := e.ask(want)
			if s.Waits() {
				s = e.apply(want)
			}
			if s.Holds != want || s.Ends != 0 {
				t.Errorf("changed: %+v", s)
			}
			for i, f := range families {
				if e.familyOf(f).RevokedAt != nil {
					t.Errorf("family %d is marked as ended", i)
				}
			}
			if err := e.st.WithWorkspace(e.ctx, e.wsp, func(q *store.Queries) error {
				paused, err := q.WatchesOfRevokedFamilies(e.ctx, string(e.wsp))
				if len(paused) != 0 {
					t.Errorf("the next round pauses %d watches", len(paused))
				}
				return err
			}); err != nil {
				t.Fatal(err)
			}
			if _, err := e.verify(last.AccessToken, k, "/mcp"); err != nil {
				t.Errorf("the token in use, behind two that nobody renewed: %v", err)
			}
			e.mustRefreshAt(k, last.RefreshToken)
		})
	}
}

// The lag that a use was recorded with counts, not that of the limits now: neither a use that wasn't recorded because the last was
// recent, nor one recorded under other limits, is lost when a limit gets stricter (05 The clock, both examples).
func TestAStricterLimitKeepsTheLastUse(t *testing.T) {
	oneDay := tokens.AccessLimits{IdleDefault: dayS}
	left := func(e *env, f core.FamilyID) time.Duration {
		e.t.Helper()
		return time.Until(storetest.AccessEnd(e.t, e.db, string(f)))
	}
	near := func(t *testing.T, got, want time.Duration) {
		t.Helper()
		if (got - want).Abs() > time.Minute {
			t.Errorf("ends in %v, want %v", got, want)
		}
	}
	use := func(e *env, dev core.TokenResult, k *tokenstest.Key) {
		e.t.Helper()
		next, err := e.refreshAt(k, dev.RefreshToken)
		if err != nil {
			e.t.Fatal(err)
		}
		e.svc.Used(e.ctx, e.mustVerify(next.AccessToken, k))
	}
	t.Run("loose, then strict", func(t *testing.T) {
		e := setup(t)
		dev, k, p := e.device(allScope)
		e.pass(23 * time.Hour)
		use(e, dev, k) // too soon to be recorded
		e.pass(2 * time.Hour)
		e.ask(oneDay)
		if s := e.apply(oneDay); s.Ends != 0 {
			t.Errorf("ended: %+v", s)
		}
		near(t, left(e, p.Family), 23*time.Hour)
	})
	t.Run("strict, loose, strict", func(t *testing.T) {
		e := setup(t)
		e.ask(oneDay)
		dev, k, p := e.device(allScope)
		e.pass(time.Hour)
		e.ask(tokens.DefaultAccessLimits)
		e.pass(22 * time.Hour)
		use(e, dev, k) // recorded: the last one's lag was 48 minutes
		e.pass(2 * time.Hour)
		e.ask(oneDay)
		if s := e.apply(oneDay); s.Ends != 0 {
			t.Errorf("ended: %+v", s)
		}
		near(t, left(e, p.Family), 46*time.Hour)
	})
}

// Without a limit an access is good after a year without use, with new tokens. One that a stricter limit would end lives on if it is
// used while the limits change.
func TestNeverAndAUseDuringTheChange(t *testing.T) {
	e := setup(t)
	dev, k, p := e.device(allScope)
	e.ask(tokens.AccessLimits{})
	e.pass(400 * day)
	next, err := e.refreshAt(k, dev.RefreshToken)
	if err != nil {
		t.Fatalf("a renewal after 400 days: %v", err)
	}
	if _, err := e.verify(next.AccessToken, k, "/v1"); err != nil {
		t.Errorf("after 400 days: %v", err)
	}

	strict := tokens.AccessLimits{IdleDefault: 2 * dayS}
	e.usedBefore(p.Family, 10*day, daySec)
	e.ask(strict)
	commit, waited := storetest.HoldFamilyUsed(t, e.db, string(p.Family))
	done := make(chan tokens.LimitsState, 1)
	go func() {
		s, err := e.limiter().Apply(e.ctx, e.wsp, strict)
		if err != nil {
			t.Error(err)
		}
		done <- s
	}()
	waited()
	commit()
	if s := <-done; s.Ends != 0 || s.Holds != strict {
		t.Errorf("applied while it was used: %+v", s)
	}
}

func TestParseAccessLimit(t *testing.T) {
	for in, want := range map[string]int32{"30d": 30 * dayS, "1d": dayS, "36h": 36 * 3600, "never": 0} {
		if got, err := tokens.ParseAccessLimit(in); err != nil || got != want {
			t.Errorf("%s: %d %v", in, got, err)
		}
	}
	for _, in := range []string{"", "0", "0d", "23h59m", "-3d", "30", "18251d", "36500d", "60000d", "1.5d", "Never"} {
		if got, err := tokens.ParseAccessLimit(in); err == nil {
			t.Errorf("%q is taken as %d", in, got)
		}
	}
	// The longest one still leaves the database room to add the lag of a use.
	most, err := tokens.ParseAccessLimit("18250d")
	if err != nil || most != 18250*dayS {
		t.Fatalf("the longest: %d %v", most, err)
	}
	e := setup(t)
	dev, k, _ := e.device(allScope)
	if s := e.ask(tokens.AccessLimits{IdleDefault: most}); s.Waits() || s.Holds.IdleDefault != most {
		t.Errorf("the longest holds as %+v", s)
	}
	if _, err := e.verify(dev.AccessToken, k, "/v1"); err != nil {
		t.Errorf("under the longest limit: %v", err)
	}
}
