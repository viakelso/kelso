package audit_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"pgregory.net/rapid"

	"viakelso.com/kelso/cli/cmd/audit"
	"viakelso.com/kelso/cli/cmd/audit/audittest"
	"viakelso.com/kelso/cli/internal/config"
	"viakelso.com/kelso/pkg/tlog"
)

func TestWorkspaceOf(t *testing.T) {
	for origin, want := range map[string]string{
		"kelso.example.org/t/wsp_7x":       "wsp_7x",
		"kelso.example.org:8443/t/wsp_7x":  "wsp_7x",
		"kelso.example.org/prefix/t/wsp_a": "wsp_a",
		"kelso.example.org":                "",
		"kelso.example.org/t/wsp_a/extra":  "",
		"kelso.test/audit":                 "",
	} {
		if got := audit.WorkspaceOf(origin); got != want {
			t.Errorf("WorkspaceOf(%q) = %q, want %q", origin, got, want)
		}
	}
}

func TestParsePublicKeys(t *testing.T) {
	l := audittest.New(t)
	vk := l.Pins()[0].VKey
	ok := json.RawMessage(`{"audit_log":[{"vkey":"` + vk + `","from":1},{"vkey":"` + vk + `","from":1,"until":9}],"other":{}}`)
	got, err := audit.ParsePublicKeys(ok)
	if err != nil || len(got) != 2 || got[1].Until != 9 {
		t.Fatalf("%+v %v", got, err)
	}
	for _, empty := range []string{"", "null", `{}`, `{"audit_log":[]}`} {
		if got, err := audit.ParsePublicKeys(json.RawMessage(empty)); err != nil || len(got) != 0 {
			t.Errorf("%q: %+v %v", empty, got, err)
		}
	}
	for _, bad := range []string{`[]`, `{"audit_log":{}}`, `{"audit_log":[{"from":-1}]}`, `{"audit_log":"x"}`} {
		if _, err := audit.ParsePublicKeys(json.RawMessage(bad)); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestMergePins(t *testing.T) {
	l := audittest.New(t)
	ka := l.Keys()[0]
	kb := audittest.NewKey(t, l.Origin)
	a, b := ka.VKey(t), kb.VKey(t)
	stranger := audittest.NewKey(t, "elsewhere.test/t/wsp_x").VKey(t)
	o := l.Origin
	l.AppendN(8)
	at5 := func(keys ...audittest.Key) string {
		l.SetSigners(keys...)
		defer l.SetSigners(ka)
		return l.Sign(5, l.Root(5))
	}
	dual, onlyB, onlyA := at5(ka, kb), at5(kb), at5(ka)
	stored8 := l.Sign(8, l.Root(8))
	stored3 := l.Sign(3, l.Root(3))
	pin := func(v string, from, until uint64) tlog.KeyPin { return tlog.KeyPin{VKey: v, From: from, Until: until} }
	sv := func(v string, from, until uint64, ckpt string) audit.ServedKey {
		return audit.ServedKey{KeyPin: pin(v, from, until), Checkpoint: ckpt}
	}
	pinnedA := []tlog.KeyPin{pin(a, 1, 0)}
	cases := []struct {
		name         string
		pinnedOrigin string
		pinned       []tlog.KeyPin
		origin       string
		served       []audit.ServedKey
		stored       string
		want         []tlog.KeyPin
		first        bool
		added        int
		narrowed     int
		err          error
	}{
		{name: "first", origin: o, served: []audit.ServedKey{sv(a, 1, 0, "")}, want: pinnedA, first: true},
		{name: "same", pinnedOrigin: o, pinned: pinnedA, origin: o, served: []audit.ServedKey{sv(a, 1, 0, "")}, stored: stored8, want: pinnedA},
		{name: "rotation", pinnedOrigin: o, pinned: pinnedA, origin: o, stored: stored3,
			served: []audit.ServedKey{sv(b, 5, 0, dual), sv(a, 1, 5, "")}, want: []tlog.KeyPin{pin(a, 1, 5), pin(b, 5, 0)}, added: 1, narrowed: 1},
		{name: "rotation, old key kept open", pinnedOrigin: o, pinned: pinnedA, origin: o,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 5, 0, dual)}, want: []tlog.KeyPin{pin(a, 1, 0), pin(b, 5, 0)}, added: 1},
		{name: "new key without a rotation checkpoint", pinnedOrigin: o, pinned: pinnedA, origin: o,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 5, 0, "")}, err: audit.ErrPinsChanged},
		{name: "rotation checkpoint signed by the new key only", pinnedOrigin: o, pinned: pinnedA, origin: o,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 5, 0, onlyB)}, err: audit.ErrPinsChanged},
		{name: "rotation checkpoint signed by the old key only", pinnedOrigin: o, pinned: pinnedA, origin: o,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 5, 0, onlyA)}, err: audit.ErrPinsChanged},
		{name: "rotation checkpoint of another size", pinnedOrigin: o, pinned: pinnedA, origin: o,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 6, 0, dual)}, err: audit.ErrPinsChanged},
		{name: "new key before the stored checkpoint", pinnedOrigin: o, pinned: pinnedA, origin: o, stored: stored8,
			served: []audit.ServedKey{sv(a, 1, 0, ""), sv(b, 5, 0, dual)}, err: audit.ErrPinsChanged},
		{name: "rotation co-signed by a key outside its window", pinnedOrigin: o, pinned: []tlog.KeyPin{pin(a, 1, 4)}, origin: o,
			served: []audit.ServedKey{sv(a, 1, 4, ""), sv(b, 5, 0, dual)}, err: audit.ErrPinsChanged},
		{name: "disabled earlier", pinnedOrigin: o, pinned: []tlog.KeyPin{pin(a, 1, 100)}, origin: o, stored: stored8,
			served: []audit.ServedKey{sv(a, 1, 50, "")}, want: []tlog.KeyPin{pin(a, 1, 50)}, narrowed: 1},
		{name: "window cut below the stored checkpoint", pinnedOrigin: o, pinned: pinnedA, origin: o, stored: stored8,
			served: []audit.ServedKey{sv(a, 1, 5, "")}, err: audit.ErrPinsChanged},
		{name: "key gone", pinnedOrigin: o, pinned: pinnedA, origin: o, served: []audit.ServedKey{sv(b, 5, 0, dual)}, err: audit.ErrPinsChanged},
		{name: "window reopened", pinnedOrigin: o, pinned: []tlog.KeyPin{pin(a, 1, 100)}, origin: o, served: []audit.ServedKey{sv(a, 1, 0, "")}, err: audit.ErrPinsChanged},
		{name: "window grown", pinnedOrigin: o, pinned: []tlog.KeyPin{pin(a, 1, 100)}, origin: o, served: []audit.ServedKey{sv(a, 1, 200, "")}, err: audit.ErrPinsChanged},
		{name: "window moved", pinnedOrigin: o, pinned: []tlog.KeyPin{pin(a, 5, 0)}, origin: o, served: []audit.ServedKey{sv(a, 1, 0, "")}, err: audit.ErrPinsChanged},
		{name: "origin changed", pinnedOrigin: "kelso.test/t/wsp_other", pinned: pinnedA, origin: o, served: []audit.ServedKey{sv(a, 1, 0, "")}, err: audit.ErrPinsChanged},
		{name: "key of another origin", origin: o, served: []audit.ServedKey{sv(stranger, 1, 0, "")}, err: tlog.ErrCheckpointOrigin},
		{name: "not a key", origin: o, served: []audit.ServedKey{sv("garbage", 1, 0, "")}, err: errors.New("any")},
		{name: "empty served, nothing pinned", origin: o},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, ch, err := audit.MergePins(c.pinnedOrigin, c.pinned, c.origin, c.served, c.stored)
			if c.err != nil {
				if err == nil || (c.err.Error() != "any" && !errors.Is(err, c.err)) {
					t.Fatalf("err %v, want %v", err, c.err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if fmt.Sprint(got) != fmt.Sprint(c.want) && (len(got) != 0 || len(c.want) != 0) {
				t.Fatalf("got %v, want %v", got, c.want)
			}
			if ch.First != c.first || len(ch.Added) != c.added || len(ch.Narrowed) != c.narrowed {
				t.Fatalf("change %+v", ch)
			}
		})
	}
}

// TestRotationKeepsVerifying: after a rotation the gateway serves (audittest.Rotate), the merged pins verify the
// checkpoints of both keys, and the stored checkpoint advances across the rotation.
func TestRotationKeepsVerifying(t *testing.T) {
	ctx := context.Background()
	l := audittest.New(t)
	l.AppendN(4)
	l.Checkpoint()
	srv := audittest.NewServer(l)
	log, err := audit.NewLog(l.Origin, l.Pins())
	if err != nil {
		t.Fatal(err)
	}
	var st config.AuditState
	if _, err := audit.Advance(ctx, srv.Source(), log, &st, l.Latest()); err != nil {
		t.Fatal(err)
	}
	l.AppendN(3)
	l.Rotate(audittest.NewKey(t, l.Origin))
	l.AppendN(5)
	l.Checkpoint()
	// The old pins alone don't open the new checkpoint.
	if _, err := audit.Advance(ctx, srv.Source(), log, &st, l.Latest()); !errors.Is(err, audit.ErrCheckpoint) {
		t.Fatal(err)
	}
	pins, ch, err := audit.MergePins(log.Origin, log.Keys.Pins(), l.Origin, l.Served(), st.Checkpoint)
	if err != nil || len(ch.Added) != 1 {
		t.Fatalf("%+v %v", ch, err)
	}
	if log, err = audit.NewLog(l.Origin, pins); err != nil {
		t.Fatal(err)
	}
	a, err := audit.Advance(ctx, srv.Source(), log, &st, l.Latest())
	if err != nil || !a.Proven || a.Previous != 4 || a.Checkpoint.Size != 12 {
		t.Fatalf("%+v %v", a, err)
	}
}

func TestCheckOrigin(t *testing.T) {
	for _, c := range []struct {
		origin, gw, workspace string
		ok                    bool
	}{
		{"kelso.example.org/t/wsp_a", "https://kelso.example.org", "wsp_a", true},
		{"kelso.example.org:8443/t/wsp_a", "https://kelso.example.org:8443", "wsp_a", true},
		{"kelso.example.org/t/wsp_a", "https://kelso.example.org:8443", "wsp_a", true},
		{"kelso.example.org/t/wsp_b", "https://kelso.example.org", "wsp_a", false},
		{"other.example.org/t/wsp_a", "https://kelso.example.org", "wsp_a", false},
		{"kelso.example.org", "https://kelso.example.org", "wsp_a", false},
		{"kelso.example.org/t/", "https://kelso.example.org", "", false},
		{"kelso.example.org/t/wsp_a", "://bad", "wsp_a", false},
		{"kelso.example.org:9/t/wsp_a", "https://kelso.example.org:8443", "wsp_a", false},
	} {
		err := audit.CheckOrigin(c.origin, c.gw, c.workspace)
		if (err == nil) != c.ok || (err != nil && !errors.Is(err, audit.ErrOrigin)) {
			t.Errorf("CheckOrigin(%q, %q, %q) = %v", c.origin, c.gw, c.workspace, err)
		}
	}
}

func TestNewLog(t *testing.T) {
	if _, err := audit.NewLog(audittest.Origin, nil); !errors.Is(err, audit.ErrNoKeys) {
		t.Fatal(err)
	}
	if _, err := audit.NewLog("bad origin", []tlog.KeyPin{{VKey: "x"}}); err == nil {
		t.Fatal("bad origin accepted")
	}
}

// TestVerifyDetectsAnyTamper is the property behind the acceptance tests: whatever one thing a gateway changes in
// the entries it serves (a body, a salt, a commitment, a leaf, a chain value, an entry dropped, two swapped), the
// verification doesn't come out OK, and no verified state is saved past the change.
func TestVerifyDetectsAnyTamper(t *testing.T) {
	rapid.Check(t, func(rt *rapid.T) {
		n := rapid.IntRange(2, 40).Draw(rt, "n")
		l := audittest.New(t)
		l.AppendN(n)
		l.Checkpoint()
		seq := uint64(rapid.IntRange(1, n).Draw(rt, "seq"))
		what := rapid.SampledFrom([]string{"entry", "salt", "commit", "leaf", "prev", "drop", "swap", "kind", "time"}).Draw(rt, "what")
		srv := audittest.NewServer(l)
		recs := l.Records()
		flip := func(s string) string {
			b := []byte(s)
			i := rapid.IntRange(0, len(b)-1).Draw(rt, "byte")
			c := b[i]
			for _, r := range "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_" {
				if byte(r) != c && (i != len(b)-1 || r == 'A' || r == 'Q' || r == 'g' || r == 'w') {
					b[i] = byte(r)
					break
				}
			}
			return string(b)
		}
		switch what {
		case "drop":
			srv.Withhold[seq] = true
		default:
			srv.Edit = func(s uint64, w map[string]any) {
				if what == "swap" && seq < uint64(n) {
					switch s {
					case seq:
						for k, v := range audittest.Wire(recs[seq], nil, 0) {
							w[k] = v
						}
					case seq + 1:
						for k, v := range audittest.Wire(recs[seq-1], nil, 0) {
							w[k] = v
						}
					}
					return
				}
				if s != seq {
					return
				}
				switch what {
				case "entry":
					w["entry"] = json.RawMessage(bytes.Replace(recs[seq-1].Entry, []byte(`"entry `), []byte(`"Entry `), 1))
				case "kind":
					w["kind"] = "admin"
				case "time":
					w["time"] = recs[seq-1].Time.Add(1)
				case "salt", "commit", "leaf", "prev":
					w[what] = flip(w[what].(string))
				}
			}
			if what == "swap" && seq == uint64(n) {
				srv.Withhold[seq] = true // the last one can't swap: drop it
			}
		}
		st := &config.AuditState{}
		res, err := audit.Verify(context.Background(), srv.Source(), pinned(t, l), st, audit.VerifyOptions{PageSize: rapid.IntRange(1, 9).Draw(rt, "page")})
		if err == nil && res.OK {
			rt.Fatalf("tamper %s at %d not detected: %+v", what, seq, res.Report)
		}
		if st.Verified != nil {
			rt.Fatalf("verified state saved after tamper %s", what)
		}
	})
}

func FuzzParsePublicKeys(f *testing.F) {
	f.Add([]byte(`{"audit_log":[{"vkey":"a+00000000+AQ","from":1}]}`))
	f.Add([]byte(`null`))
	f.Add([]byte(`{"audit_log":[{"vkey":1}]}`))
	f.Add([]byte(`{"audit_log":[{"vkey":"a+00000000+AQ","from":3,"checkpoint":"a\n3\nAAAA\n\n— a x\n"}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		pins, err := audit.ParsePublicKeys(b)
		if err != nil {
			return
		}
		_, _, _ = audit.MergePins("", nil, audittest.Origin, pins, "")
		_, _, _ = audit.MergePins(audittest.Origin, audit.Pins(pins), audittest.Origin, pins, "")
	})
}

// FuzzVerifyFile feeds arbitrary exports to the offline verifier: it never panics, and only a real export verifies.
func FuzzVerifyFile(f *testing.F) {
	l := audittest.New(f)
	l.AppendN(4)
	l.Checkpoint()
	var good bytes.Buffer
	l.Export(&good, 1)
	f.Add(good.Bytes())
	var part bytes.Buffer
	l.Export(&part, 3)
	f.Add(part.Bytes())
	f.Add([]byte(`{"type":"start","seq":2,"chain":"","frontier":null}` + "\n"))
	lg, err := audit.NewLog(l.Origin, l.Pins())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		res, err := audit.VerifyFile(bytes.NewReader(b), lg, &config.AuditState{Origin: l.Origin, Checkpoint: l.Latest()}, audit.FileOptions{})
		if err != nil {
			t.Fatal(err)
		}
		if res.OK && res.Report.Entries > 0 && res.Report.Covered == 0 {
			t.Fatal("entries verified without a checkpoint")
		}
	})
}

// A verifier key's base64 part often holds '+': the hash is still the second field.
func TestKeyHash(t *testing.T) {
	for vkey, want := range map[string]string{
		"localhost:8443+984ded52+AQpV9B+BeBr2x+b/vyw=": "984ded52",
		"gw.example+0123abcd+AQplain":                  "0123abcd",
		"no-hash":                                      "",
		"name+hash":                                    "",
	} {
		if got := audit.KeyHash(vkey); got != want {
			t.Errorf("KeyHash(%q) = %q, want %q", vkey, got, want)
		}
	}
}
