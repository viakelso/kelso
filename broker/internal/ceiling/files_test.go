package ceiling_test

import (
	"context"
	"testing"
	"time"

	"viakelso.com/kelso/broker/internal/ceiling"
	"viakelso.com/kelso/pkg/brokerlocal"
	"viakelso.com/kelso/pkg/grant"
	"viakelso.com/kelso/pkg/manifest"
)

func u64(n uint64) *uint64 { return &n }

func fileGrant(xfer string, maxb, redir *uint64) grant.Grant {
	g := grant.Grant{Act: grant.Action{K: grant.ActionHTTP, Op: "svc.file.download@1", Xfer: xfer}}
	if maxb != nil || redir != nil {
		g.Lim = &grant.Limits{MaxB: maxb, Redir: redir}
	}
	return g
}

func TestCheckFiles(t *testing.T) {
	hops := 2
	m := &manifest.Manifest{Files: &manifest.Files{MaxHops: &hops, MaxBytes: 10 << 20}}
	rec := func(files string, maxFile *uint64, conc uint) brokerlocal.ConnectionRecord {
		return brokerlocal.ConnectionRecord{Ceiling: brokerlocal.Ceiling{Files: files, MaxFileBytes: maxFile,
			Rate: brokerlocal.Rate{Concurrency: conc}}}
	}
	cases := []struct {
		name string
		rec  brokerlocal.ConnectionRecord
		m    *manifest.Manifest
		g    grant.Grant
		ok   bool
	}{
		{"not a file step", rec("", nil, 4), m, fileGrant("", nil, nil), true},
		{"files absent (read)", rec("", nil, 4), m, fileGrant("body", u64(10<<20), u64(2)), true},
		{"files absent, concurrency 1", rec("", nil, 1), m, fileGrant("body", u64(1), nil), false},
		{"files deny", rec("deny", nil, 4), m, fileGrant("body", u64(1), nil), false},
		{"files read", rec("read", nil, 4), m, fileGrant("body", u64(10<<20), u64(2)), true},
		{"files allow", rec("allow", nil, 4), m, fileGrant("body", u64(1), nil), true},
		{"maxb over the manifest", rec("read", nil, 4), m, fileGrant("body", u64(10<<20+1), nil), false},
		{"maxb over the ceiling", rec("read", u64(100), 4), m, fileGrant("body", u64(101), nil), false},
		{"maxb at the ceiling", rec("read", u64(100), 4), m, fileGrant("body", u64(100), nil), true},
		{"redir over max_hops", rec("read", nil, 4), m, fileGrant("body", u64(1), u64(3)), false},
		{"no maxb: step 8 refuses", rec("read", nil, 4), m, fileGrant("body", nil, nil), true},
		{"concurrency 1", rec("read", nil, 1), m, fileGrant("body", u64(1), nil), false},
		{"manifest without files", rec("read", nil, 4), &manifest.Manifest{}, fileGrant("body", u64(1), nil), false},
	}
	for _, c := range cases {
		err := ceiling.CheckFiles(c.rec, c.m, c.g)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok %v", c.name, err, c.ok)
		}
		if err != nil && grant.RefusalCode(err) != grant.RefusalCeilingDenied {
			t.Errorf("%s: code %q", c.name, grant.RefusalCode(err))
		}
	}
}

func TestStreamsPerConnection(t *testing.T) {
	for c, want := range map[uint]uint{0: 1, 1: 1, 2: 1, 3: 2, 4: 3, 10: 9} {
		if got := ceiling.StreamsPerConnection(c); got != want {
			t.Errorf("concurrency %d: %d streams, want %d", c, got, want)
		}
	}
}

func TestAcquireStreamSubLimits(t *testing.T) {
	l := ceiling.NewLimiter(time.Now, 32)
	short := func() context.Context {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		t.Cleanup(cancel)
		return ctx
	}
	// Per chain root: two, then the third waits until one ends.
	r1, err := l.AcquireStream(short(), "con_a", "usr_1", 10)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.AcquireStream(short(), "con_b", "usr_1", 10); err != nil {
		t.Fatal(err)
	}
	if _, err := l.AcquireStream(short(), "con_c", "usr_1", 10); grant.RefusalCode(err) != grant.RefusalRateLimited {
		t.Fatalf("third stream of a root: %v", err)
	}
	got := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_, err := l.AcquireStream(ctx, "con_c", "usr_1", 10)
		got <- err
	}()
	time.Sleep(20 * time.Millisecond)
	select {
	case err := <-got:
		t.Fatalf("the third stream did not wait: %v", err)
	default:
	}
	r1()
	r1() // twice is harmless
	if err := <-got; err != nil {
		t.Fatalf("the waiting stream did not get the freed slot: %v", err)
	}
	// Per connection: concurrency 4 allows three.
	for i := range 3 {
		if _, err := l.AcquireStream(short(), "con_x", "usr_"+string(rune('a'+i)), 4); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := l.AcquireStream(short(), "con_x", "usr_z", 4); err == nil {
		t.Fatal("a fourth stream on a concurrency-4 connection")
	}
	// Broker-wide: half the in-flight cap.
	small := ceiling.NewLimiter(time.Now, 4)
	for i := range 2 {
		if _, err := small.AcquireStream(short(), "con_"+string(rune('a'+i)), "usr_"+string(rune('a'+i)), 10); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := small.AcquireStream(short(), "con_q", "usr_q", 10); err == nil {
		t.Fatal("more streams than half the in-flight cap")
	}
	if small.Streams() != 2 {
		t.Fatalf("streams %d", small.Streams())
	}
}

func TestJoinCreationCap(t *testing.T) {
	c := ceiling.JoinCreationCap()
	if !brokerlocal.FilesAllowRead(c) || c.MaxFileBytes == nil || *c.MaxFileBytes != 25<<20 {
		t.Fatalf("cap %+v", c)
	}
	if err := brokerlocal.ValidateSettings(brokerlocal.BrokerSettings{V: brokerlocal.Version, CreationCap: c, MaxInflight: 32}); err != nil {
		t.Fatal(err)
	}
}

// Against the join cap (brokerlocal.WithinCap): a ceiling with files off is within it whatever its file fields
// say; with files on (absent files is read) they count.
func TestWithinCap(t *testing.T) {
	limit := ceiling.JoinCreationCap()
	small, big := uint64(1<<20), uint64(brokerlocal.MaxFileBytes)
	absent := brokerlocal.DefaultCreationCap()
	off := absent
	off.Files = brokerlocal.TierDeny
	offBig := off
	offBig.MaxFileBytes = &big
	on := absent
	on.Files = brokerlocal.TierRead
	onSmall := on
	onSmall.MaxFileBytes = &small
	onBig := on
	onBig.MaxFileBytes = &big
	allow := onSmall
	allow.Files = brokerlocal.TierAllow
	write := off
	write.Access = brokerlocal.AccessReadWrite
	for _, tc := range []struct {
		name string
		c    brokerlocal.Ceiling
		want bool
	}{
		{"files absent: read, manifest max", absent, false},
		{"files off", off, true},
		{"files off with a big max", offBig, true},
		{"read, manifest max", on, false}, // absent max_file_bytes may exceed the cap's 25 MiB
		{"read, 1 MiB", onSmall, true},
		{"read, 100 MiB", onBig, false},
		{"allow", allow, false},
		{"write access", write, false},
	} {
		if got := brokerlocal.WithinCap(limit, tc.c); got != tc.want {
			t.Errorf("%s: within %v, want %v", tc.name, got, tc.want)
		}
	}
	if !brokerlocal.WithinCap(brokerlocal.DefaultCreationCap(), absent) || !brokerlocal.WithinCap(brokerlocal.DefaultCreationCap(), onSmall) ||
		brokerlocal.WithinCap(brokerlocal.DefaultCreationCap(), allow) {
		t.Error("a cap from before file support (files absent: read) takes downloads, not uploads")
	}
}
