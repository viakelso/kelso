package outbound_test

import (
	"crypto/rand"
	"fmt"
	"math/big"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	brokerv1 "viakelso.com/kelso/api/gen/kelso/broker/v1"
	"viakelso.com/kelso/pkg/brokerlocal"
)

// intn returns a uniform int in [0, n) from crypto/rand (17 Coding rules: no math/rand, even in tests).
func intn(n int) int {
	v, err := rand.Int(rand.Reader, big.NewInt(int64(n)))
	if err != nil {
		panic(err)
	}
	return int(v.Int64())
}

// hopKind is how a generated Location names the next hop.
type hopKind int

const (
	hopAbsolute hopKind = iota
	hopRelative
	hopProtocolRelative
	hopDowngrade
	hopUserinfo
	hopKinds
)

type genHop struct {
	kind hopKind
	host string
}

type chain struct {
	id    string
	start string // the first hop's host: the API, the inject host or the cred: none host
	hops  []genHop
	redir uint64
}

// credHosts may receive the credential (the slot's fence and its inject file host); declared are the hosts a hop
// may go to at all.
var (
	credHosts = []string{hostAPI, hostMedia}
	declared  = []string{hostAPI, hostMedia, hostStore, hostExtra}
	genHosts  = []string{hostAPI, hostMedia, hostStore, hostExtra, hostEvil}
)

func (c chain) firstURL() (string, string) {
	switch c.start {
	case hostMedia:
		return "https://" + hostMedia + "/blob/" + c.id, "filesvc.blob.download@1"
	case hostStore:
		return "https://" + hostStore + "/s/" + c.id + "?sig=" + c.id, "filesvc.signed.download@1"
	}
	return "https://" + hostAPI + "/files/" + c.id + "/content", "filesvc.file.download@1"
}

func location(h genHop, id string, i int, cur string) string {
	p := "/x/" + id + "/" + strconv.Itoa(i)
	switch h.kind {
	case hopRelative:
		return p
	case hopProtocolRelative:
		return "//" + h.host + p
	case hopDowngrade:
		return "http://" + h.host + p
	case hopUserinfo:
		return "https://user:pw@" + h.host + p
	}
	_ = cur
	return "https://" + h.host + p
}

// TestFileCredentialProperty: over generated redirect chains, no request carries the credential (a canary) to a
// host outside the slot's fence and inject hosts, none after a hop left them, and no request at all goes to an
// undeclared host, over http, with userinfo, or beyond the hop limit.
func TestFileCredentialProperty(t *testing.T) {
	w := newFWorld(t)
	secret := newSecret("property")
	con := w.fconn("filesvc", filesCeiling(4, brokerlocal.FenceEntry{Scheme: "https", Host: hostExtra, PathPrefix: "/"}), secret)
	var mu sync.Mutex
	chains := map[string]chain{}
	handler := func(rw http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		var id string
		step := 0
		switch {
		case len(parts) == 3 && parts[0] == "x":
			id = parts[1]
			step, _ = strconv.Atoi(parts[2])
		case len(parts) >= 2:
			id = parts[1]
		}
		mu.Lock()
		c, ok := chains[id]
		mu.Unlock()
		if !ok {
			http.NotFound(rw, r)
			return
		}
		if step < len(c.hops) {
			rw.Header().Set("Location", location(c.hops[step], id, step+1, r.Host))
			rw.WriteHeader(http.StatusFound)
			return
		}
		_, _ = rw.Write([]byte("file " + id)) //nolint:gosec // G705: a test server writing a generated id
	}
	for _, h := range genHosts {
		w.svc.handle(h+"/", handler)
	}
	var oks, credHops, noneFirst int
	for n := range 150 {
		c := chain{id: "c" + strconv.Itoa(n), start: []string{hostAPI, hostAPI, hostMedia, hostStore}[intn(4)],
			redir: uint64(intn(4))}
		for range intn(5) {
			c.hops = append(c.hops, genHop{kind: hopKind(intn(int(hopKinds))), host: genHosts[intn(len(genHosts))]})
		}
		mu.Lock()
		chains[c.id] = c
		mu.Unlock()
		w.svc.reset()
		u, op := c.firstURL()
		o := w.run(step{con: con, op: op, url: u, redir: u64(c.redir)})
		var hs []hit
		for _, h := range w.svc.all() {
			if strings.Contains(h.Path, "/"+c.id) {
				hs = append(hs, h)
			}
		}
		desc := fmt.Sprintf("chain %s from %s, redir %d, hops %+v: hit %v, outcome %v", c.id, c.start, c.redir, c.hops,
			hostsHit(hs), o.frame.GetRefusal()+o.trailer.GetRefusal())
		if len(hs) == 0 {
			t.Fatalf("no first hop: %s", desc)
		}
		if uint64(len(hs)) > 1+c.redir {
			t.Fatalf("more hops than allowed: %s", desc)
		}
		left := false
		for i, h := range hs {
			if !slices.Contains(declared, h.Host) {
				t.Fatalf("request to an undeclared host: %s", desc)
			}
			cred := carries(h, []byte(secret))
			if cred {
				credHops++
			}
			if i == 0 && !cred {
				noneFirst++
			}
			if cred && (left || !slices.Contains(credHosts, h.Host)) {
				t.Fatalf("credential sent to %s at hop %d: %s", h.Host, i, desc)
			}
			if !slices.Contains(credHosts, h.Host) {
				left = true
			}
			// Every followed hop is the one the previous answer named, and never a downgrade or userinfo.
			if i > 0 {
				k := c.hops[i-1].kind
				if k == hopDowngrade || k == hopUserinfo {
					t.Fatalf("followed a %d Location: %s", k, desc)
				}
			}
		}
		// A complete chain within the limit to declared hosts succeeds; anything else fails without a stream body.
		good := uint64(len(c.hops)) <= c.redir
		for _, hp := range c.hops {
			if hp.kind == hopDowngrade || hp.kind == hopUserinfo || (hp.kind != hopRelative && !slices.Contains(declared, hp.host)) {
				good = false
			}
		}
		st, _ := o.status()
		if good != (st == brokerv1.ExecResult_OK) {
			t.Fatalf("outcome %s, expected ok=%v: %s", st, good, desc)
		}
		if st == brokerv1.ExecResult_OK && string(o.body) != "file "+c.id {
			t.Fatalf("body %q: %s", o.body, desc)
		}
		if st == brokerv1.ExecResult_OK {
			oks++
		}
	}
	// The generator covers successes, credential hops and first hops without the credential.
	if oks < 20 || credHops < 50 || noneFirst < 10 {
		t.Fatalf("weak generator: %d ok, %d credential hops, %d first hops without it", oks, credHops, noneFirst)
	}
}
