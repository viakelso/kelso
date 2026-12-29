package netguard

import (
	"errors"
	"net/netip"
	"testing"

	"pgregory.net/rapid"
)

// SSRF: metadata and link-local always refused; loopback and private unless allowed.
func TestClassifySSRF(t *testing.T) {
	for _, a := range []string{"169.254.169.254", "fd00:ec2::254", "fe80::1", "0.0.0.0", "::", "::ffff:169.254.169.254", "224.0.0.1"} {
		if err := CheckAddr(netip.MustParseAddr(a), true); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: allowed with allowPrivate, want blocked", a)
		}
	}
	for _, a := range []string{"127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "100.64.0.1", "::1", "fd7a:115c:a1e0::1", "::ffff:127.0.0.1"} {
		addr := netip.MustParseAddr(a)
		if err := CheckAddr(addr, false); !errors.Is(err, ErrBlocked) {
			t.Errorf("%s: allowed without allowPrivate", a)
		}
		if err := CheckAddr(addr, true); err != nil {
			t.Errorf("%s: blocked with allowPrivate: %v", a, err)
		}
	}
	for _, a := range []string{"104.192.141.1", "2606:4700::1"} {
		if err := CheckAddr(netip.MustParseAddr(a), false); err != nil {
			t.Errorf("%s: public address blocked: %v", a, err)
		}
	}
}

// Addresses that embed IPv4 in IPv6 are checked as that IPv4: NAT64, 6to4, IPv4-compatible, Teredo;
// site-local is private.
func TestClassifyEmbeddedIPv4(t *testing.T) {
	for _, a := range []string{"64:ff9b::a9fe:a9fe", "64:ff9b::169.254.169.254", "2002:a9fe:a9fe::1", "::a9fe:a9fe", "::169.254.169.254", "2001:0:a9fe:a9fe::1"} {
		if c := Classify(netip.MustParseAddr(a)); c != Forbidden {
			t.Errorf("%s: class %v, want forbidden", a, c)
		}
	}
	for _, a := range []string{"64:ff9b::7f00:1", "2002:7f00:1::", "::7f00:1", "2002:c0a8:101::1", "64:ff9b:1::a00:1", "fec0::1"} {
		if c := Classify(netip.MustParseAddr(a)); c != Private {
			t.Errorf("%s: class %v, want private", a, c)
		}
	}
	// Teredo carries the client's IPv4 inverted in the last 32 bits.
	if c := Classify(netip.MustParseAddr("2001:0:4136:e378:8000:63bf:5601:5601")); c != Forbidden {
		t.Errorf("teredo metadata: class %v, want forbidden", c)
	}
	// Public IPv4 behind NAT64 or 6to4 stays reachable.
	for _, a := range []string{"64:ff9b::68c0:8d01", "2002:68c0:8d01::1"} {
		if c := Classify(netip.MustParseAddr(a)); c != Public {
			t.Errorf("%s: class %v, want public", a, c)
		}
	}
}

func TestClassifyTable(t *testing.T) {
	cases := []struct {
		addr string
		want Class
	}{
		{"8.8.8.8", Public},
		{"1.1.1.1", Public},
		{"100.100.100.200", Forbidden}, // Alibaba metadata, inside CGNAT
		{"100.100.100.201", Private},
		{"255.255.255.255", Forbidden},
		{"240.0.0.1", Forbidden},
		{"192.0.2.1", Forbidden},
		{"192.0.0.192", Forbidden},
		{"198.18.0.1", Private},
		{"172.32.0.1", Public},
		{"172.31.255.255", Private},
		{"::ffff:0:a9fe:a9fe", Forbidden}, // IPv4-translated
		{"::ffff:0:a00:1", Private},
		{"::ffff:8.8.8.8", Public},
		{"::1", Private},
		{"::2", Forbidden}, // IPv4-compatible 0.0.0.2
		{"fd00:ec2::254", Forbidden},
		{"fd00:ec3::1", Private},
		{"ff02::1", Forbidden},
		{"2001:db8::1", Forbidden},
		{"2606:4700:4700::1111", Public},
		// IANA special-purpose ranges and the Azure platform endpoint.
		{"168.63.129.16", Forbidden},
		{"168.63.129.17", Public},
		{"192.88.99.1", Forbidden},
		{"3fff::1", Forbidden},
		{"3fff:fff::1", Forbidden},
		{"4000::1", Public},
		{"2001:2::1", Forbidden},
		{"2001:10::1", Forbidden},
		{"2001:20::1", Forbidden},
		{"2001:1::1", Forbidden},
		{"2001:3::1", Forbidden},
		{"2001:1ff::1", Forbidden},
		{"2001:200::1", Public}, // first address after 2001::/23
		{"5f00::1", Forbidden},
		{"100::1", Forbidden},
		{"100:0:0:1::1", Forbidden},
		{"100:0:0:2::1", Public},
		{"2001:0:4136:e378:8000:63bf:f7f7:f7f7", Public}, // Teredo with public client 8.8.8.8 stays its IPv4 class
		{"fe80::1%eth0", Forbidden},
	}
	for _, c := range cases {
		if got := Classify(netip.MustParseAddr(c.addr)); got != c.want {
			t.Errorf("Classify(%s) = %v, want %v", c.addr, got, c.want)
		}
	}
	if Classify(netip.Addr{}) != Forbidden {
		t.Error("invalid address must be forbidden")
	}
}

// Property: an IPv4 address and every IPv6 form that embeds it never classify as less strict than the IPv4.
func TestClassifyEmbeddedNeverWeaker(t *testing.T) {
	rapid.Check(t, func(t *rapid.T) {
		var v4 [4]byte
		for i := range v4 {
			v4[i] = rapid.Byte().Draw(t, "b")
		}
		a := netip.AddrFrom4(v4)
		base := Classify(a)
		forms := []netip.Addr{
			netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
			netip.AddrFrom16([16]byte{8: 0xff, 9: 0xff, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
			netip.AddrFrom16([16]byte{0: 0x00, 1: 0x64, 2: 0xff, 3: 0x9b, 12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}),
			netip.AddrFrom16([16]byte{0: 0x20, 1: 0x02, 2: v4[0], 3: v4[1], 4: v4[2], 5: v4[3]}),
			netip.AddrFrom16([16]byte{0: 0x20, 1: 0x01, 12: ^v4[0], 13: ^v4[1], 14: ^v4[2], 15: ^v4[3]}),
		}
		if v4 != [4]byte{} && v4 != [4]byte{0, 0, 0, 1} {
			forms = append(forms, netip.AddrFrom16([16]byte{12: v4[0], 13: v4[1], 14: v4[2], 15: v4[3]}))
		}
		for _, f := range forms {
			if got := Classify(f); got < base {
				t.Fatalf("%s (embeds %s, %v) classified %v", f, a, base, got)
			}
		}
	})
}

func FuzzClassify(f *testing.F) {
	f.Add([]byte{169, 254, 169, 254})
	f.Add([]byte{0x20, 0x01, 0, 0, 0x41, 0x36, 0xe3, 0x78, 0x80, 0, 0x63, 0xbf, 0x56, 0x01, 0x56, 0x01})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		c := Classify(a)
		if a.Is4In6() && Classify(a.Unmap()) > c {
			t.Fatalf("%s: mapped form weaker than %s", a, a.Unmap())
		}
		if err := CheckAddr(a, true); (err == nil) == (c == Forbidden) {
			t.Fatalf("%s: CheckAddr disagrees with class %v", a, c)
		}
	})
}
