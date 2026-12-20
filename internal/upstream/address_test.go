// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"bufio"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

var classNames = map[string]addrClass{"public": classPublic, "private": classPrivate, "forbidden": classForbidden}

func TestClassifyTable(t *testing.T) {
	f, err := os.Open(filepath.Join("testdata", "addresses.txt"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	n := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		fields := strings.Fields(line)
		want, ok := classNames[fields[len(fields)-1]]
		if len(fields) != 2 || !ok {
			t.Fatalf("bad line %q", line)
		}
		a, err := netip.ParseAddr(fields[0])
		if err != nil {
			t.Fatalf("bad address %q: %v", fields[0], err)
		}
		got, name := classify(a)
		if got != want {
			t.Errorf("classify(%s) = %d (%s), want %s", a, got, name, fields[1])
		}
		if got != classPublic && name == "" {
			t.Errorf("classify(%s) gives no reason", a)
		}
		n++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 100 {
		t.Fatalf("only %d addresses in the table", n)
	}
}

func TestClassifyInvalidAndZone(t *testing.T) {
	cases := []struct {
		name string
		addr netip.Addr
	}{
		{"zero value", netip.Addr{}},
		{"public address with a zone", netip.MustParseAddr("2606:4700:4700::1111").WithZone("eth0")},
		{"link local with a zone", netip.MustParseAddr("fe80::1").WithZone("eth0")},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := classify(tc.addr); got != classForbidden {
				t.Errorf("got %d, want forbidden", got)
			}
		})
	}
}

func TestReachPermits(t *testing.T) {
	cases := []struct {
		reach                        reach
		public, private, forbiddenOK bool
	}{
		{reachPublic, true, false, false},
		{reachPrivate, true, true, false},
		{reachPrivateOnly, false, true, false},
	}
	for _, tc := range cases {
		if got := tc.reach.permits(classPublic); got != tc.public {
			t.Errorf("reach %d, public: got %v", tc.reach, got)
		}
		if got := tc.reach.permits(classPrivate); got != tc.private {
			t.Errorf("reach %d, private: got %v", tc.reach, got)
		}
		if got := tc.reach.permits(classForbidden); got != tc.forbiddenOK {
			t.Errorf("reach %d, forbidden: got %v", tc.reach, got)
		}
	}
}

// FuzzClassify checks properties of the address check that must hold for every address, against the
// classification of the standard library.
func FuzzClassify(f *testing.F) {
	for _, s := range []string{
		"1.1.1.1", "127.0.0.1", "169.254.169.254", "100.100.100.200", "::1", "::ffff:127.0.0.1",
		"64:ff9b::7f00:1", "2002:7f00:1::1", "2001::1", "fd00:ec2::254", "fe80::1", "ff02::1", "2606:4700::1",
	} {
		f.Add(netip.MustParseAddr(s).AsSlice())
	}
	f.Add([]byte{10, 1, 2, 3})
	f.Add([]byte{192, 168, 1, 1})
	f.Fuzz(func(t *testing.T, b []byte) {
		a, ok := netip.AddrFromSlice(b)
		if !ok {
			return
		}
		class, name := classify(a)
		checkFuzzedClass(t, a, class, name)
	})
}

func checkFuzzedClass(t *testing.T, a netip.Addr, class addrClass, name string) {
	t.Helper()
	if class != classPublic && name == "" {
		t.Fatalf("%s: class %d without a reason", a, class)
	}
	if a.Is4In6() {
		if c4, _ := classify(a.Unmap()); c4 != class {
			t.Fatalf("%s: mapped form has class %d, IPv4 form %d", a, class, c4)
		}
	}
	if msg := stdlibDisagrees(a.Unmap(), class); msg != "" {
		t.Fatalf("%s: %s", a, msg)
	}
	if class == classPublic && nat64Prefix.Contains(a) {
		b := a.As16()
		if c4, _ := classify(netip.AddrFrom4([4]byte{b[12], b[13], b[14], b[15]})); c4 != classPublic {
			t.Fatalf("%s: NAT64 form of a non-public address is public", a)
		}
	}
}

// stdlibDisagrees compares the class of u with the predicates of net/netip.
func stdlibDisagrees(u netip.Addr, class addrClass) string {
	never := u.IsLoopback() || u.IsLinkLocalUnicast() || u.IsLinkLocalMulticast() || u.IsMulticast() ||
		u.IsInterfaceLocalMulticast() || u.IsUnspecified()
	switch {
	case never && class != classForbidden:
		return "loopback, link local, multicast, or unspecified, but not forbidden"
	case class == classPublic && (u.IsPrivate() || !u.IsGlobalUnicast()):
		return "public, but net/netip says private or not global unicast"
	case class == classPrivate && !u.IsPrivate() && !v4(100, 64, 0, 0, 10).Contains(u):
		return "private, but neither RFC 1918, RFC 4193, nor RFC 6598"
	}
	return ""
}
