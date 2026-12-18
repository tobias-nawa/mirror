// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"strings"
	"testing"
	"time"
)

func TestParseDuration(t *testing.T) {
	for _, c := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"0", 0, true}, {"0m", 0, true}, {"1m", time.Minute, true}, {"24h", day, true}, {"3d", 3 * day, true},
		{"", 0, false}, {"d", 0, false}, {"3", 0, false}, {"3s", 0, false}, {"1.5h", 0, false}, {"-1d", 0, false},
		{"+1d", 0, false}, {"03d", 0, false}, {"1 d", 0, false}, {"1D", 0, false}, {"3dm", 0, false},
		{"106752d", 0, false}, {"106751d", 106751 * day, true}, {strings.Repeat("9", 19) + "m", 0, false},
	} {
		got, ok := parseDuration(c.in)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for d, want := range map[time.Duration]string{
		0: "0", time.Minute: "1m", 90 * time.Minute: "90m", 36 * time.Hour: "36h", 7 * day: "7d", time.Second: "1s",
	} {
		if got := formatDuration(d); got != want {
			t.Errorf("formatDuration(%v) = %q, want %q", d, got, want)
		}
	}
}

func TestParseSize(t *testing.T) {
	for _, c := range []struct {
		in   string
		want Size
		ok   bool
	}{
		{"1MB", mB, true}, {"50GB", 50 * gB, true}, {"2TB", 2000 * gB, true}, {"1MiB", 1 << 20, true},
		{"1GiB", 1 << 30, true}, {"1TiB", 1 << 40, true}, {"0MB", 0, true},
		{"", 0, false}, {"1", 0, false}, {"1kB", 0, false}, {"1mb", 0, false}, {"1.5GB", 0, false},
		{"GB", 0, false}, {"1 GB", 0, false}, {"9999999TiB", 0, false}, {"1iB", 0, false},
	} {
		got, ok := parseSize(c.in)
		if ok != c.ok || ok && got != c.want {
			t.Errorf("parseSize(%q) = %v, %v; want %v, %v", c.in, got, ok, c.want, c.ok)
		}
	}
	for z, want := range map[Size]string{
		50 * gB: "50GB", 500 * miB: "500MiB", 2000 * gB: "2TB", 1 << 40: "1TiB", 1 << 30: "1GiB", 1500 * mB: "1500MB",
		7: "7B",
	} {
		if got := z.String(); got != want {
			t.Errorf("Size(%d).String() = %q, want %q", int64(z), got, want)
		}
	}
}

func TestParsePercentAndTime(t *testing.T) {
	for in, ok := range map[string]bool{"0%": true, "99%": true, "100%": false, "10": false, "%": false, "-1%": false,
		"05%": false} {
		if _, got := parsePercent(in); got != ok {
			t.Errorf("parsePercent(%q) ok = %v, want %v", in, got, ok)
		}
	}
	for in, ok := range map[string]bool{"2026-12-19T00:00:00Z": true, "2026-12-19T00:00:00+01:00": true,
		"2026-12-19T00:00:00": false, "2026-12-19": false, "never": false} {
		if _, got := parseTime(in); got != ok {
			t.Errorf("parseTime(%q) ok = %v, want %v", in, got, ok)
		}
	}
}

func TestParseAddresses(t *testing.T) {
	for in, ok := range map[string]bool{"127.0.0.1": true, "::1": true, "0.0.0.0": true, "::ffff:192.0.2.1": false,
		"::ffff:0.0.0.0": false,
		"localhost":      false, "127.0.0.1:80": false, "[::1]": false, "fe80::1%eth0": false, "": false, "1.2.3": false} {
		if _, got := parseAddr(in); got != ok {
			t.Errorf("parseAddr(%q) ok = %v, want %v", in, got, ok)
		}
	}
	for in, ok := range map[string]bool{"192.0.2.5": true, "192.0.2.0/28": true, "2001:db8::/32": true,
		"198.0.0.0/8": true, "192.0.2.5/28": false, "192.0.2.0/33": false, "fe80::%eth0/64": false, "proxy": false,
		"0.0.0.0/0": false, "::/0": false, "8.0.0.0/7": false, "2001::/31": false, "::ffff:192.0.2.0/120": false,
		"::ffff:192.0.2.5": false} {
		if _, msg := parseProxy(in); (msg == "") != ok {
			t.Errorf("parseProxy(%q) = %q, want ok %v", in, msg, ok)
		}
	}
}

func TestNames(t *testing.T) {
	for in, ok := range map[string]bool{"a": true, "mirror.example.com": true, "a-b.c": true, "": false, "-a": false,
		"a-": false, "a..b": false, "a_b": false, "a.": false, strings.Repeat("a.", 127) + "a": false} {
		if got := validHostName(in); got != ok {
			t.Errorf("validHostName(%q) = %v, want %v", in, got, ok)
		}
	}
	for in, ok := range map[string]bool{"a": true, "a-b": true, "0": true, "1a": true, "": false, "-": false,
		"a-": false, "A": false, "-a": false, "a_b": false, strings.Repeat("a", 63): true, strings.Repeat("a", 64): false} {
		if got := validMirrorName(in); got != ok {
			t.Errorf("validMirrorName(%q) = %v, want %v", in, got, ok)
		}
	}
	for in, ok := range map[string]bool{"1.2.3": true, "v0.0.0-20260101-abcdef": true, "1!2.0rc1": true,
		"sha256:abc": true, "1.0+build": true, "": false, "1.*": false, ">=1": false, "1 2": false, "[1,2)": false,
		"^1": false, "~1": false, "1|2": false, strings.Repeat("1", 257): false} {
		if got := validVersion(in); got != ok {
			t.Errorf("validVersion(%q) = %v, want %v", in, got, ok)
		}
	}
	for _, c := range []struct {
		in     string
		prefix bool
		ok     bool
	}{
		{"left-pad", false, true}, {"@scope/name", false, true}, {"g:a", false, true}, {"a*", true, true},
		{"a*", false, false}, {"*", true, false}, {"a*b", true, false}, {"a**", true, false}, {"a b", false, false},
		{"", false, false},
	} {
		if got := validName(c.in, c.prefix); got != c.ok {
			t.Errorf("validName(%q, %v) = %v, want %v", c.in, c.prefix, got, c.ok)
		}
	}
	if validPath("a\x00b") || validPath("") || !validPath("a/b") {
		t.Errorf("validPath accepts a control character or the empty path")
	}
	if !isASCII("left-pad") || isASCII("l\u0435ft-pad") {
		t.Errorf("isASCII does not find a Cyrillic letter")
	}
}

func TestParseSecretRef(t *testing.T) {
	abs := absPath()
	for _, c := range []struct {
		in, want, msg string
	}{
		{"env:MIRROR_OIDC_CLIENT_SECRET", "env:MIRROR_OIDC_CLIENT_SECRET", ""},
		{"env:_X1", "env:_X1", ""},
		{"file:" + abs, "file:" + abs, ""},
		{"env:", "", "must name an environment variable"},
		{"env:1X", "", "must name an environment variable"},
		{"env:lower", "", "must name an environment variable"},
		{"env:A-B", "", "must name an environment variable"},
		{"file:", "", "must name an absolute path"},
		{"file:relative/path", "", "must name an absolute path"},
		{"hunter2", "", "must be a reference (file: or env:)"},
		{"", "", "must be a reference (file: or env:)"},
		{"ENV:X", "", "must be a reference"},
	} {
		ref, msg := parseSecretRef(c.in)
		if ref.String() != c.want || !strings.Contains(msg, c.msg) || (c.msg == "") != (msg == "") {
			t.Errorf("parseSecretRef(%q) = %q, %q; want %q, %q", c.in, ref, msg, c.want, c.msg)
		}
	}
	if (SecretRef{}).IsSet() || (SecretRef{}).String() != "" {
		t.Errorf("the zero SecretRef is set")
	}
	text, _ := SecretRef{Kind: "env", Target: "X"}.MarshalText()
	if string(text) != "env:X" {
		t.Errorf("MarshalText = %q", text)
	}
}

func TestQuoteAll(t *testing.T) {
	for _, c := range []struct {
		in   []string
		want string
	}{{[]string{"a"}, `"a"`}, {[]string{"a", "b"}, `"a" or "b"`}, {[]string{"a", "b", "c"}, `"a", "b", or "c"`}} {
		if got := quoteAll(c.in, "or"); got != c.want {
			t.Errorf("quoteAll(%v) = %q, want %q", c.in, got, c.want)
		}
	}
}
