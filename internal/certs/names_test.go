// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package certs

import (
	"slices"
	"strings"
	"testing"
)

func TestParseNames(t *testing.T) {
	label63 := strings.Repeat("a", 63)
	name253 := strings.Repeat(label63+".", 3) + strings.Repeat("b", 61)
	cases := []struct {
		name string
		in   []string
		want []string // normalized names; nil when an error is expected
		err  string
	}{
		{"defaults", []string{"localhost", "127.0.0.1", "::1"}, []string{"localhost", "127.0.0.1", "::1"}, ""},
		{"upper case", []string{"Mirror.Example.COM"}, []string{"mirror.example.com"}, ""},
		{"single label", []string{"mirror"}, []string{"mirror"}, ""},
		{"hyphens and digits", []string{"a-1.example", "1a.example"}, []string{"a-1.example", "1a.example"}, ""},
		{"ASCII form of an international name", []string{"xn--bcher-kva.example"}, []string{"xn--bcher-kva.example"}, ""},
		{"longest label and name", []string{label63 + ".example", name253}, []string{label63 + ".example", name253}, ""},
		{"IPv6 in long form", []string{"0:0:0:0:0:0:0:1"}, []string{"::1"}, ""},
		{"IPv4 mapped into IPv6", []string{"::ffff:192.0.2.1"}, []string{"192.0.2.1"}, ""},
		{"no names", nil, nil, "no names for the server certificate"},
		{"empty list", []string{}, nil, "no names for the server certificate"},
		{"empty name", []string{"localhost", ""}, nil, "empty name"},
		{"wildcard", []string{"*.example.com"}, nil, "is a wildcard"},
		{"wildcard inside", []string{"a*.example.com"}, nil, "is a wildcard"},
		{"space", []string{" localhost"}, nil, "only letters a to z"},
		{"underscore", []string{"a_b.example"}, nil, "only letters a to z"},
		{"not ASCII", []string{"b\u00fccher.example"}, nil, "only letters a to z"},
		{"URL", []string{"https://mirror.example"}, nil, "only letters a to z"},
		{"port", []string{"mirror.example:6477"}, nil, "only letters a to z"},
		{"trailing dot", []string{"mirror.example."}, nil, "ends with a dot"},
		{"empty label", []string{"mirror..example"}, nil, "1 to 63 characters"},
		{"leading dot", []string{".example"}, nil, "1 to 63 characters"},
		{"label too long", []string{label63 + "a.example"}, nil, "1 to 63 characters"},
		{"name too long", []string{name253 + "b"}, nil, "longer than 253 characters"},
		{"leading hyphen", []string{"-a.example"}, nil, "starts or ends with a hyphen"},
		{"trailing hyphen", []string{"a-.example"}, nil, "starts or ends with a hyphen"},
		{"IPv4 out of range", []string{"192.0.2.256"}, nil, "the last label is all digits"},
		{"IPv4 with leading zero", []string{"192.0.2.01"}, nil, "the last label is all digits"},
		{"number", []string{"6477"}, nil, "the last label is all digits"},
		{"unspecified IPv4", []string{"0.0.0.0"}, nil, "is unspecified"},
		{"unspecified IPv6", []string{"::"}, nil, "is unspecified"},
		{"unspecified IPv4 mapped into IPv6", []string{"::ffff:0.0.0.0"}, nil, "is unspecified"},
		{"IPv6 with zone", []string{"fe80::1%eth0"}, nil, "has a zone"},
		{"duplicate host name", []string{"localhost", "LOCALHOST"}, nil, "listed twice"},
		{"duplicate address", []string{"::1", "0::1"}, nil, "listed twice"},
		{"duplicate mapped address", []string{"192.0.2.1", "::ffff:192.0.2.1"}, nil, "listed twice"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			set, err := parseNames(c.in)
			if c.err != "" {
				wantErr(t, err, c.err)
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !slices.Equal(set.all, c.want) {
				t.Errorf("got %v, want %v", set.all, c.want)
			}
			if len(set.dns)+len(set.ips) != len(set.all) {
				t.Errorf("%d host names and %d addresses for %d names", len(set.dns), len(set.ips), len(set.all))
			}
		})
	}
}

func TestNameErrorsAreASCII(t *testing.T) {
	_, err := parseNames([]string{"b\u00fccher\u202e.example"})
	if err == nil {
		t.Fatal("no error")
	}
	for _, r := range err.Error() {
		if r > 0x7e {
			t.Fatalf("error %q has a character outside ASCII", err)
		}
	}
}
