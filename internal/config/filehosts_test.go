// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import (
	"slices"
	"testing"
)

const filePair = "upstream_file_hosts_reason = \"our CDN\"\nupstream_file_hosts_owner = \"bob\"\n"

func TestLoadFileHosts(t *testing.T) {
	s, err := Load("m.toml", []byte("version = 1\n"+npmMirror+
		"upstream_file_hosts = [\"files.example.com\", \"cdn.example.net\"]\n"+filePair))
	if err != nil {
		t.Fatal(err)
	}
	m := s.Mirrors["m"]
	if !slices.Equal(m.UpstreamFileHosts, []string{"files.example.com", "cdn.example.net"}) ||
		m.UpstreamFileHostsReason != "our CDN" || m.UpstreamFileHostsOwner != "bob" {
		t.Errorf("mirror = %+v", m)
	}
	s, err = Load("m.toml", []byte("version = 1\n"+npmMirror+"upstream_file_hosts = []\n"))
	if err != nil || len(s.Mirrors["m"].UpstreamFileHosts) != 0 {
		t.Errorf("an empty list: %v", err)
	}
}

func TestLoadFileHostsFindings(t *testing.T) {
	runLoadCases(t, []loadCase{
		{"without the pair", npmMirror + "upstream_file_hosts = [\"files.example.com\"]",
			"mirrors.m.upstream_file_hosts " + openedWithout + "upstream_file_hosts_reason"},
		{"pair with an empty list", npmMirror + "upstream_file_hosts = []\n" + filePair,
			"upstream_file_hosts_reason is set and upstream_file_hosts does not open its default."},
		{"upper case", npmMirror + "upstream_file_hosts = [\"Files.example.com\"]\n" + filePair,
			"upstream_file_hosts must hold host names in lower case"},
		{"with a scheme", npmMirror + "upstream_file_hosts = [\"https://files.example.com\"]\n" + filePair,
			"upstream_file_hosts must hold host names in lower case"},
		{"with a port", npmMirror + "upstream_file_hosts = [\"files.example.com:443\"]\n" + filePair,
			"upstream_file_hosts must hold host names in lower case"},
		{"twice", npmMirror + "upstream_file_hosts = [\"a.example\", \"a.example\"]\n" + filePair,
			"upstream_file_hosts names a host twice."},
		{"not a list", npmMirror + "upstream_file_hosts = \"a.example\"\n" + filePair, "upstream_file_hosts"},
	})
}
