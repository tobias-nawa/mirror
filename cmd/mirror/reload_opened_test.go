// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/store"
)

// opener returns the reason and owner keys of key in a mirror table.
func opener(key, owner string) string {
	return key + "_reason = \"why " + key + "\"\n" + key + "_owner = \"" + owner + "\"\n"
}

// release is a [[malware_releases]] entry of the mirror npmjs for version.
func release(version string) string {
	return "\n[policy]\nallow_malware_release = true\nallow_malware_release_reason = \"false reports\"\n" +
		"allow_malware_release_owner = \"alice\"\n[[malware_releases]]\nmirror = \"npmjs\"\npackage = \"undici\"\n" +
		"version = \"" + version + "\"\nowner = \"alice\"\nreason = \"a fix\"\nexpires = \"2099-01-01T00:00:00Z\"\n"
}

// privateHost is a second mirror whose upstream is on a private address.
func privateHost(host string) string {
	return "\n[mirrors.lab]\ntype = \"npm\"\nupstream = \"https://" + host + "/\"\nupstream_private_host = \"" +
		host + "\"\n" + opener("upstream_private_host", "bob")
}

func namespaces(list string) string {
	return "\n[types.npm]\nprivate_namespaces = [\"@x/*\", \"@y/*\"]\n[mirrors.npmjs.policy]\n" +
		"serve_private_namespaces = " + list + "\n" + opener("serve_private_namespaces", "bob")
}

// TestReloadOpensAnew checks that a reload that changes what a setting opens counts as an opener of its own, as a
// start does (decision 0029): a config.reload entry with the mirror, the key, and the value, and the alert
// default-opened with the setting and the mirror. A change of the reason or the owner alone opens nothing new.
func TestReloadOpensAnew(t *testing.T) {
	t.Parallel()
	for _, c := range []struct {
		name, before, after, key, mirror string
	}{
		{"replaced release", release("8.14.1"), release("8.14.2"), "malware_releases[0]", "npmjs"},
		{"wider namespaces", namespaces(`["@x/*"]`), namespaces(`["@x/*", "@y/*"]`),
			"mirrors.npmjs.policy.serve_private_namespaces", "npmjs"},
		{"wider file hosts", "upstream_file_hosts = [\"files.example\"]\n" + opener("upstream_file_hosts", "bob"),
			"upstream_file_hosts = [\"files.example\", \"more.example\"]\n" + opener("upstream_file_hosts", "bob"),
			"mirrors.npmjs.upstream_file_hosts", "npmjs"},
		{"other private host", privateHost("a.example"), privateHost("b.example"), "mirrors.lab.upstream_private_host",
			"lab"},
		{"proxy to plain HTTP", "\n[user]\ntls = \"proxy\"\ntrusted_proxies = [\"::1\"]\n",
			"\n[user]\ntls = \"off\"\n", "user.tls", ""},
	} {
		t.Run(c.name, func(t *testing.T) {
			// The upstream clients of the configuration: the fake registry serves only the mirror npmjs. No test
			// request reaches them.
			r, path, write := reloadMirror(t, c.before, func(o *startOptions) { o.upstreams = nil })
			write(c.after)
			logged := len(r.stderr.String())
			mustReload(t, path)
			got := openedEntries(t, r)
			var opened []reloadLine
			for _, l := range got {
				if l.note("key") == c.key {
					opened = append(opened, l)
				}
			}
			if len(opened) != 1 || opened[0].Mirror != c.mirror || opened[0].note("value") == "" &&
				!strings.HasPrefix(c.key, "malware_releases") {
				t.Fatalf("opened entries %+v, want one for %s", got, c.key)
			}
			checkLocalActor(t, opened[0].auditLine)
			alert := "alert=" + alertDefaultOpened + " setting=" + c.key
			if c.mirror != "" {
				alert += " mirror=" + c.mirror
			}
			if tail := r.stderr.String()[logged:]; !strings.Contains(tail, alert) {
				t.Errorf("the log after the reload has no %q:\n%s", alert, tail)
			}
		})
	}
}

func TestReloadOwnerOpensNothing(t *testing.T) {
	t.Parallel()
	r, path, write := reloadMirror(t, "upstream_file_hosts = [\"files.example\"]\n"+
		opener("upstream_file_hosts", "bob"))
	write("upstream_file_hosts = [\"files.example\"]\n" + opener("upstream_file_hosts", "carol"))
	logged := len(r.stderr.String())
	mustReload(t, path)
	if got := openedEntries(t, r); len(got) != 0 {
		t.Errorf("opened entries %+v, want none", got)
	}
	if strings.Contains(r.stderr.String()[logged:], "alert="+alertDefaultOpened) {
		t.Error("a new owner raised the alert again")
	}
}

// mirrorOf returns the field mirror of an exported entry.
func mirrorOf(t *testing.T, line string) string {
	t.Helper()
	var e struct {
		Mirror string `json:"mirror"`
	}
	if err := json.Unmarshal([]byte(line), &e); err != nil {
		t.Fatal(err)
	}
	return e.Mirror
}

// TestReloadRefusesAnotherMirrorType checks that a reload that gives a mirror another package type is refused while
// entries of the database were added on it for the old type: the finding names the entry ids, the exit code is 1,
// and the mirror keeps its type. Without the entries, the same file reloads.
func TestReloadRefusesAnotherMirrorType(t *testing.T) {
	t.Parallel()
	second := func(typ string) string {
		return "\n[mirrors.second]\ntype = \"" + typ + "\"\nupstream = \"https://registry.example/simple/\"\n"
	}
	// The upstream clients of the configuration; no test request reaches them.
	r, path, write := reloadMirror(t, second("npm"), func(o *startOptions) { o.upstreams = nil })
	var added store.PolicyEntry
	err := r.n.st.WriteAgreed(context.Background(), func(a *store.Agreed) (err error) {
		added, err = a.AddPolicyEntry(context.Background(), store.DenyEntries, store.PolicyEntry{Level: store.LevelMirror,
			Scope: "second", Type: "npm", Package: "evil-pkg", Reason: "malware", CreatedBy: "local:test",
			CreatedAt: time.Now()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	write(second("pypi"))
	for _, args := range [][]string{{"config", "reload", "--check"}, {"config", "reload"}} {
		code, out, errOut := cli(append(args, "--config", path)...)
		want := fmt.Sprintf("deny entry %d on mirror second (type npm, the mirror is pypi)", added.ID)
		if code != exitFail || out != "" || !strings.Contains(errOut, want) {
			t.Errorf("%v = %d, %q, %q; want 1 and %q", args, code, out, errOut, want)
		}
	}
	if got := r.n.settings().Mirrors["second"].Type; got != "npm" {
		t.Errorf("the mirror has the type %q after a refused reload", got)
	}
	err = r.n.st.WriteAgreed(context.Background(), func(a *store.Agreed) error {
		return a.RemovePolicyEntry(context.Background(), store.DenyEntries, added.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
	mustReload(t, path, "--yes")
}
