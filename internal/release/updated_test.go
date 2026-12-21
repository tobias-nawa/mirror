// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package release

import (
	"strings"
	"testing"
	"time"
)

func TestUpdated(t *testing.T) {
	u := Updated{From: "v0.4.1", To: "v0.4.2", Pinned: true, Time: now, Account: `HOST\Jane Doe`}
	b, err := u.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	got, err := ParseUpdated(b)
	if err != nil || got != u {
		t.Fatalf("%+v %v", got, err)
	}
	for name, data := range map[string]string{
		"too large":     strings.Repeat(" ", maxUpdated+1),
		"not json":      "x",
		"unknown field": `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":"a","x":1}`,
		"two objects":   `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":"a"}{}`,
		"bad version":   `{"from":"v0.4.1","to":"latest","time":"2026-12-21T12:00:00Z","account":"a"}`,
		"control":       `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":"a\u0007"}`,
		"format char":   `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":"a\u202e"}`,
		"long":          `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":"` + strings.Repeat("a", 257) + `"}`,
		"no account":    `{"from":"v0.4.1","to":"v0.4.2","time":"2026-12-21T12:00:00Z","account":""}`,
		"no time":       `{"from":"v0.4.1","to":"v0.4.2","account":"a"}`,
	} {
		if _, err := ParseUpdated([]byte(data)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (Updated{To: "x"}).Marshal(); err == nil {
		t.Error("Marshal of a broken value")
	}
	far := u
	far.Time = time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)
	if _, err := far.Marshal(); err == nil {
		t.Error("Marshal of a year that JSON cannot hold")
	}
	if !plainField("") || plainField("\xff") {
		t.Error("plainField")
	}
	if CheckTag("v1.2.3-rc.1") != nil || CheckTag("1.2.3") == nil {
		t.Error("CheckTag")
	}
}

func TestCheckWith(t *testing.T) {
	r := newRelease(t)
	k := Keys{Release: r.keys.release, Timestamp: r.keys.timestamp}
	m := manifestText("v0.4.2", 17)
	if _, err := CheckWith(k, r.input(r.main, m, 17, now), State{}, Request{Now: now}); err != nil {
		t.Error(err)
	}
	if _, err := CheckWith(Keys{}, r.input(r.main, m, 17, now), State{}, Request{Now: now.Add(time.Hour)}); err == nil {
		t.Error("no keys passed")
	}
}
