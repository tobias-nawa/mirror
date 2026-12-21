// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"testing"
	"time"
)

func TestAge(t *testing.T) {
	tx := fakeText{"en"}
	tests := []struct {
		d    time.Duration
		want string
	}{
		{30*time.Hour + 59*time.Minute, "en:unit.age days=1 hours=6"},
		{72*time.Hour + 30*time.Minute, "en:unit.age-d days=3"},
		{5*time.Hour + 20*time.Minute + 59*time.Second, "en:unit.age-h-min hours=5 minutes=20"},
		{12 * time.Hour, "en:unit.age-h hours=12"},
		{45*time.Minute + 59*time.Second, "en:unit.age-min minutes=45"},
		{30 * time.Second, "en:unit.age-min minutes=0"},
		{-time.Hour, "en:unit.age-min minutes=0"},
	}
	for _, tt := range tests {
		if got := Age(tx, tt.d); got != tt.want {
			t.Errorf("Age(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

func TestUTC(t *testing.T) {
	berlin := time.FixedZone("CET", 3600)
	at := time.Date(2026, 12, 18, 22, 5, 7, 0, berlin)
	if got := UTC(fakeText{"de"}, at); got != "de:common.time-utc date=2026-12-18 time=21:05" {
		t.Errorf("UTC = %q", got)
	}
	f := funcs(fakeText{"en"})
	if got := f["datetime"].(func(time.Time) string)(at); got != "2026-12-18T21:05:07Z" {
		t.Errorf("datetime = %q", got)
	}
	if got := f["utc"].(func(time.Time) string)(at); got != "en:common.time-utc date=2026-12-18 time=21:05" {
		t.Errorf("utc = %q", got)
	}
	if got := f["age"].(func(time.Duration) string)(time.Hour); got != "en:unit.age-h hours=1" {
		t.Errorf("age = %q", got)
	}
}

func TestParseDuration(t *testing.T) {
	for s, want := range map[string]time.Duration{"3d": 72 * time.Hour, "12h": 12 * time.Hour, "5m": 5 * time.Minute,
		"9s": 9 * time.Second} {
		if got, ok := ParseDuration(s); !ok || got != want {
			t.Errorf("ParseDuration(%q) = %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"", "d", "3w", "-1d", "xd"} {
		if _, ok := ParseDuration(s); ok {
			t.Errorf("ParseDuration(%q) is ok", s)
		}
	}
}
