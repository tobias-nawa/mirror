// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"strconv"
	"time"
)

// Age writes a duration in the short form of docs/concepts/13-languages.md, "Dates, times, numbers, and sizes": the
// two largest units of days, hours, and minutes, rounded down, and a smaller part that is 0 left out, such as
// "1 d 6 h", "3 d", "5 h 20 min", or "45 min". A negative duration is 0 min.
func Age(tx Text, d time.Duration) string {
	d = max(d, 0)
	days, hours, minutes := int64(d/(24*time.Hour)), int64(d%(24*time.Hour)/time.Hour), int64(d%time.Hour/time.Minute)
	n := strconv.FormatInt
	switch {
	case days > 0 && hours > 0:
		return tx.T("unit.age", map[string]string{"days": n(days, 10), "hours": n(hours, 10)})
	case days > 0:
		return tx.T("unit.age-d", map[string]string{"days": n(days, 10)})
	case hours > 0 && minutes > 0:
		return tx.T("unit.age-h-min", map[string]string{"hours": n(hours, 10), "minutes": n(minutes, 10)})
	case hours > 0:
		return tx.T("unit.age-h", map[string]string{"hours": n(hours, 10)})
	}
	return tx.T("unit.age-min", map[string]string{"minutes": n(minutes, 10)})
}

// UTC writes a time as an ISO date and a 24-hour time in UTC, such as "2026-12-18 21:05 UTC": every time on a page
// is UTC, in every language, so it names the same moment as the audit log (docs/concepts/13-languages.md).
func UTC(tx Text, t time.Time) string {
	t = t.UTC()
	return tx.T("common.time-utc", map[string]string{"date": t.Format(time.DateOnly), "time": t.Format("15:04")})
}

// ParseDuration reads a duration in the form of the config file, such as "3d" or "12h": a whole number and one of
// the units d, h, m, s.
func ParseDuration(s string) (time.Duration, bool) {
	units := map[byte]time.Duration{'d': 24 * time.Hour, 'h': time.Hour, 'm': time.Minute, 's': time.Second}
	if len(s) < 2 {
		return 0, false
	}
	n, err := strconv.ParseInt(s[:len(s)-1], 10, 32)
	unit, ok := units[s[len(s)-1]]
	if err != nil || !ok || n < 0 {
		return 0, false
	}
	return time.Duration(n) * unit, true
}
