// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package updatecheck

import (
	"context"
	"math/rand/v2"
	"time"
)

const minutesPerDay = 24 * 60

// PickMinute returns a random minute of the day. Each node picks its own at start, so the nodes of the world do not
// ask the release page at the same minute.
func PickMinute() int {
	return rand.IntN(minutesPerDay)
}

// Next returns the next time after now at the minute of the day, UTC.
func Next(now time.Time, minute int) time.Time {
	now = now.UTC()
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	at := day.Add(time.Duration(minute) * time.Minute)
	if !at.After(now) {
		at = at.AddDate(0, 0, 1)
	}
	return at
}

// NextCheck returns the time of the next check of Run.
func (c *Checker) NextCheck() time.Time { return Next(c.o.Now(), c.o.Minute) }

// Run checks once a day at the minute of Options until ctx ends. A check while update.check is off is skipped, so a
// reload that turns it on takes effect at the next minute of the day. An error of a check is logged; the next day
// checks again.
func (c *Checker) Run(ctx context.Context) {
	for {
		wait := Next(c.o.Now(), c.o.Minute).Sub(c.o.Now())
		select {
		case <-ctx.Done():
			return
		case <-c.o.After(wait):
		}
		if !c.Enabled() {
			continue
		}
		if _, err := c.Once(ctx); err != nil && ctx.Err() == nil {
			c.o.Logger.Error("update check: the result was not stored", "error", err)
		}
	}
}
