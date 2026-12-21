// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

import "sync/atomic"

// Live holds the settings in force of a running mirror. A reader takes them with Load once per request and never
// changes them. A reload checks a whole new Settings first and then puts it in force with Store in one step, so a
// request sees either the old settings or the new ones, never a part of each (docs/concepts/07-configuration.md,
// Reload).
type Live struct{ p atomic.Pointer[Settings] }

// NewLive returns a Live that holds s.
func NewLive(s *Settings) *Live {
	l := &Live{}
	l.p.Store(s)
	return l
}

// Load returns the settings in force. The caller must not change them.
func (l *Live) Load() *Settings { return l.p.Load() }

// Store puts s in force. The caller must not change s afterwards.
func (l *Live) Store(s *Settings) { l.p.Store(s) }
