// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"net/http"
	"testing"
)

// FuzzLoginFailure checks that any answer maps to a known line or to none, and that only a 429 makes the button
// wait.
func FuzzLoginFailure(f *testing.F) {
	f.Add(429, "login failed: 6 failures; next try in 60 s\n")
	f.Add(401, "login failed: wrong user name or password\n")
	f.Add(429, "login failed: -1 failures; next try in 99999999999999999999 s")
	f.Add(403, "")
	f.Fuzz(func(t *testing.T, status int, body string) {
		fail, ok := loginFailure(status, body)
		if !ok {
			return
		}
		if fail.msg.Key == "" || (fail.wait != nil && status != http.StatusTooManyRequests) {
			t.Errorf("loginFailure(%d, %q) = %+v", status, body, fail)
		}
	})
}
