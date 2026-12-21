// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package web

import (
	"bytes"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
)

// maxAnswer bounds what the recorder keeps of an answer of the core. Its texts are one line each.
const maxAnswer = 4 << 10

// recorder keeps the answer of the login of the core, so that a failure becomes a line on the login page.
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func newRecorder() *recorder { return &recorder{header: http.Header{}, status: http.StatusOK} }

func (r *recorder) Header() http.Header { return r.header }

func (r *recorder) WriteHeader(status int) { r.status = status }

func (r *recorder) Write(p []byte) (int, error) {
	if room := maxAnswer - r.body.Len(); room > 0 {
		r.body.Write(p[:min(len(p), room)])
	}
	return len(p), nil
}

// copyTo sends the recorded answer as it is.
func (r *recorder) copyTo(w http.ResponseWriter) {
	h := w.Header()
	for k, v := range r.header {
		h[k] = v
	}
	w.WriteHeader(r.status)
	_, _ = w.Write(r.body.Bytes())
}

// coreWait is the text of a login that failed and makes the account wait (internal/auth, WaitError).
const coreWait = "login failed: %d failures; next try in %d s"

// coreText is a fixed text of the login of the core with the key of its line and its status codes.
type coreText struct {
	key      string
	statuses []int
}

// coreTexts are the fixed texts of the login of the core (internal/service, weblogin.go). A test at internal/ logs in
// through the core, so a changed text fails it.
var coreTexts = map[string]coreText{
	"login failed: wrong user name or password": {"login.wrong", []int{http.StatusUnauthorized}},
	"login failed: this account has no admin role; use the user web UI": {"login.no-admin-role",
		[]int{http.StatusForbidden}},
	"login failed: the role of this account is unknown to this version of mirror; ask an admin": {
		"login.unknown-role", []int{http.StatusForbidden}},
	"too many failed logins from this address; retry later": {"login.address-locked",
		[]int{http.StatusTooManyRequests}},
	"mirror cannot check the login now; retry later": {"login.unavailable",
		[]int{http.StatusServiceUnavailable, http.StatusInternalServerError}},
	"the login form cannot be read": {"login.form-unreadable", []int{http.StatusBadRequest}},
}

// failure is a failed login as the login page shows it.
type failure struct {
	msg  Message
	wait *Message
	// noAdmin is the refused login of an account without an admin role on the admin port.
	noAdmin bool
}

// loginFailure maps an answer of the login of the core to its line. It reports false for any other answer.
func loginFailure(status int, body string) (failure, bool) {
	text := strings.TrimSuffix(body, "\n")
	if c, ok := coreTexts[text]; ok {
		if !slices.Contains(c.statuses, status) {
			return failure{}, false
		}
		return failure{msg: Message{Key: c.key}, noAdmin: c.key == "login.no-admin-role"}, true
	}
	var count, seconds int
	if status != http.StatusTooManyRequests {
		return failure{}, false
	}
	if n, err := fmt.Sscanf(text, coreWait, &count, &seconds); n != 2 || err != nil ||
		fmt.Sprintf(coreWait, count, seconds) != text {
		return failure{}, false
	}
	c, s := strconv.Itoa(count), strconv.Itoa(seconds)
	return failure{msg: Message{Key: "login.wait", Args: []string{"count", c, "seconds", s}},
		wait: &Message{Key: "login.disabled-for", Args: []string{"seconds", s}}}, true
}
