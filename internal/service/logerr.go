// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"github.com/tobias-nawa/mirror/internal/auth"
)

// logText removes CR and LF from a value that came with a request or from an upstream, so it cannot start a line
// of its own in a text log.
func logText(s string) string {
	return strings.ReplaceAll(strings.ReplaceAll(s, "\r", ""), "\n", "")
}

// authFailure names the cause of a failed token check with a fixed text: the error itself can carry what the
// client sent.
func authFailure(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "time limit"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, auth.ErrUnavailable):
		return "database unavailable"
	}
	return "unknown"
}

// logErr is the text of err for the log, without CR and LF. The URL of a *url.Error loses its query, its
// fragment, and its user information: an upstream or a file URL of the metadata can carry a signature or a token
// there.
func logErr(err error) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	var ue *url.Error
	for errors.As(err, &ue) {
		safe := "<url>"
		if u, perr := url.Parse(ue.URL); perr == nil {
			u.RawQuery, u.ForceQuery, u.Fragment, u.RawFragment, u.User = "", false, "", "", nil
			safe = u.String()
		}
		if ue.URL != "" {
			msg = strings.ReplaceAll(msg, ue.URL, safe)
		}
		err = ue.Err
	}
	return logText(msg)
}
