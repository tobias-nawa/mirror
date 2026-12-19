// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"errors"
	"net/url"
	"strings"
)

// logErr is the text of err for the log. The URL of a *url.Error loses its query, its fragment, and its user
// information: an upstream or a file URL of the metadata can carry a signature or a token there.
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
	return msg
}
