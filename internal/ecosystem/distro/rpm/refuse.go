// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package rpm

import (
	"github.com/tobias-nawa/mirror/internal/ecosystem"
	"github.com/tobias-nawa/mirror/internal/ecosystem/distro"
)

// Refuse returns the answer for a block or an error: plain text, "<code>: <message>". dnf tries the next base URL of
// a repository after any failed download and reports the status when none is left; a block gets 403.
func (a *Adapter) Refuse(_ ecosystem.Request, code, message string) ecosystem.Reply {
	return distro.Reply(code, message)
}
