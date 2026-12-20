// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// StatusCall is the call status: it reads the state of the node with state and sends it as one item. It changes
// nothing and writes no audit log entry.
func StatusCall(state func(context.Context) (hostcall.Status, error)) Call {
	return Call{Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args struct{}
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		s, err := state(ctx)
		if err != nil {
			return 0, internal()
		}
		if err := out.Item(s); err != nil {
			return 0, internal()
		}
		return hostcall.ExitOK, nil
	}}
}
