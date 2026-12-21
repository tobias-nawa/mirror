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

// UpdateCheckCall is the call update.check: it runs check, which reads the last result of the daily check or with
// now checks at once, and sends the result as one item. It exits with ExitAttention when the result needs a person:
// a newer version is offered, the check failed or refused the manifest, or the newest release is unknown, each of
// which is an active alert (docs/concepts/11-host-operation.md, Exit codes). It writes no audit log entry: a check
// changes no agreed state.
func UpdateCheckCall(check func(ctx context.Context, now bool) (hostcall.UpdateCheck, *hostcall.Error)) Call {
	return Call{Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args hostcall.UpdateCheckArgs
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		u, cerr := check(ctx, args.Now)
		if cerr != nil {
			return 0, cerr
		}
		if err := out.Item(u); err != nil {
			return 0, internal()
		}
		switch {
		case u.Outcome == "available", u.Outcome == "failed", u.Outcome == "refused", u.Freshness != "":
			return hostcall.ExitAttention, nil
		}
		return hostcall.ExitOK, nil
	}}
}
