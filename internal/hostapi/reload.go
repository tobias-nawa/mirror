// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// Reloaded is the result of a reload: the head and one change for each key that it counts.
type Reloaded struct {
	Head    hostcall.ConfigReloadHead
	Changes []hostcall.ConfigChange
}

// ConfigOps runs the reload of the config file with the operator of the host as the caller. A reload that changes
// the running mirror writes its audit log entry before the change is in force. An error is one of the codes of an
// end frame: CodeInvalid for a finding of the file, CodeRestartNeeded for a key that needs a restart. With
// CodeRestartNeeded, Reloaded holds the keys that need it.
type ConfigOps interface {
	ReloadConfig(ctx context.Context, by hostcall.Caller, args hostcall.ConfigReloadArgs) (Reloaded, *hostcall.Error)
}

// ReloadCall is the call config.reload on ops. It sends the head and the changes of the result as items, also
// before an end frame with CodeRestartNeeded, so the command can name the keys. A reload needs no confirmation: it
// applies what the operator wrote into the file.
func ReloadCall(ops ConfigOps) Call {
	return Call{Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args hostcall.ConfigReloadArgs
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		res, cerr := ops.ReloadConfig(ctx, req.Caller, args)
		if cerr != nil && cerr.Code != hostcall.CodeRestartNeeded {
			return 0, cerr
		}
		res.Head.Keys = len(res.Changes)
		if err := out.Item(res.Head); err != nil {
			return 0, internal()
		}
		for _, c := range res.Changes {
			if err := out.Item(c); err != nil {
				return 0, internal()
			}
		}
		if cerr != nil {
			return 0, cerr
		}
		return hostcall.ExitOK, nil
	}}
}
