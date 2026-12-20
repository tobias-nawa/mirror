// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// TokenOps are the operations behind the token calls, run with the operator of the host as the caller. Each checks
// its input and the permission, and each change writes its audit log entry in the transaction of the change. An
// error is one of the codes of an end frame, CodeInvalid for input that breaks a rule.
type TokenOps interface {
	CreateToken(ctx context.Context, by hostcall.Caller, args hostcall.TokenCreateArgs) (hostcall.TokenCreated,
		*hostcall.Error)
	ListTokens(ctx context.Context, by hostcall.Caller) ([]hostcall.TokenInfo, *hostcall.Error)
	RotateToken(ctx context.Context, by hostcall.Caller, id string) (hostcall.TokenCreated, *hostcall.Error)
	RevokeToken(ctx context.Context, by hostcall.Caller, id string) (hostcall.TokenRevoked, *hostcall.Error)
}

// TokenCalls returns the calls token.create, token.list, token.rotate, and token.revoke on ops. The item of create
// and rotate holds the new token: like every item it is sent once and never logged.
func TokenCalls(ops TokenOps) map[string]Call {
	return map[string]Call{
		hostcall.CallTokenCreate: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args hostcall.TokenCreateArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			return one[hostcall.TokenCreated](out)(ops.CreateToken(ctx, req.Caller, args))
		}},
		hostcall.CallTokenList: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args struct{}
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			list, cerr := ops.ListTokens(ctx, req.Caller)
			if cerr != nil {
				return 0, cerr
			}
			for _, t := range list {
				if err := out.Item(t); err != nil {
					return 0, internal()
				}
			}
			return hostcall.ExitOK, nil
		}},
		hostcall.CallTokenRotate: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args hostcall.TokenIDArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			return one[hostcall.TokenCreated](out)(ops.RotateToken(ctx, req.Caller, args.ID))
		}},
		// A revocation destroys a credential: it runs only with the confirmation of the operator.
		hostcall.CallTokenRevoke: {Confirm: true, Run: func(ctx context.Context, req Request, out *Out) (int,
			*hostcall.Error) {
			var args hostcall.TokenIDArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			return one[hostcall.TokenRevoked](out)(ops.RevokeToken(ctx, req.Caller, args.ID))
		}},
	}
}

// one returns a function that sends the result of an operation as the one item of the answer.
func one[T any](out *Out) func(T, *hostcall.Error) (int, *hostcall.Error) {
	return func(v T, cerr *hostcall.Error) (int, *hostcall.Error) {
		if cerr != nil {
			return 0, cerr
		}
		if err := out.Item(v); err != nil {
			return 0, internal()
		}
		return hostcall.ExitOK, nil
	}
}
