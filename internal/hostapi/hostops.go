// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// HostOps are the operations behind the calls of issue #100 that have service logic today: the export of the audit
// log and the sessions (docs/concepts/11-host-operation.md, The command list). They run with the operator of the
// host as the caller; an error is one of the codes of an end frame.
type HostOps interface {
	// ExportAudit sends each line of the export to emit as it is read, so an export needs no memory for its range.
	ExportAudit(ctx context.Context, by hostcall.Caller, args hostcall.AuditExportArgs,
		emit func(hostcall.AuditLine) error) *hostcall.Error
	ListSessions(ctx context.Context, by hostcall.Caller, args hostcall.SessionListArgs) ([]hostcall.SessionInfo,
		*hostcall.Error)
	EndSession(ctx context.Context, by hostcall.Caller, ref string) (hostcall.SessionEnded, *hostcall.Error)
	// ListAlerts sends each active alert to emit, the newest first.
	ListAlerts(ctx context.Context, by hostcall.Caller, emit func(hostcall.AlertInfo) error) *hostcall.Error
	// AckAlerts acknowledges the alerts of args with the operator as the person, and returns one outcome per id.
	AckAlerts(ctx context.Context, by hostcall.Caller, args hostcall.AlertAckArgs) ([]hostcall.AlertAcked,
		*hostcall.Error)
	// ListBlocked hands the latest recorded block of each version to emit, the newest first.
	ListBlocked(ctx context.Context, by hostcall.Caller, args hostcall.BlockedListArgs,
		emit func(hostcall.BlockedInfo) error) *hostcall.Error
	// ShowCache returns the use of the cache against its limits: the whole cache first, then each mirror.
	ShowCache(ctx context.Context, by hostcall.Caller, args hostcall.CacheShowArgs) ([]hostcall.CacheUse,
		*hostcall.Error)
	// ListQuarantine hands each file in quarantine to emit, the latest moved first.
	ListQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineListArgs,
		emit func(hostcall.QuarantineInfo) error) *hostcall.Error
	GetQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (hostcall.QuarantineInfo,
		*hostcall.Error)
	// DeleteQuarantine removes the file of args from quarantine, if it still has the ETag of args.
	DeleteQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (
		hostcall.QuarantineDeleted, *hostcall.Error)
}

// HostCalls returns the calls audit.export, session.list, session.end, alert.list, alert.acknowledge, blocked.list,
// cache.show, quarantine.list, quarantine.get, and quarantine.delete on ops.
func HostCalls(ops HostOps) map[string]Call {
	return map[string]Call{
		hostcall.CallAuditExport: {Run: streamCall(ops.ExportAudit)},
		hostcall.CallSessionList: {Run: listCall(ops.ListSessions)},
		hostcall.CallAlertList: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			if err := hostcall.DecodeArgs(req.Args, &struct{}{}); err != nil {
				return 0, err
			}
			if cerr := ops.ListAlerts(ctx, req.Caller, func(a hostcall.AlertInfo) error {
				return out.Item(a)
			}); cerr != nil {
				return 0, cerr
			}
			return hostcall.ExitOK, nil
		}},
		// An acknowledgment ends alerts but destroys nothing and stops nothing, so it needs no confirmation; the
		// note says what the operator checked.
		hostcall.CallBlockedList:    {Run: streamCall(ops.ListBlocked)},
		hostcall.CallAlertAck:       {Run: listCall(ops.AckAlerts)},
		hostcall.CallCacheShow:      {Run: listCall(ops.ShowCache)},
		hostcall.CallQuarantineList: {Run: streamCall(ops.ListQuarantine)},
		hostcall.CallQuarantineGet:  {Run: oneCall(ops.GetQuarantine)},
		// A delete removes the quarantine mark and the copy of this node: it runs only with the confirmation of the
		// operator.
		hostcall.CallQuarantineDelete: {Confirm: true, Run: oneCall(ops.DeleteQuarantine)},
		// Ending a session logs a person out: it runs only with the confirmation of the operator.
		hostcall.CallSessionEnd: {Confirm: true, Run: func(ctx context.Context, req Request, out *Out) (int,
			*hostcall.Error) {
			var args hostcall.SessionEndArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			return one[hostcall.SessionEnded](out)(ops.EndSession(ctx, req.Caller, args.Ref))
		}},
	}
}

// listCall returns the Run of a call that decodes its arguments as A and answers with the items that op returns.
func listCall[A, T any](op func(context.Context, hostcall.Caller, A) ([]T, *hostcall.Error)) func(context.Context,
	Request, *Out) (int, *hostcall.Error) {
	return func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args A
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		list, cerr := op(ctx, req.Caller, args)
		if cerr != nil {
			return 0, cerr
		}
		for _, v := range list {
			if err := out.Item(v); err != nil {
				return 0, internal()
			}
		}
		return hostcall.ExitOK, nil
	}
}

// streamCall returns the Run of a call that decodes its arguments as A and sends each item as op emits it, so a long
// answer needs no memory for all of it.
func streamCall[A, T any](op func(context.Context, hostcall.Caller, A, func(T) error) *hostcall.Error) func(
	context.Context, Request, *Out) (int, *hostcall.Error) {
	return func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args A
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		if cerr := op(ctx, req.Caller, args, func(v T) error { return out.Item(v) }); cerr != nil {
			return 0, cerr
		}
		return hostcall.ExitOK, nil
	}
}

// oneCall returns the Run of a call that decodes its arguments as A and answers with the one item that op returns.
func oneCall[A, T any](op func(context.Context, hostcall.Caller, A) (T, *hostcall.Error)) func(context.Context,
	Request, *Out) (int, *hostcall.Error) {
	return func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
		var args A
		if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
			return 0, err
		}
		return one[T](out)(op(ctx, req.Caller, args))
	}
}
