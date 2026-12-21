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
}

// HostCalls returns the calls audit.export, session.list, session.end, alert.list, and alert.acknowledge on ops.
func HostCalls(ops HostOps) map[string]Call {
	return map[string]Call{
		hostcall.CallAuditExport: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args hostcall.AuditExportArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			if cerr := ops.ExportAudit(ctx, req.Caller, args, func(l hostcall.AuditLine) error {
				return out.Item(l)
			}); cerr != nil {
				return 0, cerr
			}
			return hostcall.ExitOK, nil
		}},
		hostcall.CallSessionList: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args hostcall.SessionListArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			list, cerr := ops.ListSessions(ctx, req.Caller, args)
			if cerr != nil {
				return 0, cerr
			}
			for _, s := range list {
				if err := out.Item(s); err != nil {
					return 0, internal()
				}
			}
			return hostcall.ExitOK, nil
		}},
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
		hostcall.CallAlertAck: {Run: func(ctx context.Context, req Request, out *Out) (int, *hostcall.Error) {
			var args hostcall.AlertAckArgs
			if err := hostcall.DecodeArgs(req.Args, &args); err != nil {
				return 0, err
			}
			list, cerr := ops.AckAlerts(ctx, req.Caller, args)
			if cerr != nil {
				return 0, cerr
			}
			for _, a := range list {
				if err := out.Item(a); err != nil {
					return 0, internal()
				}
			}
			return hostcall.ExitOK, nil
		}},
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
