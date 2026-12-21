// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// fakeHost records the arguments and the caller of each operation; big makes each item larger than a frame.
type fakeHost struct {
	caller hostcall.Caller
	export hostcall.AuditExportArgs
	user   string
	ref    string
	ack    hostcall.AlertAckArgs
	big    bool
	err    *hostcall.Error
}

func (f *fakeHost) text() string {
	if f.big {
		return strings.Repeat("x", hostcall.MaxAnswer)
	}
	return "admin"
}

func (f *fakeHost) ExportAudit(_ context.Context, by hostcall.Caller, args hostcall.AuditExportArgs,
	emit func(hostcall.AuditLine) error) *hostcall.Error {
	f.caller, f.export = by, args
	if f.err != nil {
		return f.err
	}
	for _, l := range []string{`{"record":"entry"}`, `{"record":"head"}`} {
		if err := emit(hostcall.AuditLine{Line: json.RawMessage(l), ActorName: f.text()}); err != nil {
			return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
		}
	}
	return nil
}

func (f *fakeHost) ListSessions(_ context.Context, by hostcall.Caller,
	args hostcall.SessionListArgs) ([]hostcall.SessionInfo, *hostcall.Error) {
	f.caller, f.user = by, args.User
	return []hostcall.SessionInfo{{Ref: "1", Port: f.text()}, {Ref: "2"}}, f.err
}

func (f *fakeHost) EndSession(_ context.Context, by hostcall.Caller, ref string) (hostcall.SessionEnded,
	*hostcall.Error) {
	f.caller, f.ref = by, ref
	if f.big {
		ref = f.text()
	}
	return hostcall.SessionEnded{Ref: ref}, f.err
}

func (f *fakeHost) ListAlerts(_ context.Context, by hostcall.Caller, emit func(hostcall.AlertInfo) error) *hostcall.Error {
	f.caller = by
	if f.err != nil {
		return f.err
	}
	for _, id := range []string{"1", "2"} {
		if err := emit(hostcall.AlertInfo{ID: id, Message: f.text()}); err != nil {
			return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
		}
	}
	return nil
}

func (f *fakeHost) AckAlerts(_ context.Context, by hostcall.Caller, args hostcall.AlertAckArgs) ([]hostcall.AlertAcked,
	*hostcall.Error) {
	f.caller, f.ack = by, args
	return []hostcall.AlertAcked{{ID: f.text()}, {ID: "2", Reason: hostcall.AckOwnAction}}, f.err
}

func (f *fakeHost) ShowCache(_ context.Context, by hostcall.Caller, args hostcall.CacheShowArgs) ([]hostcall.CacheUse,
	*hostcall.Error) {
	f.caller, f.user = by, args.Mirror
	return []hostcall.CacheUse{{Mode: f.text()}, {Mirror: "npmjs", Mode: "on"}}, f.err
}

func (f *fakeHost) ListBlocked(_ context.Context, by hostcall.Caller, args hostcall.BlockedListArgs,
	emit func(hostcall.BlockedInfo) error) *hostcall.Error {
	f.caller, f.user = by, args.Mirror
	if f.err != nil {
		return f.err
	}
	for _, v := range []string{"1.0.0", "2.0.0"} {
		if err := emit(hostcall.BlockedInfo{Package: f.text(), Version: v}); err != nil {
			return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
		}
	}
	return nil
}

func (f *fakeHost) ListQuarantine(_ context.Context, by hostcall.Caller, args hostcall.QuarantineListArgs,
	emit func(hostcall.QuarantineInfo) error) *hostcall.Error {
	f.caller, f.user = by, args.Mirror
	if f.err != nil {
		return f.err
	}
	for _, sum := range []string{"a", "b"} {
		if err := emit(hostcall.QuarantineInfo{SHA256: sum, Package: f.text()}); err != nil {
			return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
		}
	}
	return nil
}

func (f *fakeHost) GetQuarantine(_ context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (
	hostcall.QuarantineInfo, *hostcall.Error) {
	f.caller, f.ref = by, args.SHA256
	return hostcall.QuarantineInfo{SHA256: args.SHA256, Package: f.text()}, f.err
}

func (f *fakeHost) DeleteQuarantine(_ context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (
	hostcall.QuarantineDeleted, *hostcall.Error) {
	f.caller, f.ref = by, args.SHA256
	return hostcall.QuarantineDeleted{SHA256: args.SHA256 + f.text()}, f.err
}

// hostCallCase is one call of TestHostCalls: its arguments, the error of the operation, whether its items are
// too large to send, and the items and the code of the end frame that it gets.
type hostCallCase struct {
	name, call, args string
	err              *hostcall.Error
	big              bool
	items            int
	code             string
}

// refused is an error of an operation that refuses the call.
var refused = &hostcall.Error{Code: hostcall.CodeInvalid, Message: "no user has this name"}

func TestQuarantineHostCalls(t *testing.T) {
	runHostCalls(t, []hostCallCase{
		{"quarantine", hostcall.CallQuarantineList, `{"mirror":"npmjs","cause":"malware"}`, nil, false, 2, ""},
		{"quarantine refused", hostcall.CallQuarantineList, ``, refused, false, 0, hostcall.CodeInvalid},
		{"quarantine with a number", hostcall.CallQuarantineList, `{"mirror":1}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"quarantine too large", hostcall.CallQuarantineList, ``, nil, true, 0, "broken"},
		{"quarantine file", hostcall.CallQuarantineGet, `{"sha256":"a"}`, nil, false, 1, ""},
		{"quarantine file refused", hostcall.CallQuarantineGet, `{"sha256":"a"}`, refused, false, 0,
			hostcall.CodeInvalid},
		{"quarantine file with a number", hostcall.CallQuarantineGet, `{"sha256":1}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"delete", hostcall.CallQuarantineDelete, `{"sha256":"a","etag":"\"1\""}`, nil, false, 1, ""},
		{"delete unconfirmed", hostcall.CallQuarantineDelete, `{"sha256":"a"}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"delete refused", hostcall.CallQuarantineDelete, `{"sha256":"a"}`, refused, false, 0, hostcall.CodeInvalid},
		{"delete too large", hostcall.CallQuarantineDelete, `{"sha256":"a"}`, nil, true, 0, "broken"},
	})
}

func TestHostCalls(t *testing.T) {
	runHostCalls(t, []hostCallCase{
		{"export", hostcall.CallAuditExport, `{"package":"vite","kind":"pull"}`, nil, false, 2, ""},
		{"export refused", hostcall.CallAuditExport, `{"user":"x"}`, refused, false, 0, hostcall.CodeInvalid},
		{"export with an unknown field", hostcall.CallAuditExport, `{"all":true}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"export too large", hostcall.CallAuditExport, ``, nil, true, 0, "broken"},
		{"sessions", hostcall.CallSessionList, `{"user":"bob"}`, nil, false, 2, ""},
		{"sessions refused", hostcall.CallSessionList, ``, refused, false, 0, hostcall.CodeInvalid},
		{"sessions with a number", hostcall.CallSessionList, `{"user":7}`, nil, false, 0, hostcall.CodeBadRequest},
		{"sessions too large", hostcall.CallSessionList, ``, nil, true, 0, "broken"},
		{"end", hostcall.CallSessionEnd, `{"ref":"0a0a0a0a0a0a0a0a"}`, nil, false, 1, ""},
		{"end unconfirmed", hostcall.CallSessionEnd, `{"ref":"0a0a0a0a0a0a0a0a"}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"end too large", hostcall.CallSessionEnd, `{"ref":"0a0a0a0a0a0a0a0a"}`, nil, true, 0, "broken"},
		{"end refused", hostcall.CallSessionEnd, `{"ref":"0a"}`, refused, false, 0, hostcall.CodeInvalid},
		{"end with an unknown field", hostcall.CallSessionEnd, `{"ref":"0a","all":1}`, nil, false, 0,
			hostcall.CodeBadRequest},
		{"alerts", hostcall.CallAlertList, ``, nil, false, 2, ""},
		{"alerts refused", hostcall.CallAlertList, ``, refused, false, 0, hostcall.CodeInvalid},
		{"alerts with an argument", hostcall.CallAlertList, `{"all":true}`, nil, false, 0, hostcall.CodeBadRequest},
		{"alerts too large", hostcall.CallAlertList, ``, nil, true, 0, "broken"},
		{"ack", hostcall.CallAlertAck, `{"ids":["a"],"note":"checked"}`, nil, false, 2, ""},
		{"ack refused", hostcall.CallAlertAck, `{"ids":["a"],"note":""}`, refused, false, 0, hostcall.CodeInvalid},
		{"ack with a number", hostcall.CallAlertAck, `{"ids":7}`, nil, false, 0, hostcall.CodeBadRequest},
		{"ack too large", hostcall.CallAlertAck, `{"ids":["a"],"note":"n"}`, nil, true, 0, "broken"},
		{"blocked", hostcall.CallBlockedList, `{"mirror":"npmjs","since":"90d"}`, nil, false, 2, ""},
		{"blocked refused", hostcall.CallBlockedList, ``, refused, false, 0, hostcall.CodeInvalid},
		{"blocked with a number", hostcall.CallBlockedList, `{"package":1}`, nil, false, 0, hostcall.CodeBadRequest},
		{"blocked too large", hostcall.CallBlockedList, ``, nil, true, 0, "broken"},
		{"cache", hostcall.CallCacheShow, `{"mirror":"npmjs"}`, nil, false, 2, ""},
		{"cache refused", hostcall.CallCacheShow, ``, refused, false, 0, hostcall.CodeInvalid},
		{"cache with a number", hostcall.CallCacheShow, `{"mirror":1}`, nil, false, 0, hostcall.CodeBadRequest},
		{"cache too large", hostcall.CallCacheShow, ``, nil, true, 0, "broken"},
	})
	ops := &fakeHost{}
	h := &Handler{Version: version, Calls: HostCalls(ops)}
	frames, _ := exchange(t, h, request(t, hostcall.Request{Protocol: hostcall.Protocol, Version: version,
		Call: hostcall.CallAuditExport, Args: json.RawMessage(`{"since":"2026-12-01T00:00:00Z","token":"0a"}`)}), nil)
	var got hostcall.AuditLine
	if err := hostcall.Strict(frames[0].Item, &got); err != nil || string(got.Line) != `{"record":"entry"}` ||
		got.ActorName != "admin" || ops.export.Token != "0a" || ops.export.Since.Year() != 2026 {
		t.Errorf("item %s, %v; args %+v", frames[0].Item, err, ops.export)
	}
}

// runHostCalls sends each call of cases to the calls of a fake host and checks the frames, the caller, and the log.
func runHostCalls(t *testing.T, cases []hostCallCase) {
	t.Helper()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ops := &fakeHost{err: c.err, big: c.big}
			h := &Handler{Version: version, Calls: HostCalls(ops)}
			r := hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: c.call,
				Confirmed: !strings.HasSuffix(c.name, "unconfirmed")}
			if c.args != "" {
				r.Args = json.RawMessage(c.args)
			}
			frames, log := exchange(t, h, request(t, r), nil)
			// An item that cannot be sent breaks the connection, so no end frame follows.
			if c.big {
				if len(frames) != 0 {
					t.Errorf("frames after a failed item: %+v", frames)
				}
				return
			}
			checkEnd(t, frames, c.items, c.code)
			if c.code == "" && ops.caller != operator {
				t.Errorf("caller %+v, want the operator", ops.caller)
			}
			// The log names the call; never an argument or an item.
			if !strings.Contains(log, "call="+c.call) || strings.Contains(log, "vite") || strings.Contains(log, "bob") {
				t.Errorf("log %q", log)
			}
		})
	}
}
