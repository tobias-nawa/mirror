// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/store"
)

// hostOps runs the calls of issue #100 that have service logic today, with the operator of the host as the caller
// (docs/concepts/11-host-operation.md, The command list): the export of the audit log through the API of the
// service, and the sessions through the accounts. Each checks the arguments before the service sees them.
type hostOps struct {
	api      *service.API
	accounts *auth.Manager
	st       *store.Store
	log      *slog.Logger
}

var _ hostapi.HostOps = hostOps{}

func (n *node) hostOps() hostOps {
	return hostOps{api: n.api, accounts: n.accounts, st: n.st, log: n.log}
}

// The longest values of the filters of an export, as the audit log stores them (api/openapi.yaml: MirrorName,
// PackageName, VersionName, and the user name of 0063).
const (
	maxMirrorArg  = 63
	maxPackageArg = 1024
	maxVersionArg = 256
	maxUserArg    = 256
	maxKindArg    = 64
)

func (o hostOps) ExportAudit(ctx context.Context, by hostcall.Caller, args hostcall.AuditExportArgs,
	emit func(hostcall.AuditLine) error) *hostcall.Error {
	actor, cerr := localActor(by)
	if cerr != nil {
		return cerr
	}
	x, cerr := exportFilter(args)
	if cerr != nil {
		return cerr
	}
	var left error
	_, err := o.api.ExportAudit(ctx, actor, x, func(l service.ExportLine) error {
		left = emit(hostcall.AuditLine{Line: l.Line, ActorName: l.ActorName, ActorOwner: l.ActorOwner})
		return left
	})
	if left != nil {
		// The connection is gone, so nobody reads an answer; a client that leaves is no fault of the server.
		o.log.Info("the client left during a call", "category", "local-socket", "call", hostcall.CallAuditExport)
		return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
	}
	if err != nil {
		return o.failed(hostcall.CallAuditExport, err)
	}
	return nil
}

// exportFilter checks the arguments of an export and turns them into its filter. A message never repeats a value:
// it may be a token pasted by mistake.
func exportFilter(args hostcall.AuditExportArgs) (service.AuditExport, *hostcall.Error) {
	for _, f := range []struct {
		flag string
		v    string
		most int
	}{
		{"--mirror", args.Mirror, maxMirrorArg}, {"--package", args.Package, maxPackageArg},
		{"--version", args.Version, maxVersionArg}, {"--user", args.User, maxUserArg},
		{"--kind", args.Kind, maxKindArg},
	} {
		if err := checkArgUpTo(f.flag, f.v, f.most); err != nil {
			return service.AuditExport{}, err
		}
	}
	x := service.AuditExport{User: args.User, Filter: audit.Filter{Mirror: args.Mirror, Package: args.Package,
		Version: args.Version}}
	if args.Since != nil {
		x.Filter.From = *args.Since
	}
	if args.Until != nil {
		x.Filter.To = *args.Until
	}
	if args.Since != nil && args.Until != nil && !args.Since.Before(*args.Until) {
		return x, invalid("--until must be after --since")
	}
	if args.User != "" && args.Token != "" {
		return x, invalid("give --user or --token, not both")
	}
	if args.Token != "" {
		if err := checkTokenID(args.Token); err != nil {
			return x, err
		}
		x.Filter.Actor = audit.Token(args.Token)
	}
	return x, exportKind(args.Kind, &x.Filter)
}

// exportKind sets the kinds of f from the value of --kind: pull, change, or one kind.
func exportKind(kind string, f *audit.Filter) *hostcall.Error {
	switch k := audit.Kind(kind); {
	case k == "":
	case k == "pull":
		f.Kinds = audit.PullKinds()
	case k == "change":
		f.Kinds = audit.ChangeKinds()
	case k.Known():
		f.Kind = k
	default:
		return invalid("--kind: the value is pull, change, or a kind of audit log entry such as package.serve")
	}
	return nil
}

// failed turns an error of the service into the error of the end frame. A refusal gets the detail of the problem,
// which quotes no value of the caller; any other error is a failure of the server, and the log gets its category,
// never its text.
func (o hostOps) failed(call string, err error) *hostcall.Error {
	var p *service.Problem
	if errors.As(err, &p) && p.Code != service.ProblemInternal {
		return invalid(p.Detail)
	}
	// The operator of the host holds every scope these calls need, so auth refuses nothing here.
	o.log.Error("a call on the local socket failed", "category", "local-socket", "call", call,
		"cause", failureCause(err))
	return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the call failed; see the log of the server"}
}

func (o hostOps) ListSessions(ctx context.Context, by hostcall.Caller,
	args hostcall.SessionListArgs) ([]hostcall.SessionInfo, *hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return nil, cerr
	}
	var id int64
	if args.User != "" {
		if cerr := checkArgUpTo("--user", args.User, maxUserArg); cerr != nil {
			return nil, cerr
		}
		u, err := o.st.UserByName(ctx, args.User)
		if errors.Is(err, store.ErrNotFound) {
			return nil, invalid("--user: no user has this name")
		}
		if err != nil {
			return nil, o.failed(hostcall.CallSessionList, err)
		}
		id = u.ID
	}
	list, err := o.accounts.Sessions(ctx, actor, id)
	if err != nil {
		return nil, o.failed(hostcall.CallSessionList, err)
	}
	names, err := o.userNames(ctx, list)
	if err != nil {
		return nil, o.failed(hostcall.CallSessionList, err)
	}
	out := make([]hostcall.SessionInfo, len(list))
	for i, s := range list {
		out[i] = hostcall.SessionInfo{Ref: s.Ref, User: hostcall.UserRef{ID: s.UserID, Name: userName(s.UserID,
			names)}, Port: string(s.Port), CreatedAt: s.CreatedAt.UTC(), ExpiresAt: s.ExpiresAt.UTC(),
			LastSeen: timeOrNil(s.LastSeen)}
	}
	return out, nil
}

// userNames reads the names of the users of sessions, each user once and at most store.MaxNameIDs in one read.
func (o hostOps) userNames(ctx context.Context, list []auth.SessionInfo) (map[int64]string, error) {
	ids := make([]int64, 0, len(list))
	for _, s := range list {
		ids = append(ids, s.UserID)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	out := map[int64]string{}
	for part := range slices.Chunk(ids, store.MaxNameIDs) {
		names, err := o.st.UserNames(ctx, part)
		if err != nil {
			return nil, err
		}
		maps.Copy(out, names)
	}
	return out, nil
}

func (o hostOps) EndSession(ctx context.Context, by hostcall.Caller, ref string) (hostcall.SessionEnded,
	*hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return hostcall.SessionEnded{}, cerr
	}
	if cerr := checkSessionRef(ref); cerr != nil {
		return hostcall.SessionEnded{}, cerr
	}
	err := o.accounts.EndSession(ctx, actor, ref)
	if errors.Is(err, store.ErrNotFound) {
		return hostcall.SessionEnded{}, invalid(fmt.Sprintf("no session with reference %s; it ended, or mirror "+
			"session list shows the references", ref))
	}
	if err != nil {
		return hostcall.SessionEnded{}, o.failed(hostcall.CallSessionEnd, err)
	}
	return hostcall.SessionEnded{Ref: ref}, nil
}

// checkSessionRef refuses a reference that is not 16 digits 0-9 and a-f, the form that auth gives a session.
func checkSessionRef(ref string) *hostcall.Error {
	ok := len(ref) == 16
	for i := 0; ok && i < len(ref); i++ {
		c := ref[i]
		ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
	}
	if !ok {
		// The value is not repeated: it may be a session cookie pasted by mistake.
		return invalid("the session reference is not valid: it has 16 digits 0-9 and a-f, as mirror session list " +
			"shows")
	}
	return nil
}
