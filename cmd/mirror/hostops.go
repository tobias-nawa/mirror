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
	"time"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/cache"
	"github.com/tobias-nawa/mirror/internal/store"
)

// hostOps runs the calls of issue #100 that have service logic today, with the operator of the host as the caller
// (docs/concepts/11-host-operation.md, The command list): the export of the audit log through the API of the
// service, and the sessions through the accounts. Each checks the arguments before the service sees them.
type hostOps struct {
	api      *service.API
	accounts *auth.Manager
	st       *store.Store
	alerts   *alerts.Alerts
	audit    *audit.Log
	settings func() *config.Settings
	evictor  *cache.Evictor
	log      *slog.Logger
}

var _ hostapi.HostOps = hostOps{}

func (n *node) hostOps() hostOps {
	return hostOps{api: n.api, accounts: n.accounts, st: n.st, alerts: n.alerts, audit: n.audit, settings: n.settings,
		evictor: n.core.Evictor(), log: n.log}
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

// alertPage is the number of alerts that ListAlerts reads at a time.
const alertPage = 100

func (o hostOps) ListAlerts(ctx context.Context, by hostcall.Caller, emit func(hostcall.AlertInfo) error) *hostcall.Error {
	if _, _, cerr := localAuditActor(by); cerr != nil {
		return cerr
	}
	var c alerts.Cursor
	for {
		page, more, err := o.alerts.List(ctx, alerts.Filter{State: store.AlertActive}, c, alertPage)
		if err != nil {
			return o.failed(hostcall.CallAlertList, err)
		}
		for _, v := range page {
			if err := emit(alertInfo(v)); err != nil {
				// The connection is gone, so nobody reads an answer.
				o.log.Info("the client left during a call", "category", "local-socket", "call", hostcall.CallAlertList)
				return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
			}
		}
		if !more {
			return nil
		}
		c = alerts.CursorOf(page[len(page)-1])
	}
}

// alertInfo is the item of an alert. It has no field for who acknowledged or the note.
func alertInfo(v alerts.View) hostcall.AlertInfo {
	s := v.Subject
	return hostcall.AlertInfo{ID: v.ID, Kind: v.Kind, Severity: string(v.Severity), Scope: string(v.Scope),
		Node: v.Node, NeedsAck: v.NeedsAck, Count: v.Count, RaisedAt: v.RaisedAt.UTC(), LastSeenAt: v.LastSeenAt.UTC(),
		Message: v.Message, Subject: hostcall.AlertSubject{Mirror: s.Mirror, Type: s.Type, Package: s.Package,
			Version: s.Version, File: s.File, Port: s.Port, Certificate: s.Certificate, Setting: s.Setting,
			Token: s.Token, Node: s.Node, Value: s.Value, Limit: s.Limit, Refused: s.Refused}}
}

// AckAlerts acknowledges alerts with the operator of the host as the person (decision 0051): the note is
// required, and an alert that the operator's own action caused is refused, as for a person in the admin web UI.
func (o hostOps) AckAlerts(ctx context.Context, by hostcall.Caller, args hostcall.AlertAckArgs) ([]hostcall.AlertAcked,
	*hostcall.Error) {
	_, notes, cerr := localAuditActor(by)
	if cerr != nil {
		return nil, cerr
	}
	if len(args.IDs) == 0 || len(args.IDs) > alerts.MaxAcknowledge {
		return nil, invalid(fmt.Sprintf("give 1 to %d alert ids, as mirror alert list shows", alerts.MaxAcknowledge))
	}
	for _, id := range args.IDs {
		if !alerts.ValidID(id) {
			// The value is not repeated: it may be a token pasted by mistake.
			return nil, invalid("an alert id is not valid: it has 24 digits 0-9 and a-f, as mirror alert list shows")
		}
	}
	who, err := alerts.Operator(by.Name, by.ID, notes)
	if err != nil {
		return nil, invalid("mirror cannot name the account of the caller")
	}
	out, err := o.alerts.Acknowledge(ctx, who, args.IDs, args.Note)
	if errors.Is(err, alerts.ErrNote) {
		return nil, invalid("--note: " + alerts.ErrNote.Error())
	}
	if err != nil {
		return nil, o.failed(hostcall.CallAlertAck, err)
	}
	list := make([]hostcall.AlertAcked, len(out))
	for i, r := range out {
		list[i] = hostcall.AlertAcked{ID: r.ID, Reason: ackReason(r.Err)}
	}
	return list, nil
}

// ackReason is the reason of an outcome of an acknowledgment, empty for an alert that was acknowledged.
func ackReason(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, alerts.ErrOwnAction):
		return hostcall.AckOwnAction
	case errors.Is(err, alerts.ErrEnded):
		return hostcall.AckEnded
	case errors.Is(err, alerts.ErrMeasured):
		return hostcall.AckMeasured
	}
	return hostcall.AckNotFound
}

// ShowCache returns the use of the cache of this node against the limits in force: the whole cache first, then each
// mirror of the config and each mirror whose uses outlive its config, by name.
func (o hostOps) ShowCache(ctx context.Context, by hostcall.Caller, args hostcall.CacheShowArgs) ([]hostcall.CacheUse,
	*hostcall.Error) {
	if _, _, cerr := localAuditActor(by); cerr != nil {
		return nil, cerr
	}
	s := o.settings()
	use, err := o.st.CacheUse(ctx)
	if err != nil {
		return nil, o.failed(hostcall.CallCacheShow, err)
	}
	items, ok := cacheItems(s, use, args.Mirror)
	if !ok {
		// The name is not repeated: the caller typed it, and the list of mirrors is in the config file.
		return nil, invalid("no mirror of the config and no blob in the cache has this name")
	}
	return items, nil
}

// EvictCache evicts the blobs of a package or a version that a mirror uses, as the operator of the host, with a
// cache.evict entry for each use; the hash records stay.
func (o hostOps) EvictCache(ctx context.Context, by hostcall.Caller, args hostcall.CacheEvictArgs) (
	[]hostcall.CacheEvicted, *hostcall.Error) {
	actor, notes, cerr := localAuditActor(by)
	switch {
	case cerr != nil:
		return nil, cerr
	case o.evictor == nil:
		return nil, invalid("this node has no cache")
	case args.Mirror == "" || args.Package == "" || len(args.Mirror) > maxMirrorArg ||
		len(args.Package) > maxPackageArg || len(args.Version) > maxVersionArg:
		return nil, invalid("name a mirror and a package, and a version if you like, as mirror cache show lists")
	}
	got, err := o.evictor.EvictPackage(ctx, args.Package, args.Version, cache.Request{Mirror: args.Mirror,
		Change: func(fn func(*store.Agreed) error) error { return o.st.WriteAgreed(ctx, fn) },
		Entry: func(tx *store.Agreed, ev audit.Event) error {
			ev.Actor, ev.Port, ev.Notes = actor, audit.LocalSocket, append(ev.Notes, notes...)
			_, err := o.audit.Append(ctx, tx.AuditLog(), ev)
			return err
		}})
	if msg := cache.Refusal(err); msg != "" {
		return nil, invalid(msg)
	} else if err != nil {
		return nil, o.failed(hostcall.CallCacheEvict, err)
	}
	return []hostcall.CacheEvicted{{Uses: len(got.Ends), Bytes: got.Bytes(), Held: got.Held}}, nil
}

// cacheItems are the items of ShowCache for one mirror, or for all when mirror is empty. A mirror that the config
// lost still has its item while blobs of it are in the cache, as in the full list; for a name that neither knows it
// returns false.
func cacheItems(s *config.Settings, use store.CacheUse, mirror string) ([]hostcall.CacheUse, bool) {
	if mirror != "" {
		_, configured := s.Mirrors[mirror]
		u, used := use.Mirrors[mirror]
		return []hostcall.CacheUse{mirrorUse(s, mirror, u)}, configured || used
	}
	out := []hostcall.CacheUse{{Mode: s.Cache.Mode, Blobs: use.Blobs, Bytes: use.Bytes,
		MaxSize: sizeOf(s.Cache.MaxSize), MinFreeDisk: percentOf(s.Cache.MinFreeDisk)}}
	names := slices.Collect(maps.Keys(s.Mirrors))
	for name := range use.Mirrors {
		if _, ok := s.Mirrors[name]; !ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	for _, name := range names {
		out = append(out, mirrorUse(s, name, use.Mirrors[name]))
	}
	return out, true
}

// mirrorUse is the item of one mirror. cache.mode and cache.max_size of a mirror fall back to the global level;
// max_size stays 0 without the mirror's own value, because the global value covers the whole cache.
func mirrorUse(s *config.Settings, name string, u store.MirrorCacheUse) hostcall.CacheUse {
	out := hostcall.CacheUse{Mirror: name, Mode: "removed", Blobs: u.Blobs, Bytes: u.Bytes}
	mc, ok := s.Mirrors[name]
	if !ok {
		return out
	}
	out.Mode, out.MaxSize = s.Cache.Mode, sizeOf(mc.Cache.MaxSize)
	if mc.Cache.Mode != "" {
		out.Mode = mc.Cache.Mode
	}
	return out
}

func sizeOf(v *config.Size) int64 {
	if v == nil {
		return 0
	}
	return int64(*v)
}

func percentOf(v *config.Percent) int {
	if v == nil {
		return 0
	}
	return int(*v)
}

// The bounds of `mirror blocked list`. Starting values: 7 days covers a week of builds; 90 days is the longest time
// that an operator asks about before an export of the audit log is the better tool; 10,000 versions is more than a
// terminal shows.
const (
	blockedSince    = 7 * 24 * time.Hour
	blockedMaxSince = 90 * 24 * time.Hour
	maxBlocked      = 10000
)

// ListBlocked emits the latest package.block entry of each mirror, package, and version since args.Since, the newest
// first. The database groups the entries, so the repeats of a version cost no read here.
func (o hostOps) ListBlocked(ctx context.Context, by hostcall.Caller, args hostcall.BlockedListArgs,
	emit func(hostcall.BlockedInfo) error) *hostcall.Error {
	if _, _, cerr := localAuditActor(by); cerr != nil {
		return cerr
	}
	f, cerr := blockedFilter(args, time.Now().UTC())
	if cerr != nil {
		return cerr
	}
	// One more than the bound tells that the list is longer.
	list, err := o.audit.Latest(ctx, f, maxBlocked+1)
	if err != nil {
		return o.failed(hostcall.CallBlockedList, err)
	}
	for i, e := range list {
		if i == maxBlocked {
			return invalid(fmt.Sprintf("more than %d versions were blocked in this time; give a later --since, "+
				"--mirror, or --package", maxBlocked))
		}
		if err := emit(hostcall.BlockedInfo{Time: e.Time.UTC(), Mirror: e.Mirror, Package: e.Package,
			Version: e.Version, Code: e.Code}); err != nil {
			o.log.Info("the client left during a call", "category", "local-socket", "call", hostcall.CallBlockedList)
			return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
		}
	}
	return nil
}

// blockedFilter checks the arguments of ListBlocked and turns them into a filter of the audit log. The server
// resolves --since against its own clock, so "90d" is always the full 90 days. A message never repeats a value: it
// may be a token pasted by mistake.
func blockedFilter(args hostcall.BlockedListArgs, now time.Time) (audit.Filter, *hostcall.Error) {
	if err := checkArgUpTo("--mirror", args.Mirror, maxMirrorArg); err != nil {
		return audit.Filter{}, err
	}
	if err := checkArgUpTo("--package", args.Package, maxPackageArg); err != nil {
		return audit.Filter{}, err
	}
	f := audit.Filter{Kind: audit.PackageBlock, Mirror: args.Mirror, Package: args.Package,
		From: now.Add(-blockedSince)}
	if args.Since != "" {
		from, err := flagTime("--since", args.Since, now)
		if err != nil {
			return audit.Filter{}, invalid(err.Error())
		}
		f.From = *from
	}
	switch {
	case f.From.After(now):
		return audit.Filter{}, invalid("--since is in the future; give a time before now or a duration such as 7d")
	case f.From.Before(now.Add(-blockedMaxSince)):
		return audit.Filter{}, invalid("--since is at most 90 days back; mirror audit export --kind package.block " +
			"reads a longer time")
	}
	return f, nil
}
