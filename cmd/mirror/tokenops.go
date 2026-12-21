// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"strings"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/hostapi"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/store"
)

// tokenOps runs the token calls of the local socket on the accounts of the node, with the operator of the host as
// the caller (docs/concepts/11-host-operation.md, Tokens). auth checks the rules and writes the audit log entry of
// each change; tokenOps checks the arguments that auth leaves to its caller and turns the result into an answer.
type tokenOps struct {
	accounts *auth.Manager
	st       *store.Store
	// mirror reports whether the config file names the mirror.
	mirror func(name string) bool
	log    *slog.Logger
}

var _ hostapi.TokenOps = tokenOps{}

func (n *node) tokenOps() tokenOps {
	return tokenOps{accounts: n.accounts, st: n.st, log: n.log, mirror: func(name string) bool {
		// TODO(#218): read the settings under the reload guard once a reload can replace them.
		_, ok := n.settings.Mirrors[name]
		return ok
	}}
}

// localActor returns the operator of the host as auth and the audit log name it: local:<name>, or local:<id> when
// the name is unknown or breaks the text rules of the audit log, with the id and the process id as notes.
func localActor(c hostcall.Caller) (auth.Actor, *hostcall.Error) {
	if c.ID == "" || (c.IDKind != "uid" && c.IDKind != "sid") {
		return auth.Actor{}, &hostcall.Error{Code: hostcall.CodeCallerUnknown,
			Message: "mirror cannot read the account of the caller, so nothing runs"}
	}
	name := strings.TrimPrefix(audit.Local(c.Name, c.ID).String(), "local:")
	notes := []auth.Note{{Name: c.IDKind, Value: c.ID}, {Name: "pid", Value: strconv.Itoa(c.PID)}}
	return auth.LocalActor(name).From(auth.Origin{Notes: notes}), nil
}

func (o tokenOps) CreateToken(ctx context.Context, by hostcall.Caller,
	args hostcall.TokenCreateArgs) (hostcall.TokenCreated, *hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return hostcall.TokenCreated{}, cerr
	}
	req, cerr := tokenRequest(args, o.mirror)
	if cerr != nil {
		return hostcall.TokenCreated{}, cerr
	}
	tk, err := o.accounts.CreateToken(ctx, actor, req)
	if err != nil {
		return hostcall.TokenCreated{}, o.refusal(hostcall.CallTokenCreate, err)
	}
	return created(tk), nil
}

func (o tokenOps) RotateToken(ctx context.Context, by hostcall.Caller, id string) (hostcall.TokenCreated,
	*hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return hostcall.TokenCreated{}, cerr
	}
	if cerr := checkTokenID(id); cerr != nil {
		return hostcall.TokenCreated{}, cerr
	}
	tk, err := o.accounts.RotateToken(ctx, actor, id)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return hostcall.TokenCreated{}, unknownToken(id)
	case errors.Is(err, store.ErrRotated):
		return hostcall.TokenCreated{}, invalid(fmt.Sprintf("token %s was rotated already; rotate its successor, "+
			"which mirror token list shows", id))
	case err != nil:
		return hostcall.TokenCreated{}, o.refusal(hostcall.CallTokenRotate, err)
	}
	c := created(tk)
	until := tk.OldWorksUntil.UTC()
	c.RotatedFrom, c.OldWorksUntil = tk.RotatedFrom, &until
	return c, nil
}

func (o tokenOps) RevokeToken(ctx context.Context, by hostcall.Caller, id string) (hostcall.TokenRevoked,
	*hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return hostcall.TokenRevoked{}, cerr
	}
	if cerr := checkTokenID(id); cerr != nil {
		return hostcall.TokenRevoked{}, cerr
	}
	err := o.accounts.RevokeToken(ctx, actor, id)
	already := errors.Is(err, store.ErrRevoked)
	switch {
	case errors.Is(err, store.ErrNotFound):
		return hostcall.TokenRevoked{}, unknownToken(id)
	case err != nil && !already:
		return hostcall.TokenRevoked{}, o.refusal(hostcall.CallTokenRevoke, err)
	}
	// The time of the revocation. A new one is written already, so a failed read only leaves the time out; the time
	// of an earlier one is the answer.
	t, err := o.st.Token(ctx, id)
	switch {
	case err == nil:
		return hostcall.TokenRevoked{ID: id, RevokedAt: t.RevokedAt.UTC(), Already: already}, nil
	case already:
		return hostcall.TokenRevoked{}, o.refusal(hostcall.CallTokenRevoke, err)
	}
	return hostcall.TokenRevoked{ID: id}, nil
}

func (o tokenOps) ListTokens(ctx context.Context, by hostcall.Caller) ([]hostcall.TokenInfo, *hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return nil, cerr
	}
	list, err := o.accounts.ListTokens(ctx, actor)
	if err != nil {
		return nil, o.refusal(hostcall.CallTokenList, err)
	}
	users, err := o.st.Users(ctx)
	if err != nil {
		return nil, o.refusal(hostcall.CallTokenList, err)
	}
	names := make(map[int64]string, len(users))
	for _, u := range users {
		names[u.ID] = u.Name
	}
	out := make([]hostcall.TokenInfo, len(list))
	for i, t := range list {
		out[i] = tokenInfo(t, names)
	}
	return out, nil
}

// tokenInfo is token t as the list sends it; names are the current names of the users by id.
func tokenInfo(t auth.ListedToken, names map[int64]string) hostcall.TokenInfo {
	info := hostcall.TokenInfo{ID: t.ID, Name: t.Name, Kind: string(t.Kind), Scopes: t.Scopes, Mirrors: t.Mirrors,
		CreatedBy: t.CreatedBy, CreatedByName: t.CreatedBy, CreatedAt: t.CreatedAt.UTC(),
		ExpiresAt: t.ExpiresAt.UTC(), RevokedAt: timeOrNil(t.RevokedAt), RotatedFrom: t.RotatedFrom,
		ReplacedBy: t.ReplacedBy, GraceUntil: timeOrNil(t.GraceUntil), State: string(t.State)}
	if t.OwnerID != 0 {
		info.Owner = &hostcall.UserRef{ID: t.OwnerID, Name: userName(t.OwnerID, names)}
	}
	// A stored user:<id> shows as the current name of that user, so a renamed user stays the creator.
	if v, ok := strings.CutPrefix(t.CreatedBy, "user:"); ok {
		if id, err := strconv.ParseInt(v, 10, 64); err == nil {
			info.CreatedByName = userName(id, names)
		}
	}
	return info
}

// userName is the name of user id, or user:<id> for a user that no longer exists.
func userName(id int64, names map[int64]string) string {
	if n, ok := names[id]; ok {
		return n
	}
	return "user:" + strconv.FormatInt(id, 10)
}

func timeOrNil(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func created(tk auth.IssuedToken) hostcall.TokenCreated {
	return hostcall.TokenCreated{ID: tk.ID, Name: tk.Name, Kind: string(tk.Kind), Scopes: tk.Scopes,
		Mirrors: tk.Mirrors, Expires: tk.ExpiresAt.UTC(), Token: tk.Secret.Reveal()}
}

// refusal turns an error of auth into the error of the end frame. Input that breaks a rule, and a change that the
// rules forbid, get the message of auth, which holds no secret. Any other error is a failure of the server: the
// log gets its category, never its text, which can carry the arguments of the call.
func (o tokenOps) refusal(call string, err error) *hostcall.Error {
	var le *auth.LifetimeError
	if errors.As(err, &le) {
		return invalid(fmt.Sprintf("token %s: a lifetime of %s is longer than auth.token_max_expiry, %s", le.Name,
			config.FormatDuration(le.Lifetime), config.FormatDuration(le.Max)))
	}
	if errors.Is(err, auth.ErrInvalid) || errors.Is(err, auth.ErrForbidden) {
		return invalid(err.Error())
	}
	o.log.Error("a call on the local socket failed", "category", "local-socket", "call", call,
		"cause", failureCause(err))
	return &hostcall.Error{Code: hostcall.CodeInternal,
		Message: "the call failed; see the log of the server"}
}

// failureCause names the cause of a failed call with a fixed text.
func failureCause(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "time limit"
	case errors.Is(err, auth.ErrUnavailable):
		return "database unavailable"
	}
	return "database or audit log"
}

func invalid(msg string) *hostcall.Error {
	return &hostcall.Error{Code: hostcall.CodeInvalid, Message: msg}
}

func unknownToken(id string) *hostcall.Error {
	return invalid(fmt.Sprintf("no token with id %s; mirror token list shows the ids", id))
}
