// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/auth"
	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// fixedApplier answers every Apply with err, after it ran stored and write with the settings s.
type fixedApplier struct {
	s   *config.Settings
	err error
}

func (f fixedApplier) Apply(ctx context.Context, stored func(context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	if f.err != nil {
		return f.err
	}
	if _, err := stored(ctx); err != nil {
		return err
	}
	return write(f.s, f.s)
}

func (f fixedApplier) Hold(_ context.Context, fn func(*config.Settings) error) error {
	if f.err != nil {
		return f.err
	}
	return fn(f.s)
}

func TestApply(t *testing.T) {
	noop := func(context.Context) (config.Stored, error) { return config.Stored{}, nil }
	write := func(_, _ *config.Settings) error { return nil }
	x := newAPITest(t, false, nil)
	if err := x.api.Apply(context.Background(), noop, write); AsProblem(err).Code != ProblemInternal {
		t.Errorf("without an applier: %v", err)
	}
	for _, c := range []struct {
		err  error
		want string
	}{
		{nil, ""},
		{NewProblem(ProblemPinned, "x"), ProblemPinned},
		{context.DeadlineExceeded, ""},
		{&Refused{Msg: "no"}, ProblemInvalidRequest},
		{config.ErrorList{{File: "/etc/m.toml", Msg: "one."}, {File: "/etc/m.toml", Msg: "two."}},
			ProblemInvalidRequest},
		{&config.Error{File: "/etc/m.toml", Msg: "one."}, ProblemInvalidRequest},
		{errors.New("disk"), ProblemInternal},
	} {
		x := newAPITest(t, false, func(o *APIOptions) { o.Applier = fixedApplier{s: config.Defaults(), err: c.err} })
		err := x.api.Apply(context.Background(), noop, write)
		got := ""
		if p := (*Problem)(nil); errors.As(err, &p) {
			got = p.Code
		}
		if got != c.want || err != nil && strings.Contains(err.Error(), "/etc") {
			t.Errorf("%v: %v, want %q", c.err, err, c.want)
		}
	}
	hold := func(*config.Settings) error { return nil }
	if err := x.api.Hold(context.Background(), hold); AsProblem(err).Code != ProblemInternal {
		t.Errorf("Hold without an applier: %v", err)
	}
	held := newAPITest(t, false, func(o *APIOptions) { o.Applier = fixedApplier{s: config.Defaults()} })
	if err := held.api.Hold(context.Background(), hold); err != nil {
		t.Errorf("Hold: %v", err)
	}
	if (&Refused{Msg: "no"}).Error() != "no" {
		t.Error("Refused.Error")
	}
}

func TestStoredState(t *testing.T) {
	settings := func(context.Context) ([]store.Setting, error) {
		return []store.Setting{{Key: "feed.max_age", Value: `"1h"`}}, nil
	}
	namespaces := func(context.Context) ([]store.Namespace, error) {
		return []store.Namespace{{Type: "npm", Namespace: "@a/*"}, {Type: "npm", Namespace: "@b/*"}}, nil
	}
	st, err := StoredState(context.Background(), settings, namespaces)
	if err != nil || st.Settings["feed.max_age"] != `"1h"` || len(st.Namespaces["npm"]) != 2 {
		t.Errorf("%+v, %v", st, err)
	}
	fail := errors.New("read")
	if _, err := StoredState(context.Background(), func(context.Context) ([]store.Setting, error) {
		return nil, fail
	}, namespaces); !errors.Is(err, fail) {
		t.Errorf("settings: %v", err)
	}
	if _, err := StoredState(context.Background(), settings, func(context.Context) ([]store.Namespace, error) {
		return nil, fail
	}); !errors.Is(err, fail) {
		t.Errorf("namespaces: %v", err)
	}
}

func TestAppendAuditParts(t *testing.T) {
	x := newAPITest(t, true, func(o *APIOptions) { o.MaxEntries = 5 })
	if x.api.MaxEntries() != 5 {
		t.Errorf("MaxEntries %d", x.api.MaxEntries())
	}
	tok := issue(t, x.m, auth.TokenRequest{Kind: auth.APIToken, Name: "t", Port: auth.AdminPort,
		Scopes: []auth.Scope{auth.PolicyWrite}})
	who, err := x.api.Authenticate(addrCtx("192.0.2.1"), bearer(AdminAPIPort, tok))
	if err != nil {
		t.Fatal(err)
	}
	for _, port := range []APIPort{AdminAPIPort, UserAPIPort} {
		who.port = port
		err = x.st.WriteAgreed(context.Background(), func(tx *store.Agreed) error {
			return x.api.AppendAuditParts(context.Background(), tx, who, audit.Event{Kind: audit.SettingChange,
				Changes: []audit.Change{{Key: "feed.max_age", Old: `"24h"`, New: `"1h"`}}})
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	rows, err := x.st.AuditEntries(context.Background(), store.AuditFilter{}, store.AuditPage{Limit: 2})
	if err != nil || len(rows) != 2 || rows[0].Kind != "setting.change" || rows[0].Port != "user" {
		t.Errorf("%+v, %v", rows, err)
	}
}
