// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package settings

import (
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/mirrors"
	"github.com/tobias-nawa/mirror/internal/store"
)

// dbMirror puts the npm mirror name of the database in force, as createMirror stores it.
func (f *fixture) dbMirror(name string) {
	f.t.Helper()
	err := f.st.WriteAgreed(f.ctx, func(a *store.Agreed) error {
		for key, value := range map[string]string{"type": `"npm"`, "upstream": `"https://registry.example/"`} {
			if err := a.SetSetting(f.ctx, store.Setting{Key: "mirrors." + name + "." + key, Value: value,
				ChangedBy: "token:t", ChangedAt: now, MirrorType: "npm"}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		f.t.Fatal(err)
	}
	res, err := mirrors.Effective(f.ctx, f.st, f.api.Settings())
	if err != nil || res.Settings.Mirrors[name] == nil {
		f.t.Fatalf("the mirror of the database: %+v %v", res, err)
	}
	commit, err := f.api.PrepareReload(res.Settings)
	if err != nil {
		f.t.Fatal(err)
	}
	commit()
}

// row returns the value and the package type of the row key, or "" for none.
func (f *fixture) row(key string) (value, typ string) {
	f.t.Helper()
	rows, err := f.st.Settings(f.ctx)
	if err != nil {
		f.t.Fatal(err)
	}
	for _, r := range rows {
		if r.Key == key {
			return r.Value, r.MirrorType
		}
	}
	return "", ""
}

// TestUpdateAMirrorOfTheDatabase: the keys of the policy and cache tables of a mirror added through the API are rows
// of the mirror, which updateSettings changes with the scope of their table; the mirror stays in force with them.
func TestUpdateAMirrorOfTheDatabase(t *testing.T) {
	f := newFixture(t)
	f.dbMirror("api")
	if _, err := f.patch(f.policy, `{"mirrors.api.policy.cooldown":"14d",`+
		`"mirrors.api.policy.reason":"a new mirror"}`); err != nil {
		t.Fatal(err)
	}
	m := f.api.Settings().Mirrors["api"]
	if v, typ := f.row("mirrors.api.policy.cooldown"); v != `"14d"` || typ != "npm" || m == nil || !m.Database ||
		m.Policy.Cooldown == nil || *m.Policy.Cooldown != 14*24*time.Hour {
		t.Errorf("row %s %s, mirror %+v", v, typ, m)
	}
	if e := f.lastAudit(); e.Kind != "setting.change" ||
		!strings.Contains(string(e.Details), "mirrors.api.policy.cooldown") {
		t.Errorf("entry %s %s", e.Kind, e.Details)
	}
	if _, err := f.patch(f.cache, `{"mirrors.api.cache.max_unused":"30d"}`); err != nil {
		t.Fatal(err)
	}
	if _, err := f.patch(f.policy, `{"mirrors.api.policy.cooldown":null,`+
		`"mirrors.api.policy.reason":"back to the type"}`); err != nil {
		t.Fatal(err)
	}
	if v, _ := f.row("mirrors.api.policy.cooldown"); v != "" || f.api.Settings().Mirrors["api"] == nil {
		t.Errorf("the removed row: %s", v)
	}
}

// TestUpdateRefusesTheOtherKeysOfAMirrorOfTheDatabase: the keys of a mirror added through the API outside its policy
// and cache tables change only through updateMirror.
func TestUpdateRefusesTheOtherKeysOfAMirrorOfTheDatabase(t *testing.T) {
	f := newFixture(t)
	f.dbMirror("api")
	if _, err := f.patch(f.policy, `{"mirrors.api.upstream":"https://other.example/"}`); code(err) !=
		service.ProblemForbidden {
		t.Errorf("the upstream with policy.write: %v", err)
	}
	_, err := f.patch(f.mirrors, `{"mirrors.api.upstream":"https://other.example/"}`)
	if code(err) != service.ProblemInvalidRequest || !strings.Contains(err.Error(), "updateMirror") {
		t.Errorf("the upstream with mirrors.write: %v", err)
	}
	// A value that the checks of the mirror refuse would stop serving it: nothing changes.
	_, err = f.patch(f.policy, `{"mirrors.api.policy.cooldown":"soon"}`)
	if code(err) != service.ProblemInvalidRequest || !strings.Contains(err.Error(), "api") {
		t.Errorf("a cooldown that is no duration: %v", err)
	}
	if v, _ := f.row("mirrors.api.policy.cooldown"); v != "" {
		t.Errorf("a refused change wrote %s", v)
	}
}
