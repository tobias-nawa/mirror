// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package store

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"
	"time"
)

func samplePin(mirror, pkg, version string) Pin {
	return Pin{Mirror: mirror, Type: "npm", Package: pkg, Version: version, PinnedBy: "token:1111222233334444",
		PinnedAt: entryAt}
}

func addPin(t *testing.T, s *Store, p Pin) Pin {
	t.Helper()
	var out Pin
	err := write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		out, err = a.AddPin(ctx, p)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestPins(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	one := addPin(t, s, samplePin("npm-main", "left-pad", "1.3.0"))
	all := addPin(t, s, samplePin("npm-main", "left-pad", ""))
	other := addPin(t, s, samplePin("npm-other", "axios", ""))
	want := samplePin("npm-main", "left-pad", "1.3.0")
	want.ID, want.PinnedAt = 1, entryAt.Truncate(time.Microsecond)
	if one != want {
		t.Fatalf("added %+v, want %+v", one, want)
	}
	if got, err := s.Pins(ctx, "npm-main"); err != nil || !reflect.DeepEqual(got, []Pin{one, all}) {
		t.Errorf("pins of npm-main: %+v, %v", got, err)
	}
	if got, err := s.Pins(ctx, ""); err != nil || len(got) != 3 {
		t.Errorf("every pin: %+v, %v", got, err)
	}
	if got, err := s.Pin(ctx, other.ID); err != nil || got != other {
		t.Errorf("one pin: %+v, %v", got, err)
	}
	removePinInTx(t, s, all, other)
	if _, err := s.Pin(ctx, all.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed pin: %v", err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemovePin(ctx, all.ID) }); !errors.Is(err,
		ErrNotFound) {
		t.Errorf("a second removal: %v", err)
	}
	// The id of a removed pin is never given to a later one.
	if next := addPin(t, s, samplePin("npm-main", "b", "")); next.ID <= other.ID {
		t.Errorf("id %d after the removal of id %d", next.ID, all.ID)
	}
}

// removePinInTx reads the pins in a transaction and removes all there.
func removePinInTx(t *testing.T, s *Store, all, other Pin) {
	t.Helper()
	err := write(s, func(ctx context.Context, a *Agreed) error {
		n, err := a.CountPins(ctx, "npm-main")
		in, ierr := a.Pin(ctx, all.ID)
		list, lerr := a.Pins(ctx, "npm-other")
		if err != nil || ierr != nil || lerr != nil || n != 2 || in != all || !reflect.DeepEqual(list, []Pin{other}) {
			t.Errorf("in the transaction: %d %+v %+v, %v %v %v", n, in, list, err, ierr, lerr)
		}
		return a.RemovePin(ctx, all.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestPinRefused(t *testing.T) {
	s := newStore(t)
	addPin(t, s, samplePin("npm-main", "left-pad", "1.3.0"))
	long := samplePin("npm-main", strings.Repeat("a", 1025), "")
	for _, c := range []struct {
		name string
		p    Pin
		want string
	}{
		{"no mirror", samplePin("", "a", ""), "needs a mirror"},
		{"no type", Pin{Mirror: "m", Package: "a", PinnedBy: "x", PinnedAt: entryAt}, "package type"},
		{"prefix", samplePin("m", "a*", ""), "never a prefix"},
		{"no time", Pin{Mirror: "m", Type: "npm", Package: "a", PinnedBy: "x"}, "the time"},
		{"year 10000", Pin{Mirror: "m", Type: "npm", Package: "a", PinnedBy: "x",
			PinnedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, "year"},
		{"unknown type", Pin{Mirror: "m", Type: "deb", Package: "a", PinnedBy: "x", PinnedAt: entryAt},
			"pin_has_package_type"},
		{"same key", samplePin("npm-main", "left-pad", "1.3.0"), "never replaced"},
		{"too long", long, "longer than the API allows"},
	} {
		err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddPin(ctx, c.p)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	err := write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.tx.ExecContext(ctx, "UPDATE pins SET package = 'b'")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "never changed") {
		t.Errorf("an update: %v", err)
	}
}

func sampleNamespace(typ, ns string) Namespace {
	return Namespace{Type: typ, Namespace: ns, CreatedBy: "token:1111222233334444", CreatedAt: entryAt}
}

func addNamespace(t *testing.T, s *Store, n Namespace) Namespace {
	t.Helper()
	var out Namespace
	err := write(s, func(ctx context.Context, a *Agreed) error {
		var err error
		out, err = a.AddNamespace(ctx, n)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func TestNamespaces(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	before := s.EntryChanges()
	corp := addNamespace(t, s, sampleNamespace("npm", "@corp/*"))
	exact := addNamespace(t, s, sampleNamespace("pypi", "corp-billing"))
	if s.EntryChanges() != before+2 {
		t.Errorf("two namespaces counted %d changes", s.EntryChanges()-before)
	}
	if got, err := s.Namespaces(ctx); err != nil || !reflect.DeepEqual(got, []Namespace{corp, exact}) {
		t.Errorf("namespaces: %+v, %v", got, err)
	}
	if got, err := s.Namespace(ctx, exact.ID); err != nil || got != exact {
		t.Errorf("one namespace: %+v, %v", got, err)
	}
	removeNamespaceInTx(t, s, corp)
	if s.EntryChanges() != before+3 {
		t.Errorf("a removal counted no change")
	}
	if _, err := s.Namespace(ctx, corp.ID); !errors.Is(err, ErrNotFound) {
		t.Errorf("a removed namespace: %v", err)
	}
	if err := write(s, func(ctx context.Context, a *Agreed) error { return a.RemoveNamespace(ctx, corp.ID) }); !errors.Is(
		err, ErrNotFound) {
		t.Errorf("a second removal: %v", err)
	}
	if next := addNamespace(t, s, sampleNamespace("npm", "@other/*")); next.ID <= exact.ID {
		t.Errorf("id %d is used again", next.ID)
	}
}

// removeNamespaceInTx reads the namespaces in a transaction and removes corp there.
func removeNamespaceInTx(t *testing.T, s *Store, corp Namespace) {
	t.Helper()
	err := write(s, func(ctx context.Context, a *Agreed) error {
		n, err := a.CountNamespaces(ctx, "npm")
		in, ierr := a.Namespace(ctx, corp.ID)
		list, lerr := a.Namespaces(ctx)
		if err != nil || ierr != nil || lerr != nil || n != 1 || in != corp || len(list) != 2 {
			t.Errorf("in the transaction: %d %+v %+v, %v %v %v", n, in, list, err, ierr, lerr)
		}
		return a.RemoveNamespace(ctx, corp.ID)
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestNamespaceRefused(t *testing.T) {
	s := newStore(t)
	addNamespace(t, s, sampleNamespace("npm", "@corp/*"))
	for _, c := range []struct {
		name string
		n    Namespace
		want string
	}{
		{"no type", sampleNamespace("", "a"), "needs a package type"},
		{"no time", Namespace{Type: "npm", Namespace: "a", CreatedBy: "x"}, "the time"},
		{"year 10000", Namespace{Type: "npm", Namespace: "a", CreatedBy: "x",
			CreatedAt: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}, "year"},
		{"star inside", sampleNamespace("npm", "a*b"), "CHECK"},
		{"same key", sampleNamespace("npm", "@corp/*"), "never replaced"},
		{"too long", sampleNamespace("npm", strings.Repeat("a", 301)), "longer than the API allows"},
	} {
		err := write(s, func(ctx context.Context, a *Agreed) error {
			_, err := a.AddNamespace(ctx, c.n)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
	}
	err := write(s, func(ctx context.Context, a *Agreed) error {
		_, err := a.tx.ExecContext(ctx, "UPDATE private_namespaces SET namespace = 'b'")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "never changed") {
		t.Errorf("an update: %v", err)
	}
}

// TestSettingsFit: the schema refuses a setting longer than the API allows, and Agreed reads the settings in its
// transaction.
func TestSettingsFit(t *testing.T) {
	s := newStore(t)
	set := func(key, value string) error {
		return write(s, func(ctx context.Context, a *Agreed) error {
			return a.SetSetting(ctx, Setting{Key: key, Value: value, ChangedBy: "token:1", ChangedAt: entryAt})
		})
	}
	if err := set("policy.cooldown", `"7d"`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ key, value string }{
		{strings.Repeat("k", 401), `"7d"`},
		{"policy.cooldown", strings.Repeat("v", 65537)},
		{"policy.reason", strings.Repeat("v", 65537)},
	} {
		if err := set(c.key, c.value); err == nil || !strings.Contains(err.Error(), "longer than the API allows") {
			t.Errorf("%.20s: %v", c.key, err)
		}
	}
	err := write(s, func(ctx context.Context, a *Agreed) error {
		list, err := a.Settings(ctx)
		if err != nil || len(list) != 1 || list[0].Value != `"7d"` {
			t.Errorf("in the transaction: %+v, %v", list, err)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// TestPinsAndNamespacesFail: every read and write of pins and namespaces reports a database that fails.
func TestPinsAndNamespacesFail(t *testing.T) {
	s := newStore(t)
	p := addPin(t, s, samplePin("npm-main", "left-pad", ""))
	n := addNamespace(t, s, sampleNamespace("npm", "@corp/*"))
	reads := map[string]func(context.Context) error{
		"Pins":       func(ctx context.Context) error { _, err := s.Pins(ctx, "npm-main"); return err },
		"Pin":        func(ctx context.Context) error { _, err := s.Pin(ctx, p.ID); return err },
		"Namespaces": func(ctx context.Context) error { _, err := s.Namespaces(ctx); return err },
		"Namespace":  func(ctx context.Context) error { _, err := s.Namespace(ctx, n.ID); return err },
	}
	for name, fn := range reads {
		sweep(t, name, fn)
	}
	i := 0
	writes := map[string]func(context.Context, *Agreed) error{
		"AddPin": func(ctx context.Context, a *Agreed) error {
			i++
			_, err := a.AddPin(ctx, samplePin("npm-main", "p"+strings.Repeat("x", i), ""))
			return err
		},
		"AddNamespace": func(ctx context.Context, a *Agreed) error {
			i++
			_, err := a.AddNamespace(ctx, sampleNamespace("npm", "n"+strings.Repeat("x", i)))
			return err
		},
		"CountPins":       func(ctx context.Context, a *Agreed) error { _, err := a.CountPins(ctx, "m"); return err },
		"CountNamespaces": func(ctx context.Context, a *Agreed) error { _, err := a.CountNamespaces(ctx, "npm"); return err },
		"RemovePin":       func(ctx context.Context, a *Agreed) error { return a.RemovePin(ctx, p.ID) },
		"RemoveNamespace": func(ctx context.Context, a *Agreed) error { return a.RemoveNamespace(ctx, n.ID) },
		"Settings":        func(ctx context.Context, a *Agreed) error { _, err := a.Settings(ctx); return err },
	}
	for name, fn := range writes {
		sweep(t, name, func(ctx context.Context) error {
			return s.WriteAgreed(ctx, func(a *Agreed) error { return fn(ctx, a) })
		})
	}
}
