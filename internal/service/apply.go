// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package service

import (
	"context"
	"errors"
	"strings"

	"github.com/tobias-nawa/mirror/internal/config"
	"github.com/tobias-nawa/mirror/internal/store"
)

// Applier puts a change of the agreed state of the database that the settings read in force: the settings of
// updateSettings and the private namespaces (docs/concepts/07-configuration.md, "Which value wins"). cmd/mirror
// implements it with the reload path, so such a change takes effect without a restart, as a reload does.
type Applier interface {
	// Apply holds the lock of the reloads. It calls stored for the state the new settings are built from, loads
	// the config file of the node with it, adds the mirrors of the database from its MirrorRows (mirrors.Join),
	// and checks the result as a reload does. Then it calls write with the
	// settings in force and the new ones; write runs the change of the database. Once write returned nil, the new
	// settings are in force. A finding about the new settings is a *Refused; nothing changed then.
	Apply(ctx context.Context, stored func(ctx context.Context) (config.Stored, error),
		write func(old, next *config.Settings) error) error
	// Hold holds the lock of the reloads and calls fn with the settings in force, for a change that depends on
	// them without changing them, such as a pin that a mirror with cache.mode "off" refuses. No reload and no
	// Apply runs until fn returned.
	Hold(ctx context.Context, fn func(s *config.Settings) error) error
}

// Refused is a change of the settings that a check of the new settings refuses: a finding of the config reference,
// or a check of the reload. Msg says what to change and holds no path and no value of a secret.
type Refused struct {
	Msg string
}

func (r *Refused) Error() string { return r.Msg }

// errNoApplier is a change of the settings on a node that cannot put it in force.
var errNoApplier = NewProblem(ProblemInternal, "this node cannot put a change of the settings in force; nothing "+
	"changed")

// Apply runs a change of the settings or the private namespaces through the Applier (see Applier.Apply). A finding
// about the new settings gets invalid-request with its message; a problem of stored or write reaches the caller;
// any other failure is logged with a fixed text and nothing changed.
func (a *API) Apply(ctx context.Context, stored func(ctx context.Context) (config.Stored, error),
	write func(old, next *config.Settings) error) error {
	if a.applier == nil {
		return errNoApplier
	}
	return a.applied(a.applier.Apply(ctx, stored, write))
}

// Hold runs fn under the lock of the reloads with the settings in force (see Applier.Hold). A problem of fn reaches
// the caller; any other failure is logged with a fixed text.
func (a *API) Hold(ctx context.Context, fn func(s *config.Settings) error) error {
	if a.applier == nil {
		return errNoApplier
	}
	return a.applied(a.applier.Hold(ctx, fn))
}

// applied maps the error of an Applier to the answer of the API.
func (a *API) applied(err error) error {
	var p *Problem
	var r *Refused
	var list config.ErrorList
	var one *config.Error
	switch {
	case err == nil, errors.As(err, &p), errors.Is(err, context.DeadlineExceeded):
		return err
	case errors.As(err, &r):
		return InvalidBody(r.Msg)
	case errors.As(err, &list) && len(list) > 0:
		return InvalidBody(findingText(list))
	case errors.As(err, &one):
		return InvalidBody(one.Msg)
	}
	a.logger.Error("an API change of the settings failed", "cause", "apply")
	return NewProblem(ProblemInternal, "mirror cannot put the change in force now, and nothing changed; the log "+
		"of the node has the details")
}

// InvalidBody is an invalid-request about a request body as a whole, such as a change that the new settings refuse.
func InvalidBody(msg string) *Problem {
	return &Problem{Code: ProblemInvalidRequest, Detail: msg, Errors: []FieldError{{Pointer: "", Message: msg}}}
}

// findingText joins the messages of the findings without the name of the config file, which holds a path.
func findingText(list config.ErrorList) string {
	parts := make([]string, 0, len(list))
	for _, e := range list {
		parts = append(parts, e.Msg)
	}
	return strings.Join(parts, " ")
}

// StoredState reads the agreed state of the database that the settings read: the settings and the private
// namespaces. cmd/mirror reads it at the start and at a reload; Apply reads it in the transaction of a change.
func StoredState(ctx context.Context, settings func(context.Context) ([]store.Setting, error),
	namespaces func(context.Context) ([]store.Namespace, error)) (config.Stored, error) {
	rows, err := settings(ctx)
	if err != nil {
		return config.Stored{}, err
	}
	ns, err := namespaces(ctx)
	if err != nil {
		return config.Stored{}, err
	}
	st := config.Stored{Settings: make(map[string]string, len(rows)), Types: map[string]string{},
		Namespaces: map[string][]string{}, MirrorRows: map[string]string{}}
	ownRows := databaseMirrors(rows)
	for _, r := range rows {
		if ownRows[MirrorOfKey(r.Key)] {
			st.MirrorRows[r.Key] = r.Value
			continue
		}
		st.Settings[r.Key] = r.Value
		if r.MirrorType != "" {
			st.Types[r.Key] = r.MirrorType
		}
	}
	for _, n := range ns {
		st.Namespaces[n.Type] = append(st.Namespaces[n.Type], n.Namespace)
	}
	return st, nil
}

// MirrorOfKey returns the name of the mirror of a key mirrors.<name>.<rest>, or "" for any other key.
func MirrorOfKey(key string) string {
	rest, ok := strings.CutPrefix(key, "mirrors.")
	if !ok {
		return ""
	}
	name, _, ok := strings.Cut(rest, ".")
	if !ok {
		return ""
	}
	return name
}

// databaseMirrors returns the names of the mirrors that the rows define: those with a row mirrors.<name>.type. Such a
// mirror was added through the API, and its rows are read as a mirror, not as settings of a mirror of the file
// (docs/concepts/07-configuration.md, "Which value wins").
func databaseMirrors(rows []store.Setting) map[string]bool {
	out := map[string]bool{}
	for _, r := range rows {
		if name := MirrorOfKey(r.Key); name != "" && r.Key == "mirrors."+name+".type" {
			out[name] = true
		}
	}
	return out
}
