// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package alerts

import (
	"context"
	"slices"
	"strings"
	"time"
)

// CheckState is the state of one check of the status endpoint, from the active alerts of its kinds.
type CheckState struct {
	// Severity is the severity of the most severe active alert; empty when none is active.
	Severity Severity
	// Count is the number of active alerts, and Kinds their kinds, in the order of their names.
	Count int
	Kinds []string
	// Since is the newest raise among the active alerts of Severity. With none active, it is the newest end of an
	// alert of the check, the time the check went back to off; zero when no alert of the check ended.
	Since time.Time
}

// checkName is the check of kind k; a kind this version does not know belongs to the cluster check.
func checkName(k string) string {
	if c := CheckOf(k); c != "" {
		return c
	}
	return "cluster"
}

// CheckStates returns the state of each check that has an active alert or an ended one. It reads one row for each
// kind and severity, so the number of active alerts does not bound it.
func (a *Alerts) CheckStates(ctx context.Context) (map[string]CheckState, error) {
	counts, err := a.st.ActiveCounts(ctx, a.node)
	if err != nil {
		return nil, err
	}
	ended, err := a.st.LastEnded(ctx, a.node)
	if err != nil {
		return nil, err
	}
	out := map[string]CheckState{}
	for _, c := range counts {
		name := checkName(c.Kind)
		st := out[name]
		sev := Severity(c.Severity)
		switch {
		case sev.rank() > st.Severity.rank():
			st.Severity, st.Since = sev, c.Newest
		case sev == st.Severity && c.Newest.After(st.Since):
			st.Since = c.Newest
		}
		st.Count += c.Count
		if !slices.Contains(st.Kinds, c.Kind) {
			st.Kinds = append(st.Kinds, c.Kind)
		}
		out[name] = st
	}
	for kind, t := range ended {
		name := checkName(kind)
		if st := out[name]; st.Count == 0 && t.After(st.Since) {
			out[name] = CheckState{Since: t}
		}
	}
	return out, nil
}

// KindCount is the number of active alerts of one kind on this node: the cluster alerts and its node alerts.
type KindCount struct {
	Kind     string
	Severity Severity
	Scope    Scope
	Count    int
}

// KindCounts returns a count for every kind that mirror raises, in the order of the names, with 0 for a kind
// without an active alert, for the metrics (docs/concepts/12-alerts-and-metrics.md, "Metric families"). A kind of
// another version is left out: a metric takes only label values that this version fixes (decision 0053).
func (a *Alerts) KindCounts(ctx context.Context) ([]KindCount, error) {
	counts, err := a.st.ActiveCounts(ctx, a.node)
	if err != nil {
		return nil, err
	}
	active := map[string]int{}
	for _, c := range counts {
		active[c.Kind] += c.Count
	}
	out := make([]KindCount, 0, len(kinds))
	for name, k := range kinds {
		out = append(out, KindCount{Kind: name, Severity: k.severity, Scope: k.scope, Count: active[name]})
	}
	slices.SortFunc(out, func(x, y KindCount) int { return strings.Compare(x.Kind, y.Kind) })
	return out, nil
}
