// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package metrics writes the numbers of mirror in the OpenMetrics text format, version 1.0.0, and serves them on
// the one route of the metrics port (docs/concepts/12-alerts-and-metrics.md, "Metrics" and "The metrics port"). It
// imports nothing of mirror: the caller collects the families and checks the credential.
package metrics

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// ContentType is the media type of an exposition in the OpenMetrics text format, version 1.0.0
// (https://prometheus.io/docs/specs/om/open_metrics_spec/, "Overall Structure").
const ContentType = "application/openmetrics-text; version=1.0.0; charset=utf-8"

// Type is the type of a metric family.
type Type string

// The types that mirror exposes (docs/concepts/12-alerts-and-metrics.md, "Metric families").
const (
	Counter  Type = "counter"
	Gauge    Type = "gauge"
	Info     Type = "info"
	StateSet Type = "stateset"
)

// Label is one label of a sample.
type Label struct{ Name, Value string }

// Sample is one sample of a family. It has no timestamp: the monitoring system sets its own
// (docs/concepts/12-alerts-and-metrics.md, "Metrics").
type Sample struct {
	Labels []Label
	Value  float64
}

// Family is one metric family. Name is the family name without the suffix that the type adds: a counter sample ends
// in _total and an info sample in _info. A stateset sample carries a label named like the family, whose value is
// the state. Unit is "", "seconds", or "bytes"; a family with a unit has a name that ends in _<unit>.
type Family struct {
	Name    string
	Type    Type
	Unit    string
	Help    string
	Samples []Sample
}

// ErrInvalid means a family breaks a rule of the format or of mirror; Write wrote nothing.
var ErrInvalid = errors.New("metrics: the family breaks a rule of the exposition")

var (
	familyName = regexp.MustCompile(`^mirror_[a-z][a-z0-9_]*$`)
	labelName  = regexp.MustCompile(`^[a-z][a-z0-9_]*$`)
	// labelValue is the charset of the fixed sets of decision 0053: no value needs escaping, and a name that a
	// person chose rarely fits by chance.
	labelValue = regexp.MustCompile(`^[A-Za-z0-9._+-]{1,64}$`)
)

// reservedSuffixes are the suffixes of the sample names of the OpenMetrics types; a family name ending in one would
// clash with a sample name (https://prometheus.io/docs/specs/om/open_metrics_spec/, "Suffixes").
var reservedSuffixes = []string{"_total", "_info", "_bucket", "_count", "_sum", "_created", "_gcount", "_gsum"}

// reservedLabels are the label names that the histogram and summary types own.
var reservedLabels = []string{"le", "quantile"}

// Write checks every family and writes the exposition to w, ending with # EOF. When a family breaks a rule it
// writes nothing and returns an error that wraps ErrInvalid.
func Write(w io.Writer, fams []Family) error {
	seen := map[string]bool{}
	for _, f := range fams {
		if err := checkFamily(f); err != nil {
			return fmt.Errorf("%w: %s: %s", ErrInvalid, f.Name, err)
		}
		if seen[f.Name] {
			return fmt.Errorf("%w: %s: the family appears twice", ErrInvalid, f.Name)
		}
		seen[f.Name] = true
	}
	bw := bufio.NewWriter(w)
	for _, f := range fams {
		writeFamily(bw, f)
	}
	bw.WriteString("# EOF\n")
	return bw.Flush()
}

// checkFamily checks the name, type, unit, help, and samples of f.
func checkFamily(f Family) error {
	if !familyName.MatchString(f.Name) || strings.Contains(f.Name, "__") {
		return errors.New("the name is not mirror_ in snake case")
	}
	for _, s := range reservedSuffixes {
		if strings.HasSuffix(f.Name, s) {
			return errors.New("the name ends in a suffix that the type adds")
		}
	}
	if err := checkTypeAndUnit(f); err != nil {
		return err
	}
	for _, r := range f.Help {
		if r < 0x20 || r > 0x7e {
			return errors.New("the help is not printable ASCII")
		}
	}
	return checkSamples(f)
}

// checkTypeAndUnit checks the type of f, and that a unit is a base unit that ends the name of a family of numbers.
func checkTypeAndUnit(f Family) error {
	switch f.Type {
	case Counter, Gauge, Info, StateSet:
	default:
		return errors.New("the type is not counter, gauge, info, or stateset")
	}
	switch {
	case f.Unit == "":
		return nil
	case f.Unit != "seconds" && f.Unit != "bytes":
		return errors.New("the unit is not seconds or bytes")
	case !strings.HasSuffix(f.Name, "_"+f.Unit):
		return errors.New("the name does not end with its unit")
	case f.Type == Info || f.Type == StateSet:
		return errors.New("an info or stateset family has no unit")
	}
	return nil
}

// checkSamples checks the labels and the value of every sample of f, and that no label set appears twice.
func checkSamples(f Family) error {
	sets := map[string]bool{}
	for _, s := range f.Samples {
		if err := checkLabels(f, s.Labels); err != nil {
			return err
		}
		if err := checkValue(f.Type, s.Value); err != nil {
			return err
		}
		key := labelKey(s.Labels)
		if sets[key] {
			return errors.New("a label set appears twice")
		}
		sets[key] = true
	}
	return nil
}

// checkLabels checks the names and values of labels of a sample of f.
func checkLabels(f Family, labels []Label) error {
	names := map[string]bool{}
	for _, l := range labels {
		switch {
		case !labelName.MatchString(l.Name) || strings.Contains(l.Name, "__"):
			return errors.New("a label name is not in snake case")
		case slices.Contains(reservedLabels, l.Name):
			return errors.New("a label name is reserved for histograms and summaries")
		case names[l.Name]:
			return errors.New("a label name appears twice")
		case !labelValue.MatchString(l.Value):
			return errors.New("a label value is empty, too long, or outside the fixed charset")
		case l.Name == f.Name && f.Type != StateSet:
			return errors.New("only a stateset has a label named like the family")
		}
		names[l.Name] = true
	}
	if f.Type == StateSet && !names[f.Name] {
		return errors.New("a stateset sample has no label named like the family")
	}
	return nil
}

// checkValue checks a value against the type: no NaN or infinity, a counter is not negative, an info sample is 1,
// and a state is 0 or 1 (https://prometheus.io/docs/specs/om/open_metrics_spec/, "Metric Types").
func checkValue(t Type, v float64) error {
	switch {
	case math.IsNaN(v) || math.IsInf(v, 0):
		return errors.New("a value is not a finite number")
	case t == Counter && v < 0:
		return errors.New("a counter is negative")
	case t == Info && v != 1:
		return errors.New("an info sample is not 1")
	case t == StateSet && v != 0 && v != 1:
		return errors.New("a state is not 0 or 1")
	}
	return nil
}

// labelKey is the label set as one text, in the order of the names, so that two orders of one set compare equal.
func labelKey(labels []Label) string {
	parts := make([]string, len(labels))
	for i, l := range labels {
		parts[i] = l.Name + "\x00" + l.Value
	}
	slices.Sort(parts)
	return strings.Join(parts, "\x01")
}

// writeFamily writes the descriptors and the samples of f. Write checked f before.
func writeFamily(w *bufio.Writer, f Family) {
	w.WriteString("# TYPE " + f.Name + " " + string(f.Type) + "\n")
	if f.Unit != "" {
		w.WriteString("# UNIT " + f.Name + " " + f.Unit + "\n")
	}
	if f.Help != "" {
		w.WriteString("# HELP " + f.Name + " " + escape(f.Help) + "\n")
	}
	name := f.Name
	switch f.Type {
	case Counter:
		name += "_total"
	case Info:
		name += "_info"
	}
	for _, s := range f.Samples {
		w.WriteString(name)
		if len(s.Labels) > 0 {
			w.WriteByte('{')
			for i, l := range s.Labels {
				if i > 0 {
					w.WriteByte(',')
				}
				w.WriteString(l.Name + `="` + escape(l.Value) + `"`)
			}
			w.WriteByte('}')
		}
		w.WriteString(" " + formatValue(s.Value) + "\n")
	}
}

// escape escapes a label value or a help text as the format requires. The checks leave nothing to escape, so this
// only guards against a later change of the charset.
func escape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(s)
}

// maxExact is 2^53, the bound below which every integer is exact in a float64.
const maxExact = 1 << 53

// formatValue writes an integral value as an integer and any other value in the shortest form that reads back the
// same.
func formatValue(v float64) string {
	if v == math.Trunc(v) && math.Abs(v) < maxExact {
		return strconv.FormatInt(int64(v), 10)
	}
	return strconv.FormatFloat(v, 'g', -1, 64)
}
