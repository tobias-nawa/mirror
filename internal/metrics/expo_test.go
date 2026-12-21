// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package metrics

import (
	"bufio"
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// sampleFamilies are one family of each type, with a unit, help, and labels, as mirror exposes them.
func sampleFamilies() []Family {
	return []Family{
		{Name: "mirror_build", Type: Info, Samples: []Sample{{Labels: []Label{{"version", "1.0.0"},
			{"go_version", "go1.27.5"}}, Value: 1}}},
		{Name: "mirror_http_requests", Type: Counter, Help: `requests "answered" \ by port`, Samples: []Sample{
			{Labels: []Label{{"port", "repository"}, {"class", "2xx"}}, Value: 18241}}},
		{Name: "mirror_cache_size_bytes", Type: Gauge, Unit: "bytes", Samples: []Sample{{Value: 41231564800}}},
		{Name: "mirror_feed_max_age_seconds", Type: Gauge, Unit: "seconds", Samples: []Sample{{Value: 0.25},
			{Labels: []Label{{"type", "npm"}}, Value: 1e300}, {Labels: []Label{{"type", "go"}}, Value: -3}}},
		{Name: "mirror_check", Type: StateSet, Samples: []Sample{
			{Labels: []Label{{"check", "feed"}, {"mirror_check", "ok"}}, Value: 1},
			{Labels: []Label{{"check", "feed"}, {"mirror_check", "off"}}, Value: 0}}},
		{Name: "mirror_alerts", Type: Gauge},
	}
}

const sampleDocument = `# TYPE mirror_build info
mirror_build_info{version="1.0.0",go_version="go1.27.5"} 1
# TYPE mirror_http_requests counter
# HELP mirror_http_requests requests \"answered\" \\ by port
mirror_http_requests_total{port="repository",class="2xx"} 18241
# TYPE mirror_cache_size_bytes gauge
# UNIT mirror_cache_size_bytes bytes
mirror_cache_size_bytes 41231564800
# TYPE mirror_feed_max_age_seconds gauge
# UNIT mirror_feed_max_age_seconds seconds
mirror_feed_max_age_seconds 0.25
mirror_feed_max_age_seconds{type="npm"} 1e+300
mirror_feed_max_age_seconds{type="go"} -3
# TYPE mirror_check stateset
mirror_check{check="feed",mirror_check="ok"} 1
mirror_check{check="feed",mirror_check="off"} 0
# TYPE mirror_alerts gauge
# EOF
`

func TestWrite(t *testing.T) {
	var b strings.Builder
	if err := Write(&b, sampleFamilies()); err != nil {
		t.Fatal(err)
	}
	if b.String() != sampleDocument {
		t.Errorf("Write =\n%s\nwant\n%s", b.String(), sampleDocument)
	}
	parse(t, b.String())
	b.Reset()
	if err := Write(&b, nil); err != nil || b.String() != "# EOF\n" {
		t.Errorf("no family: %q, %v", b.String(), err)
	}
}

// TestWriteRefuses checks each rule: a family that breaks one writes nothing.
func TestWriteRefuses(t *testing.T) {
	one := func(name string, typ Type, unit string, labels []Label, v float64) []Family {
		return []Family{{Name: name, Type: typ, Unit: unit, Samples: []Sample{{Labels: labels, Value: v}}}}
	}
	nan, inf := math.NaN(), math.Inf(1)
	ok := []Label{{"type", "npm"}}
	for name, fams := range map[string][]Family{
		"no prefix":          one("http_requests", Gauge, "", nil, 1),
		"upper case":         one("mirror_Requests", Gauge, "", nil, 1),
		"double underscore":  one("mirror__requests", Gauge, "", nil, 1),
		"suffix _total":      one("mirror_requests_total", Counter, "", nil, 1),
		"suffix _info":       one("mirror_build_info", Info, "", nil, 1),
		"suffix _created":    one("mirror_requests_created", Gauge, "", nil, 1),
		"unknown type":       one("mirror_requests", Type("histogram"), "", nil, 1),
		"unknown unit":       one("mirror_size_kilobytes", Gauge, "kilobytes", nil, 1),
		"unit not in name":   one("mirror_size", Gauge, "bytes", nil, 1),
		"unit on info":       one("mirror_size_bytes", Info, "bytes", nil, 1),
		"label name":         one("mirror_requests", Gauge, "", []Label{{"Type", "npm"}}, 1),
		"label double _":     one("mirror_requests", Gauge, "", []Label{{"a__b", "npm"}}, 1),
		"label le":           one("mirror_requests", Gauge, "", []Label{{"le", "1"}}, 1),
		"label quantile":     one("mirror_requests", Gauge, "", []Label{{"quantile", "1"}}, 1),
		"label twice":        one("mirror_requests", Gauge, "", []Label{{"type", "npm"}, {"type", "go"}}, 1),
		"empty value":        one("mirror_requests", Gauge, "", []Label{{"type", ""}}, 1),
		"value with space":   one("mirror_requests", Gauge, "", []Label{{"type", "a b"}}, 1),
		"value with quote":   one("mirror_requests", Gauge, "", []Label{{"type", `a"b`}}, 1),
		"value with newline": one("mirror_requests", Gauge, "", []Label{{"type", "a\nb"}}, 1),
		"value too long":     one("mirror_requests", Gauge, "", []Label{{"type", strings.Repeat("a", 65)}}, 1),
		"family label":       one("mirror_requests", Gauge, "", []Label{{"mirror_requests", "a"}}, 1),
		"stateset no state":  one("mirror_check", StateSet, "", ok, 1),
		"stateset value 2":   one("mirror_check", StateSet, "", []Label{{"mirror_check", "ok"}}, 2),
		"info value 2":       one("mirror_build", Info, "", ok, 2),
		"negative counter":   one("mirror_requests", Counter, "", ok, -1),
		"NaN":                one("mirror_requests", Gauge, "", ok, nan),
		"infinity":           one("mirror_requests", Gauge, "", ok, inf),
		"help with newline":  {{Name: "mirror_requests", Type: Gauge, Help: "a\nb"}},
		"help not ASCII":     {{Name: "mirror_requests", Type: Gauge, Help: "\u00e4"}},
		"family twice": append(one("mirror_requests", Gauge, "", ok, 1),
			one("mirror_requests", Gauge, "", ok, 1)...),
		"label set twice": {{Name: "mirror_requests", Type: Gauge, Samples: []Sample{{Labels: ok}, {Labels: ok}}}},
		"label set reordered": {{Name: "mirror_r", Type: Gauge, Samples: []Sample{
			{Labels: []Label{{"a", "1"}, {"b", "2"}}}, {Labels: []Label{{"b", "2"}, {"a", "1"}}}}}},
	} {
		var b strings.Builder
		err := Write(&b, append(sampleFamilies(), fams...))
		if !errors.Is(err, ErrInvalid) || b.Len() != 0 {
			t.Errorf("%s: %v, wrote %d bytes", name, err, b.Len())
		}
	}
}

// failWriter fails every write.
type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("closed") }

func TestWriteFails(t *testing.T) {
	if err := Write(failWriter{}, sampleFamilies()); err == nil || errors.Is(err, ErrInvalid) {
		t.Errorf("Write to a closed writer: %v", err)
	}
}

func TestFormatValue(t *testing.T) {
	for v, want := range map[float64]string{0: "0", math.Copysign(0, -1): "0", 1: "1", -7: "-7", 0.5: "0.5",
		1 << 53: "9.007199254740992e+15", 1<<53 - 1: "9007199254740991", 1.5e-7: "1.5e-07"} {
		if got := formatValue(v); got != want {
			t.Errorf("formatValue(%v) = %q, want %q", v, got, want)
		}
	}
}

// The grammar of the text format that parse checks (https://prometheus.io/docs/specs/om/open_metrics_spec/, "ABNF").
var (
	descriptorLine = regexp.MustCompile(`^# (TYPE|UNIT|HELP) (mirror_[a-z0-9_]+) (.*)$`)
	sampleLine     = regexp.MustCompile(`^(mirror_[a-z0-9_]+)(\{([a-z_][a-z0-9_]*="[^"\\\n]*"(,[a-z_][a-z0-9_]*="[^"\\\n]*")*)\})? (-?[0-9]+(\.[0-9]+)?(e[+-][0-9]+)?)$`)
)

// parse reads an exposition back with a strict reader and fails t on each problem.
func parse(t *testing.T, doc string) {
	t.Helper()
	for _, p := range problems(doc) {
		t.Error(p)
	}
}

// problems reads an exposition back with a strict reader: the descriptors of a family come before its samples, the
// families are contiguous, every sample name fits its type, and # EOF is the last line.
func problems(doc string) []string {
	if !strings.HasSuffix(doc, "# EOF\n") {
		return []string{"the document does not end with # EOF and a newline"}
	}
	var out []string
	types, done := map[string]string{}, map[string]bool{}
	cur := ""
	sc := bufio.NewScanner(strings.NewReader(strings.TrimSuffix(doc, "# EOF\n")))
	for sc.Scan() {
		line := sc.Text()
		if m := descriptorLine.FindStringSubmatch(line); m != nil {
			if m[2] != cur {
				if done[m[2]] {
					out = append(out, "family "+m[2]+" is not contiguous")
				}
				done[cur], cur = true, m[2]
			}
			if m[1] == "TYPE" {
				types[m[2]] = m[3]
			}
			continue
		}
		m := sampleLine.FindStringSubmatch(line)
		if m == nil {
			out = append(out, "line "+strconv.Quote(line)+" is not a sample or a descriptor")
			continue
		}
		if want := sampleName(cur, types[cur]); m[1] != want {
			out = append(out, "sample "+m[1]+" in family "+cur+", want "+want)
		}
	}
	return out
}

func sampleName(family, typ string) string {
	switch typ {
	case "counter":
		return family + "_total"
	case "info":
		return family + "_info"
	}
	return family
}

// TestParseCatchesBadDocuments checks that the reader of the tests finds a broken document.
func TestParseCatchesBadDocuments(t *testing.T) {
	for _, doc := range []string{
		"# TYPE mirror_a counter\nmirror_a 1\n# EOF\n",
		"# TYPE mirror_a gauge\n# TYPE mirror_b gauge\n# TYPE mirror_a gauge\n# EOF\n",
		"mirror_a{x=1} 1\n# EOF\n",
		"# TYPE mirror_a gauge\n",
	} {
		if len(problems(doc)) == 0 {
			t.Errorf("the reader took %q", doc)
		}
	}
}
