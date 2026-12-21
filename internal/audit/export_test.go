// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package audit

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// exportHeads exports everything and returns the heads of the last lines.
func exportHeads(t *testing.T, l *Log) []Head {
	t.Helper()
	var out bytes.Buffer
	if _, err := l.Export(context.Background(), Filter{}, &out); err != nil {
		t.Fatal(err)
	}
	var heads []Head
	sc := bufio.NewScanner(&out)
	sc.Buffer(nil, 1<<20)
	for sc.Scan() {
		if !strings.HasPrefix(sc.Text(), `{"record":"head"`) {
			continue
		}
		var h Head
		if err := json.Unmarshal(sc.Bytes(), &h); err != nil {
			t.Fatal(err)
		}
		heads = append(heads, h)
	}
	return heads
}

func TestVerifyWithHeads(t *testing.T) {
	t.Parallel()
	l := newLog(t)
	incident(t, l)
	heads := exportHeads(t, l)
	if len(heads) != 1 || heads[0].Seq != 6 {
		t.Fatalf("heads %+v", heads)
	}
	ctx := context.Background()
	if r, err := l.Verify(ctx, Filter{}, heads...); err != nil || r.Break != nil {
		t.Fatalf("Verify with the heads of the export: %+v, %v", r, err)
	}
	// A head that the database does not reach: entries were removed from its end. The store tests remove them.
	later := Head{Node: "node-1", Seq: 9, Hash: heads[0].Hash}
	r, err := l.Verify(ctx, Filter{}, later)
	if err != nil || r.Break == nil || r.Break.ID != 0 || r.Break.Seq != 9 ||
		!strings.Contains(r.Break.Problem, "ends before sequence 9") {
		t.Fatalf("Verify with a later head: %+v, %v", r.Break, err)
	}
	other := Head{Node: "node-1", Seq: 6, Hash: [32]byte{1}}
	if r, err = l.Verify(ctx, Filter{}, other); err != nil || r.Break == nil || r.Break.ID != 6 {
		t.Fatalf("Verify with another hash at the head: %+v, %v", r.Break, err)
	}
	if _, err := l.Verify(ctx, Filter{}, Head{Node: "node-1"}); err == nil {
		t.Error("Verify with a head without a sequence number passed")
	}
}

func TestHeadJSON(t *testing.T) {
	t.Parallel()
	h := Head{Node: "node-1", Seq: 7, Hash: [32]byte{0xab}}
	b, err := json.Marshal(h)
	want := `{"record":"head","node":"node-1","seq":7,"sha256":"ab` + strings.Repeat("0", 62) + `"}`
	if err != nil || string(b) != want {
		t.Fatalf("Marshal = %s, %v; want %s", b, err, want)
	}
	var back Head
	if err := json.Unmarshal(b, &back); err != nil || back != h {
		t.Fatalf("Unmarshal = %+v, %v", back, err)
	}
	sum := strings.Repeat("0", 64)
	for _, line := range []string{
		`[]`,
		`{"record":"entry","node":"node-1","seq":7,"sha256":"` + sum + `"}`,
		`{"record":"head","node":"Node 1","seq":7,"sha256":"` + sum + `"}`,
		`{"record":"head","node":"node-1","seq":0,"sha256":"` + sum + `"}`,
		`{"record":"head","node":"node-1","seq":7,"sha256":"` + strings.Repeat("A", 64) + `"}`,
		`{"record":"head","node":"node-1","seq":7,"sha256":"00"}`,
		`{"record":"head","node":"node-1","seq":7,"sha256":"` + strings.Repeat("x", 64) + `"}`,
	} {
		if err := json.Unmarshal([]byte(line), &back); err == nil {
			t.Errorf("Unmarshal(%s) passed", line)
		}
	}
}

// FuzzHeadJSON reads head lines that an operator brings back from elsewhere. An accepted head writes the same line
// again.
func FuzzHeadJSON(f *testing.F) {
	f.Add(`{"record":"head","node":"node-1","seq":7,"sha256":"` + strings.Repeat("0", 64) + `"}`)
	f.Add(`{"record":"head","node":"","seq":-1,"sha256":""}`)
	f.Add(`{"record":"head","seq":1e99}`)
	f.Fuzz(func(t *testing.T, line string) {
		var h Head
		if err := json.Unmarshal([]byte(line), &h); err != nil {
			return
		}
		if checkNode(h.Node) != nil || h.Seq < 1 {
			t.Fatalf("accepted %+v from %q", h, line)
		}
		b, err := json.Marshal(h)
		var again Head
		if err != nil || json.Unmarshal(b, &again) != nil || again != h {
			t.Fatalf("%+v does not write the same head again: %s, %v", h, b, err)
		}
	})
}
