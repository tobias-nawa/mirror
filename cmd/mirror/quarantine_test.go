// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/blob"
	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The files in quarantine of the tests: a malware mark of evil 1.0.0 and a damaged copy of another blob.
var (
	evilSum    = strings.Repeat("e", 64)
	damagedSum = strings.Repeat("d", 64)
)

// quarantine puts the two files of the tests in quarantine of the running mirror of h.
func (h *hostTest) quarantine() {
	h.t.Helper()
	ctx := context.Background()
	var sum [32]byte
	if _, err := hex.Decode(sum[:], []byte(evilSum)); err != nil {
		h.t.Fatal(err)
	}
	err := h.r.n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		_, err := a.PutQuarantineMark(ctx, store.QuarantineMark{SHA256: sum, Type: "npm", Package: "evil",
			Version: "1.0.0", Report: "MAL-2026-1", MarkedAt: time.Now().Add(-time.Hour)})
		return err
	})
	if err != nil {
		h.t.Fatal(err)
	}
	if err := h.r.n.st.PutQuarantineFile(ctx, store.QuarantineFile{SHA256: damagedSum, Cause: store.CauseBlobDamaged,
		Expected: strings.Repeat("a", 64), MovedAt: time.Now()}); err != nil {
		h.t.Fatal(err)
	}
}

func TestQuarantineCommands(t *testing.T) {
	h := newHostTest(t)
	h.quarantine()
	out, _ := h.run(exitOK, "quarantine", "list")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	if len(lines) != 3 || !strings.HasPrefix(lines[0], "sha256 ") || !strings.HasPrefix(lines[1], damagedSum) ||
		!strings.Contains(lines[2], "evil") {
		t.Errorf("list:\n%s", out)
	}
	out, _ = h.run(exitOK, "quarantine", "list", "--cause", "malware", "--json")
	var f hostcall.QuarantineInfo
	if err := json.Unmarshal([]byte(out), &f); err != nil || f.SHA256 != evilSum || f.Report != "MAL-2026-1" ||
		f.ETag == "" || f.Present {
		t.Errorf("list --json: %q, %v", out, err)
	}
	if out, _ := h.run(exitOK, "quarantine", "list", "--package", "nothing"); strings.Count(out, "\n") != 1 {
		t.Errorf("list of no file:\n%s", out)
	}
	h.checkQuarantineDelete()
}

// checkQuarantineDelete deletes the two files of the tests: after no, without a terminal, after yes, and with --yes,
// and checks the entries of the audit log.
func (h *hostTest) checkQuarantineDelete() {
	h.t.Helper()
	t := h.t
	answering(t, "n\n", true)
	if _, errOut := h.run(exitFail, "quarantine", "delete", evilSum); !strings.Contains(errOut, "canceled") ||
		!strings.Contains(errOut, "Delete "+evilSum+" (malware, evil 1.0.0)") {
		t.Errorf("no: %q", errOut)
	}
	answering(t, "", false)
	if _, errOut := h.run(exitFail, "quarantine", "delete", evilSum); !strings.Contains(errOut, "pass --yes") {
		t.Errorf("no terminal: %q", errOut)
	}
	answering(t, "y\n", true)
	if out, _ := h.run(exitOK, "quarantine", "delete", evilSum); out != "deleted "+evilSum+"\n" {
		t.Errorf("delete = %q", out)
	}
	if out, _ := h.run(exitOK, "quarantine", "delete", "--json", "--yes", damagedSum); out !=
		`{"sha256":"`+damagedSum+`"}`+"\n" {
		t.Errorf("delete --json = %q", out)
	}
	if out, _ := h.run(exitOK, "quarantine", "list"); strings.Count(out, "\n") != 1 {
		t.Errorf("the files are still listed:\n%s", out)
	}
	entries := auditEntries(t, h.r, audit.QuarantineDelete)
	if len(entries) != 2 || !strings.HasPrefix(entries[0].Actor, "local:") || entries[0].Port != "local" {
		t.Errorf("quarantine.delete entries: %+v", entries)
	}
	h.checkNoSecret()
}

func TestQuarantineCommandsRefuse(t *testing.T) {
	h := newHostTest(t)
	h.quarantine()
	for _, c := range []struct {
		code int
		args []string
		want string
	}{
		// A token secret has the form of a sha256: the command takes it, finds no file, and never repeats it.
		{exitFail, []string{"delete", "--yes", h.secrets[0]}, "no file in quarantine has this sha256"},
		{exitFail, []string{"delete", "--yes", strings.Repeat("0", 64)}, "no file in quarantine has this sha256"},
		{exitFail, []string{"delete", "--yes", strings.ToUpper(evilSum)}, "not repeated"},
		{exitUsage, []string{"delete", "--yes"}, "give one sha256"},
		{exitUsage, []string{"delete", "--yes", evilSum, damagedSum}, "give one sha256"},
		{exitUsage, []string{"delete", "--yes", evilSum, "other"}, "give one sha256"},
		{exitUsage, []string{"delete", "--all", evilSum}, "not defined"},
		{exitFail, []string{"list", "--cause", "virus"}, "malware or blob-damaged"},
		{exitFail, []string{"list", "--package", strings.Repeat("p", 301)}, "--package: the value has more than 300"},
		{exitFail, []string{"list", "--package", "mirror_api_" + strings.Repeat("a", 64)}, "not repeated"},
		{exitFail, []string{"list", "--mirror", "a\nb"}, "control character"},
		{exitUsage, []string{"list", "evil"}, "takes no argument"},
		{exitUsage, []string{}, "Usage: mirror quarantine"},
		{exitUsage, []string{"release"}, "unknown command"},
	} {
		out, errOut := h.run(c.code, append([]string{"quarantine"}, c.args...)...)
		// A list prints its header before the answer of mirror.
		if strings.Count(out, "\n") > 1 || !strings.Contains(errOut, c.want) {
			t.Errorf("%v: stdout %q, stderr %q; want %q", c.args, out, errOut, c.want)
		}
	}
	if out, _ := h.run(exitOK, "quarantine", "help"); !strings.Contains(out, "Usage: mirror quarantine") {
		t.Errorf("help: %q", out)
	}
	if entries := auditEntries(t, h.r, audit.QuarantineDelete); len(entries) != 0 {
		t.Errorf("a refused delete wrote %+v", entries)
	}
	h.checkNoSecret()
}

// TestQuarantineOps checks the operations behind `mirror quarantine`: the caller, the arguments, a file that changed
// after it was read, a client that left, and a database that fails, with a log line that names the call only.
func TestQuarantineOps(t *testing.T) {
	h := newHostTest(t)
	h.quarantine()
	ops := h.r.n.hostOps()
	ctx := context.Background()
	none := func(hostcall.QuarantineInfo) error { return nil }
	file := hostcall.QuarantineFileArgs{SHA256: evilSum, ETag: `"0"`}
	for name, err := range map[string]*hostcall.Error{
		"list":   ops.ListQuarantine(ctx, hostcall.Caller{}, hostcall.QuarantineListArgs{}, none),
		"get":    second(ops.GetQuarantine(ctx, hostcall.Caller{}, file)),
		"delete": second(ops.DeleteQuarantine(ctx, hostcall.Caller{}, file)),
	} {
		if err == nil || err.Code != hostcall.CodeCallerUnknown {
			t.Errorf("%s by an unknown caller: %+v", name, err)
		}
	}
	for name, err := range map[string]*hostcall.Error{
		"long package": ops.ListQuarantine(ctx, localCaller, hostcall.QuarantineListArgs{
			Package: strings.Repeat("p", 5000)}, none),
		"bad sha256 of get":    second(ops.GetQuarantine(ctx, localCaller, hostcall.QuarantineFileArgs{SHA256: "e"})),
		"bad sha256 of delete": second(ops.DeleteQuarantine(ctx, localCaller, hostcall.QuarantineFileArgs{})),
		"delete without ETag": second(ops.DeleteQuarantine(ctx, localCaller,
			hostcall.QuarantineFileArgs{SHA256: evilSum})),
		"changed":    second(ops.DeleteQuarantine(ctx, localCaller, file)),
		"bad mirror": ops.ListQuarantine(ctx, localCaller, hostcall.QuarantineListArgs{Mirror: "-x"}, none),
		"unknown file": second(ops.GetQuarantine(ctx, localCaller,
			hostcall.QuarantineFileArgs{SHA256: damagedSum[1:] + "0"})),
	} {
		if err == nil || err.Code != hostcall.CodeInvalid {
			t.Errorf("%s: %+v", name, err)
		}
	}
	gone := func(hostcall.QuarantineInfo) error { return context.Canceled }
	if err := ops.ListQuarantine(ctx, localCaller, hostcall.QuarantineListArgs{}, gone); err == nil ||
		err.Message != "the client left" {
		t.Errorf("client left: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]*hostcall.Error{
		"list":   ops.ListQuarantine(ctx, localCaller, hostcall.QuarantineListArgs{}, none),
		"get":    second(ops.GetQuarantine(ctx, localCaller, file)),
		"delete": second(ops.DeleteQuarantine(ctx, localCaller, file)),
	} {
		if err == nil || err.Code != hostcall.CodeInternal {
			t.Errorf("%s on a closed database: %+v", name, err)
		}
	}
	if log := h.r.stderr.String(); !strings.Contains(log, "call=quarantine.list") || strings.Contains(log, evilSum) {
		t.Errorf("server log:\n%s", log)
	}
}

// TestQuarantineMoreThanOnePage lists more files than one page of the API holds.
func TestQuarantineMoreThanOnePage(t *testing.T) {
	h := newHostTest(t)
	ctx := context.Background()
	const n = 501
	for i := range n {
		sum := strings.Repeat("0", 60) + hex.EncodeToString([]byte{byte(i >> 8), byte(i)})
		if err := h.r.n.st.PutQuarantineFile(ctx, store.QuarantineFile{SHA256: sum, Cause: store.CauseBlobDamaged,
			Expected: strings.Repeat("a", 64), MovedAt: time.Now()}); err != nil {
			t.Fatal(err)
		}
	}
	var got int
	err := h.r.n.hostOps().ListQuarantine(ctx, localCaller, hostcall.QuarantineListArgs{Cause: store.CauseBlobDamaged},
		func(hostcall.QuarantineInfo) error { got++; return nil })
	if err != nil || got != n {
		t.Errorf("listed %d, %+v", got, err)
	}
}

// TestQuarantineRow checks that a row is safe for a terminal and has no empty column.
func TestQuarantineRow(t *testing.T) {
	size := int64(1500)
	row := quarantineRow(hostcall.QuarantineInfo{SHA256: evilSum, Cause: "malware", Package: "evil\x1b[31m",
		Size: &size, Present: true})
	if strings.Join(row, "|") != evilSum+"|malware|0001-01-01 00:00|1.5kB|evil?[31m|-|yes" {
		t.Errorf("quarantineRow = %q", row)
	}
}

// TestQuarantineDeleteRemovesTheCopy puts the file of demo 1.0.0, which the test pulled, in quarantine with a mark:
// the list shows the copy of this node, and after the delete the copy is gone and the hash record stays.
func TestQuarantineDeleteRemovesTheCopy(t *testing.T) {
	h := newHostTest(t)
	ctx := context.Background()
	recs, err := h.r.n.st.PackageHashRecords(ctx, "npm", "demo")
	if err != nil || len(recs) != 1 {
		t.Fatalf("hash records %+v, %v", recs, err)
	}
	rec, key := recs[0], recs[0].HashKey
	sum := hex.EncodeToString(rec.SHA256[:])
	d, err := blob.ParseDigest(sum)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := h.r.n.blobs.Quarantine(ctx, d); err != nil {
		t.Fatal(err)
	}
	err = h.r.n.st.WriteAgreed(ctx, func(a *store.Agreed) error {
		_, err := a.PutQuarantineMark(ctx, store.QuarantineMark{SHA256: rec.SHA256, Type: "npm", Package: "demo",
			Version: "1.0.0", Report: "MAL-2026-2", MarkedAt: time.Now()})
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if out, _ := h.run(exitOK, "quarantine", "list", "--package", "demo"); !strings.Contains(out, sum) ||
		!strings.HasSuffix(strings.TrimSpace(out), "yes") {
		t.Errorf("list:\n%s", out)
	}
	h.run(exitOK, "quarantine", "delete", "--yes", sum)
	if here, err := h.r.n.blobs.InQuarantine(d); err != nil || here {
		t.Errorf("the copy is still in quarantine: %v, %v", here, err)
	}
	if _, err := h.r.n.st.HashRecord(ctx, key); err != nil {
		t.Errorf("the hash record is gone: %v", err)
	}
	h.checkNoSecret()
}
