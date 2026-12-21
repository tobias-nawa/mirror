// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/tobias-nawa/mirror/internal/alerts"
	"github.com/tobias-nawa/mirror/internal/audit"
	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// raiseAlerts raises an alert of an event and an alert of a measured state on the running mirror of h and returns
// their ids by kind.
func (h *hostTest) raiseAlerts(events ...alerts.Event) map[string]string {
	h.t.Helper()
	ctx := context.Background()
	for _, ev := range events {
		if err := h.r.n.alerts.Raise(ctx, ev); err != nil {
			h.t.Fatal(err)
		}
	}
	all, _, err := h.r.n.alerts.Active(ctx, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	ids := map[string]string{}
	for _, v := range all {
		ids[v.Kind] = v.ID
	}
	return ids
}

func TestAlertCommands(t *testing.T) {
	h := newHostTest(t)
	ids := h.raiseAlerts(alerts.Event{Kind: "own-approval", Subject: alerts.Subject{Mirror: "npmjs", Type: "npm",
		Package: "demo\x1b[31m", Version: "1.0.0"}},
		alerts.Event{Kind: "feed-update-failed", Subject: alerts.Subject{Type: "npm"}})
	out, _ := h.run(exitOK, "alert", "list", "--json")
	lines := strings.Split(strings.TrimSpace(out), "\n")
	var a hostcall.AlertInfo
	if err := json.Unmarshal([]byte(lines[0]), &a); err != nil || len(lines) < 2 || a.ID == "" || a.Message == "" {
		t.Fatalf("list --json: %q, %v", out, err)
	}
	out, _ = h.run(exitOK, "alert", "list")
	if !strings.HasPrefix(out, "id ") || !strings.Contains(out, ids["own-approval"]) ||
		!strings.Contains(out, "version=1.0.0 refused=package") {
		t.Errorf("list:\n%s", out)
	}
	if out, _ := h.run(exitFail, "alert", "ack", ids["feed-update-failed"], "--note", "checked"); out !=
		"not acknowledged "+ids["feed-update-failed"]+": the alert ends when its condition ends and cannot be "+
			"acknowledged\n" {
		t.Errorf("ack of a measured alert: %q", out)
	}
	if out, _ := h.run(exitOK, "alert", "ack", "--note", "compared the hashes", ids["own-approval"]); out !=
		"acknowledged "+ids["own-approval"]+"\n" {
		t.Errorf("ack: %q", out)
	}
	out, _ = h.run(exitFail, "alert", "ack", "--json", "--note", "again", ids["own-approval"])
	var got hostcall.AlertAcked
	if err := json.Unmarshal([]byte(out), &got); err != nil || got.Reason != hostcall.AckEnded {
		t.Errorf("ack again --json: %q, %v", out, err)
	}
	entries := auditEntries(t, h.r, audit.AlertAcknowledge)
	if len(entries) != 1 || !strings.HasPrefix(entries[0].Actor, "local:") || entries[0].Reason !=
		"compared the hashes" {
		t.Errorf("alert.acknowledge entries: %+v", entries)
	}
	h.checkAckRefusals()
	h.checkNoSecret()
}

// checkAckRefusals checks the usage errors and the refusals of `mirror alert ack`. A pasted token is refused
// without being repeated.
func (h *hostTest) checkAckRefusals() {
	h.t.Helper()
	h.run(exitUsage, "alert")
	h.run(exitUsage, "alert", "show")
	h.run(exitUsage, "alert", "list", "x")
	h.run(exitOK, "alert", "help")
	h.run(exitUsage, "alert", "ack", "000000000000000000000000")
	h.run(exitUsage, "alert", "ack", "--note", "n")
	if _, errOut := h.run(exitFail, "alert", "ack", "0a", "--note", "n"); !strings.Contains(errOut, "24 digits") {
		h.t.Errorf("ack of a short id: %q", errOut)
	}
	if _, errOut := h.run(exitFail, "alert", "ack", h.secrets[0], "--note", "n"); !strings.Contains(errOut,
		"not repeated") {
		h.t.Errorf("ack of a token: %q", errOut)
	}
	if out, _ := h.run(exitFail, "alert", "ack", "000000000000000000000000", "--note", "n"); !strings.Contains(out,
		"no alert has this id") {
		h.t.Errorf("ack of an unknown id: %q", out)
	}
	if _, errOut := h.run(exitFail, "alert", "ack", "000000000000000000000000", "--note", "a\x07"); !strings.Contains(
		errOut, "--note") {
		h.t.Errorf("ack with a bad note: %q", errOut)
	}
}

// TestAlertOps checks the operations behind the alert commands: the own-action rule for the operator of the host,
// the checks of the caller and the ids, and a database that fails.
func TestAlertOps(t *testing.T) {
	h := newHostTest(t)
	ops := h.r.n.hostOps()
	ctx := context.Background()
	ids := h.raiseAlerts(alerts.Event{Kind: "own-approval", Subject: alerts.Subject{Mirror: "npmjs",
		Package: "demo"}, Cause: audit.Local(localCaller.Name, localCaller.ID)})
	list, cerr := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: []string{ids["own-approval"]},
		Note: "checked"})
	if cerr != nil || len(list) != 1 || list[0].Reason != hostcall.AckOwnAction {
		t.Errorf("own action: %+v, %+v", list, cerr)
	}
	stranger := hostcall.Caller{}
	noEmit := func(hostcall.AlertInfo) error { return nil }
	if err := ops.ListAlerts(ctx, stranger, noEmit); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("list: %+v", err)
	}
	if _, err := ops.AckAlerts(ctx, stranger, hostcall.AlertAckArgs{}); err.Code != hostcall.CodeCallerUnknown {
		t.Errorf("ack: %+v", err)
	}
	many := make([]string, alerts.MaxAcknowledge+1)
	if _, err := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: many, Note: "n"}); err.Code !=
		hostcall.CodeInvalid {
		t.Errorf("too many ids: %+v", err)
	}
	if err := ops.ListAlerts(ctx, localCaller, func(hostcall.AlertInfo) error { return context.Canceled }); err ==
		nil || err.Message != "the client left" {
		t.Errorf("a client that left: %+v", err)
	}
	if err := h.r.n.st.Close(); err != nil {
		t.Fatal(err)
	}
	if err := ops.ListAlerts(ctx, localCaller, noEmit); err == nil || err.Code != hostcall.CodeInternal {
		t.Errorf("list on a closed database: %+v", err)
	}
	if _, err := ops.AckAlerts(ctx, localCaller, hostcall.AlertAckArgs{IDs: []string{ids["own-approval"]},
		Note: "n"}); err == nil || err.Code != hostcall.CodeInternal {
		t.Errorf("ack on a closed database: %+v", err)
	}
}

func TestAckReason(t *testing.T) {
	for err, want := range map[error]string{nil: "", alerts.ErrNotFound: hostcall.AckNotFound,
		alerts.ErrEnded: hostcall.AckEnded, alerts.ErrMeasured: hostcall.AckMeasured,
		alerts.ErrOwnAction: hostcall.AckOwnAction} {
		if got := ackReason(err); got != want {
			t.Errorf("ackReason(%v) = %q, want %q", err, got, want)
		}
	}
	var b strings.Builder
	if err := printAcked(&b, hostcall.AlertAcked{ID: "x", Reason: "newer\x07"}); err != nil ||
		b.String() != "not acknowledged x: newer?\n" {
		t.Errorf("unknown reason: %q", b.String())
	}
}
