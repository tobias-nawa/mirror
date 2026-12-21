// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"context"
	"io"
	"testing"

	"golang.org/x/sys/windows/svc"
)

func TestServiceHandlerStop(t *testing.T) {
	h := &serviceHandler{run: func(ctx context.Context) int {
		<-ctx.Done()
		return exitOK
	}}
	r := make(chan svc.ChangeRequest, 2)
	s := make(chan svc.Status, 8)
	r <- svc.ChangeRequest{Cmd: svc.Interrogate, CurrentStatus: svc.Status{State: svc.Running}}
	r <- svc.ChangeRequest{Cmd: svc.Stop}
	specific, code := h.Execute(nil, r, s)
	if specific || code != 0 {
		t.Errorf("exit code %v %d", specific, code)
	}
	close(s)
	var states []svc.State
	for st := range s {
		states = append(states, st.State)
	}
	want := []svc.State{svc.StartPending, svc.Running, svc.Running, svc.StopPending}
	if len(states) != len(want) {
		t.Fatalf("states %v, want %v", states, want)
	}
	for i := range want {
		if states[i] != want[i] {
			t.Errorf("states %v, want %v", states, want)
		}
	}
}

func TestServiceHandlerFailure(t *testing.T) {
	h := &serviceHandler{run: func(context.Context) int { return exitFail }}
	// A failure is a service specific exit code, which the restarts of the service count.
	specific, code := h.Execute(nil, make(chan svc.ChangeRequest), make(chan svc.Status, 4))
	if !specific || code != exitFail {
		t.Errorf("exit code %v %d", specific, code)
	}
	if exitCode(-1) != exitFail || exitCode(256) != exitFail || exitCode(4) != 4 {
		t.Error("exitCode")
	}
}

func TestRunAsServiceInATest(t *testing.T) {
	if _, ok := RunAsService(func(context.Context, io.Writer) int { return 0 }, nil); ok {
		t.Error("a test runs as a service")
	}
}
