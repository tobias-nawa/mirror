// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"context"
	"fmt"
	"io"

	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/eventlog"
)

// stopWaitHint tells the service manager how long a stop may take: mirror serve stops within 10 seconds, and a
// waiting request gets 30 (docs/concepts/11-host-operation.md, Calls on the socket).
const stopWaitHint = 40_000

// RunAsService runs mirror serve under the service manager of Windows when the process is a service, and reports
// false otherwise. The manager ends a service that does not report itself running within 30 seconds
// (https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicectrldispatchera), and it stops a
// service with a control, not with a signal.
func RunAsService(run func(context.Context, io.Writer) int, stderr io.Writer) (int, bool) {
	isService, err := svc.IsWindowsService()
	if err != nil || !isService {
		return 0, false
	}
	el, err := eventlog.Open(serviceName)
	if err != nil {
		fmt.Fprintf(stderr, "mirror serve: the event log: %v\n", err)
		return exitFail, true
	}
	defer el.Close()
	h := &serviceHandler{run: logged(run, eventLog{el})}
	// The name is ignored for a service in its own process (svc.Run).
	if err := svc.Run("mirror", h); err != nil {
		fmt.Fprintf(stderr, "mirror serve: the service manager: %v\n", err)
		return exitFail, true
	}
	return h.code, true
}

// eventLog adapts *eventlog.Log to entries.
type eventLog struct{ *eventlog.Log }

// serviceHandler reports the states of mirror serve to the service manager and turns its stop into the end of the
// context of serve.
type serviceHandler struct {
	run  func(context.Context) int
	code int
}

// Execute implements svc.Handler.
func (h *serviceHandler) Execute(_ []string, r <-chan svc.ChangeRequest, s chan<- svc.Status) (bool, uint32) {
	s <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan int, 1)
	go func() { done <- h.run(ctx) }()
	s <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}
	for {
		select {
		case h.code = <-done:
			return serviceExit(h.code)
		case c := <-r:
			switch c.Cmd {
			case svc.Interrogate:
				s <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				s <- svc.Status{State: svc.StopPending, WaitHint: stopWaitHint}
				cancel()
				h.code = <-done
				return serviceExit(h.code)
			}
		}
	}
}
