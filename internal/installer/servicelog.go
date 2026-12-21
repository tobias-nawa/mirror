// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package installer

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"sync"
)

// maxLogLine bounds one entry of the event log. ReportEvent takes at most 31,839 characters in a string
// (https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-reporteventw); a longer line is split.
const maxLogLine = 8 << 10

// lineLog turns what mirror serve writes to its error output into one entry per line: a service on Windows has no
// error output that anyone reads.
type lineLog struct {
	mu   sync.Mutex
	buf  []byte
	emit func(line string)
}

// Write implements io.Writer. It never fails: a log that cannot be written must not stop the server.
func (l *lineLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.buf = append(l.buf, p...)
	for {
		i := bytes.IndexByte(l.buf, '\n')
		if i < 0 || i > maxLogLine {
			break
		}
		l.emitLocked(i, i+1)
	}
	for len(l.buf) > maxLogLine {
		l.emitLocked(maxLogLine, maxLogLine)
	}
	return len(p), nil
}

// Flush writes a last line that has no line end.
func (l *lineLog) Flush() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.buf) > 0 {
		l.emitLocked(len(l.buf), len(l.buf))
	}
}

// emitLocked writes buf[:end] as one entry and drops buf[:next].
func (l *lineLog) emitLocked(end, next int) {
	line := string(bytes.TrimRight(l.buf[:end], "\r"))
	l.buf = l.buf[next:]
	if line != "" {
		l.emit(line)
	}
}

// serviceExit returns the exit code of mirror serve as the service manager of Windows records it: a code other than
// 0 is service specific, so the manager counts it as a failure and applies the restarts of the service
// (https://learn.microsoft.com/en-us/windows/win32/api/winsvc/ns-winsvc-service_status, dwServiceSpecificExitCode).
func serviceExit(code int) (bool, uint32) {
	if code == exitOK {
		return false, 0
	}
	return true, exitCode(code)
}

// exitCode turns an exit code of mirror, 0 to 5, into the code the service manager records. A code outside the
// range of a process exit code is reported as a failure.
func exitCode(code int) uint32 {
	if code < 0 || code > 255 {
		return exitFail
	}
	return uint32(code)
}

// eventID is the number of every entry: the messages of EventCreate.exe show the text of IDs 1 to 1000 as it is.
const eventID = 1

// entries writes entries of the event log; *eventlog.Log has these methods, and tests use a fake.
type entries interface {
	Info(eid uint32, msg string) error
	Error(eid uint32, msg string) error
}

// logged runs mirror serve with its error output in the event log, and adds an error entry with the exit code when
// it ends with a failure.
func logged(run func(context.Context, io.Writer) int, el entries) func(context.Context) int {
	return func(ctx context.Context) int {
		w := &lineLog{emit: func(line string) { _ = el.Info(eventID, line) }}
		code := run(ctx, w)
		w.Flush()
		if code != exitOK {
			_ = el.Error(eventID, fmt.Sprintf("mirror serve ended with exit code %d", code))
		}
		return code
	}
}
