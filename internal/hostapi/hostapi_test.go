// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

const version = "0.4.1 (abc)"

type pipeConn struct {
	net.Conn
	caller hostcall.Caller
	err    error
}

func (c pipeConn) Caller() (hostcall.Caller, error) { return c.caller, c.err }

var operator = hostcall.Caller{Name: "ops", ID: "1000", IDKind: "uid", PID: 42}

// exchange sends raw as the request frame to a handler and returns the answer frames and the log.
func exchange(t *testing.T, h *Handler, raw []byte, callerErr error) ([]hostcall.Frame, string) {
	t.Helper()
	var log bytes.Buffer
	h.Log = slog.New(slog.NewTextHandler(&log, nil))
	client, srv := net.Pipe()
	defer client.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeLocal(context.Background(), pipeConn{Conn: srv, caller: operator, err: callerErr})
		_ = srv.Close()
	}()
	if raw != nil {
		go func() { _, _ = client.Write(raw) }()
	}
	var frames []hostcall.Frame
	for {
		body, err := hostcall.ReadFrame(client, hostcall.MaxAnswer)
		if err != nil {
			break
		}
		var f hostcall.Frame
		if err := hostcall.Strict(body, &f); err != nil {
			t.Fatal(err)
		}
		frames = append(frames, f)
	}
	<-done
	return frames, log.String()
}

func request(t *testing.T, v any) []byte {
	t.Helper()
	var b bytes.Buffer
	if err := hostcall.WriteFrame(&b, v, hostcall.MaxRequest); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func statusHandler(state func(context.Context) (hostcall.Status, error)) *Handler {
	return &Handler{Version: version, Calls: map[string]Call{
		hostcall.CallStatus: StatusCall(state),
		"backup.restore": {Confirm: true, Run: func(context.Context, Request, *Out) (int, *hostcall.Error) {
			return hostcall.ExitOK, nil
		}},
	}}
}

func okState(context.Context) (hostcall.Status, error) { return hostcall.Status{Node: "n1"}, nil }

func TestServeLocal(t *testing.T) {
	req := func(call, args string, confirmed bool) hostcall.Request {
		r := hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: call, Confirmed: confirmed}
		if args != "" {
			r.Args = []byte(args)
		}
		return r
	}
	for _, c := range []struct {
		name      string
		raw       []byte
		callerErr error
		state     func(context.Context) (hostcall.Status, error)
		items     int
		code      string
		log       string
	}{
		{"status", request(t, req("status", "", false)), nil, okState, 1, "", "result=ok"},
		{"other version", request(t, hostcall.Request{Protocol: 1, Version: "0.4.0 (x)", Call: "status"}), nil,
			okState, 0, hostcall.CodeVersionMismatch, "call=unknown"},
		{"empty frame", []byte{0, 0, 0, 0}, nil, okState, 0, hostcall.CodeBadRequest, ""},
		{"frame too large", binary.BigEndian.AppendUint32(nil, hostcall.MaxRequest+1), nil, okState, 0,
			hostcall.CodeBadRequest, ""},
		{"unknown call", request(t, req("drop.everything", "", false)), nil, okState, 0, hostcall.CodeUnknownCall,
			"call=unknown"},
		{"caller unknown", request(t, req("status", "", false)), errors.New("no token"), okState, 0,
			hostcall.CodeCallerUnknown, ""},
		{"not confirmed", request(t, req("backup.restore", "", false)), nil, okState, 0, hostcall.CodeBadRequest,
			"call=backup.restore"},
		{"confirmed", request(t, req("backup.restore", "", true)), nil, okState, 0, "", "result=ok"},
		{"arguments of status", request(t, req("status", `{"password":"hunter2"}`, false)), nil, okState, 0,
			hostcall.CodeBadRequest, ""},
		{"state fails", request(t, req("status", "", false)), nil, func(context.Context) (hostcall.Status, error) {
			return hostcall.Status{}, errors.New("broken")
		}, 0, hostcall.CodeInternal, "result=internal"},
	} {
		t.Run(c.name, func(t *testing.T) {
			frames, log := exchange(t, statusHandler(c.state), c.raw, c.callerErr)
			if len(frames) != c.items+1 {
				t.Fatalf("frames %+v", frames)
			}
			end := frames[len(frames)-1]
			if end.Frame != hostcall.FrameEnd || (end.Error == nil) != (c.code == "") ||
				(end.Error != nil && end.Error.Code != c.code) {
				t.Errorf("end frame %+v, %+v", end, end.Error)
			}
			if !strings.Contains(log, c.log) || strings.Contains(log, "hunter2") || !strings.Contains(log, "local call") {
				t.Errorf("log %q", log)
			}
		})
	}
}

func TestServeLocalClientGone(t *testing.T) {
	var log bytes.Buffer
	h := statusHandler(okState)
	h.Log = slog.New(slog.NewTextHandler(&log, nil))
	client, srv := net.Pipe()
	go func() {
		_, _ = client.Write([]byte{0, 0})
		_ = client.Close()
	}()
	h.ServeLocal(context.Background(), pipeConn{Conn: srv})
	if !strings.Contains(log.String(), "the answer was not sent") {
		t.Errorf("log %q", log.String())
	}
}

func TestHeartbeat(t *testing.T) {
	heartbeat = 10 * time.Millisecond
	defer func() { heartbeat = hostcall.Heartbeat }()
	h := &Handler{Version: version, Calls: map[string]Call{"slow": {Run: func(_ context.Context, _ Request,
		out *Out) (int, *hostcall.Error) {
		if err := out.Progress(1, 2); err != nil {
			return 0, internal()
		}
		time.Sleep(50 * time.Millisecond)
		return hostcall.ExitAttention, nil
	}}}}
	frames, _ := exchange(t, h, request(t, hostcall.Request{Protocol: 1, Version: version, Call: "slow"}), nil)
	if len(frames) < 3 || *frames[len(frames)-1].Exit != hostcall.ExitAttention {
		t.Fatalf("frames %+v", frames)
	}
	for _, f := range frames[:len(frames)-1] {
		if f.Frame != hostcall.FrameProgress || *f.Done != 1 || *f.Total != 2 {
			t.Errorf("frame %+v", f)
		}
	}
}

func TestBusy(t *testing.T) {
	client, srv := net.Pipe()
	defer client.Close()
	go func() {
		(&Handler{}).Busy(pipeConn{Conn: srv})
		_ = srv.Close()
	}()
	body, err := hostcall.ReadFrame(client, hostcall.MaxAnswer)
	if err != nil || !strings.Contains(string(body), `"code":"busy"`) {
		t.Errorf("busy frame %s, %v", body, err)
	}
}

func TestReadError(t *testing.T) {
	if e := readError(os.ErrDeadlineExceeded); !strings.Contains(e.Message, "within 5 seconds") {
		t.Errorf("timeout: %v", e)
	}
	if e := readError(errors.New("x")); e.Code != hostcall.CodeBadRequest {
		t.Errorf("other: %v", e)
	}
	for _, c := range []struct {
		in   hostcall.Caller
		want string
	}{{operator, "ops"}, {hostcall.Caller{ID: "7"}, "7"}, {hostcall.Caller{}, "unknown"}} {
		if got := account(c.in); got != c.want {
			t.Errorf("account(%+v) = %q", c.in, got)
		}
	}
	if (&Handler{}).log() == nil {
		t.Errorf("no default log")
	}
}

func TestOutAfterABrokenWrite(t *testing.T) {
	client, srv := net.Pipe()
	_ = client.Close()
	out := &Out{c: pipeConn{Conn: srv}}
	if err := out.Item(hostcall.Status{}); err == nil {
		t.Errorf("a write to a closed connection passed")
	}
	if err := out.Progress(1, 1); !errors.Is(err, errBroken) {
		t.Errorf("a write after a failed one: %v", err)
	}
	if err := out.Item(func() {}); err == nil {
		t.Errorf("an item without a JSON form passed")
	}
}
