// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostapi

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
)

// faultConn is a connection whose deadlines fail on demand, as a socket that the system closed under the call does.
type faultConn struct {
	pipeConn
	// readFails is the call of SetReadDeadline that fails, counted from 1; 0 fails none.
	readFails, reads int
	// writeFails fails every SetWriteDeadline, so no frame of the answer leaves.
	writeFails bool
}

func (c *faultConn) SetReadDeadline(t time.Time) error {
	c.reads++
	if c.reads == c.readFails {
		return errors.New("the deadline cannot be set")
	}
	return c.pipeConn.SetReadDeadline(t)
}

func (c *faultConn) SetWriteDeadline(t time.Time) error {
	if c.writeFails {
		return errors.New("the deadline cannot be set")
	}
	return c.pipeConn.SetWriteDeadline(t)
}

// exchangeFaults runs one call on a faultConn and returns the answer frames and the log.
func exchangeFaults(t *testing.T, h *Handler, raw []byte, fc *faultConn) ([]hostcall.Frame, string) {
	t.Helper()
	var log bytes.Buffer
	h.Log = slog.New(slog.NewTextHandler(&log, nil))
	client, srv := net.Pipe()
	defer client.Close()
	fc.pipeConn = pipeConn{Conn: srv, caller: operator}
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.ServeLocal(context.Background(), fc)
		_ = srv.Close()
	}()
	go func() { _, _ = client.Write(raw) }()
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

// TestServeLocalConnectionFaults checks that a call whose connection fails ends with the code internal: a failed
// deadline never lets the call run without its time limit, and a failed write of an item is not reported as a
// success.
func TestServeLocalConnectionFaults(t *testing.T) {
	status := request(t, hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: hostcall.CallStatus})
	tokens := func(call, args string) []byte {
		r := hostcall.Request{Protocol: hostcall.Protocol, Version: version, Call: call}
		if args != "" {
			r.Args = json.RawMessage(args)
		}
		return request(t, r)
	}
	tokenHandler := &Handler{Version: version, Calls: TokenCalls(&fakeTokens{})}
	for _, c := range []struct {
		name   string
		h      *Handler
		raw    []byte
		fc     *faultConn
		frames int
		log    string
	}{
		{"request deadline", statusHandler(okState), status, &faultConn{readFails: 1}, 1, "call=unknown"},
		{"deadline of the run", statusHandler(okState), status, &faultConn{readFails: 2}, 1, "call=status"},
		{"status item", statusHandler(okState), status, &faultConn{writeFails: true}, 0, "call=status"},
		{"token list item", tokenHandler, tokens(hostcall.CallTokenList, ""), &faultConn{writeFails: true}, 0,
			"call=" + hostcall.CallTokenList},
		{"token create item", tokenHandler, tokens(hostcall.CallTokenCreate, `{"kind":"pull","name":"ci"}`),
			&faultConn{writeFails: true}, 0, "call=" + hostcall.CallTokenCreate},
	} {
		t.Run(c.name, func(t *testing.T) {
			frames, log := exchangeFaults(t, c.h, c.raw, c.fc)
			if len(frames) != c.frames {
				t.Fatalf("frames %+v, want %d", frames, c.frames)
			}
			if c.frames == 1 && (frames[0].Error == nil || frames[0].Error.Code != hostcall.CodeInternal) {
				t.Errorf("end frame %+v, want the code internal", frames[0].Error)
			}
			if !strings.Contains(log, c.log) || !strings.Contains(log, "result=internal") ||
				strings.Contains(log, value) {
				t.Errorf("log %q, want %q and result=internal", log, c.log)
			}
		})
	}
}
