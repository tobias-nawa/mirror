// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"io"
	"log/slog"
	"net"
	"testing"
	"time"
)

// startSocket binds a socket on 127.0.0.1 and runs its accept loop.
func startSocket(t *testing.T) *socket {
	t.Helper()
	sock, err := bind(listenTCP, loopback, 0)
	if err != nil {
		t.Fatal(err)
	}
	go sock.run(slog.New(slog.DiscardHandler))
	t.Cleanup(sock.stop)
	return sock
}

// A connection that the accept loop holds when the socket stops still reaches a generation.
func TestSocketStopHandsOverHeldConnection(t *testing.T) {
	sock := startSocket(t)
	client := dial(t, sock.addr.String())
	// Nobody reads sock.conns yet, so the accept loop holds the connection.
	time.Sleep(50 * time.Millisecond)
	stopped := make(chan struct{})
	go func() { sock.stop(); close(stopped) }()
	time.Sleep(20 * time.Millisecond)
	c, ok := <-sock.conns
	if !ok {
		t.Fatal("the socket dropped the connection it had accepted")
	}
	defer func() { _ = c.Close() }()
	<-stopped
	if _, err := io.WriteString(c, "x"); err != nil {
		t.Fatalf("the handed over connection is closed: %v", err)
	}
	buf := make([]byte, 1)
	if _, err := io.ReadFull(client, buf); err != nil || buf[0] != 'x' {
		t.Fatalf("client read %q, %v", buf, err)
	}
	if _, ok := <-sock.conns; ok {
		t.Fatal("the socket hands out connections after stop")
	}
	expectRefused(t, sock.addr.String())
}

// stop does not hang when no generation reads the socket: the held connection is closed after stopWait.
func TestSocketStopWithoutReader(t *testing.T) {
	sock := startSocket(t)
	client := dial(t, sock.addr.String())
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	sock.stop()
	if d := time.Since(start); d < stopWait || d > stopWait+2*time.Second {
		t.Fatalf("stop took %v, want about %v", d, stopWait)
	}
	expectClosed(t, client)
}

// A listener whose socket stopped returns net.ErrClosed.
func TestGenListenerAfterSocketStop(t *testing.T) {
	sock := startSocket(t)
	l := newGenListener(sock, &Config{Name: "repository"}, slog.New(slog.DiscardHandler), &refusalLog{})
	sock.stop()
	if _, err := l.Accept(); err != net.ErrClosed {
		t.Fatalf("Accept after stop: %v", err)
	}
}
