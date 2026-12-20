// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"
)

// sizedHandler writes n bytes. With chunked set it hides the length, so only the body reader can stop it.
func sizedHandler(n int, chunked bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		if !chunked {
			w.Header().Set("Content-Length", strconv.Itoa(n))
		}
		body := strings.Repeat("x", n)
		_, _ = io.WriteString(w, body[:n/2])
		if chunked {
			w.(http.Flusher).Flush()
		}
		_, _ = io.WriteString(w, body[n/2:])
	}
}

func TestSizeLimit(t *testing.T) {
	const limit = 1000
	cases := []struct {
		name    string
		size    int
		chunked bool
		ok      bool
	}{
		{"below, with length", limit - 1, false, true},
		{"exactly, with length", limit, false, true},
		{"above, with length", limit + 1, false, false},
		{"exactly, chunked", limit, true, true},
		{"above, chunked", limit + 1, true, false},
		{"far above, chunked", 100 * limit, true, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(sizedHandler(tc.size, tc.chunked))
			defer srv.Close()
			opts := testOptions(targetFor(t, srv, "127.0.0.1"))
			opts.MaxBytes = limit
			c := mustClient(t, opts, hooks{classify: loopbackAs(classPrivate)})
			_, body, err := get(c, srv.URL)
			var tooLarge *TooLargeError
			switch {
			case tc.ok && (err != nil || len(body) != tc.size):
				t.Fatalf("got %d bytes, %v", len(body), err)
			case !tc.ok && (!errors.As(err, &tooLarge) || tooLarge.Limit != limit):
				t.Fatalf("want a TooLargeError, got %v", err)
			case !tc.ok && len(body) > limit:
				t.Fatalf("read %d bytes past the limit", len(body)-limit)
			}
		})
	}
}

func TestLimitedBodyStaysFailed(t *testing.T) {
	b := newLimitedBody(context.Background(), io.NopCloser(strings.NewReader("abc")), 2, inAnHour())
	got, err := io.ReadAll(b)
	if string(got) != "ab" || err == nil {
		t.Fatalf("got %q %v", got, err)
	}
	if _, err2 := b.Read(make([]byte, 4)); err2 != err {
		t.Fatalf("second read: got %v, want %v", err2, err)
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
}

// stall blocks a handler until the client goes away.
func stall(w http.ResponseWriter, r *http.Request, writeHeader bool) {
	if writeHeader {
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "start")
		w.(http.Flusher).Flush()
	}
	<-r.Context().Done()
}

// stalled returns a handler that blocks until the client goes away.
func stalled(writeHeader bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) { stall(w, r, writeHeader) }
}

// TestTimeouts checks that each time limit ends a request with a timeout error. In "whole request" the server sends
// a part of the body and stalls; when the client ends the request at the limit, the server may finish the body,
// and the client must still report the timeout (issue #197). In "body read after the limit" the whole body arrives
// at once, and the test reads it only after the limit.
func TestTimeouts(t *testing.T) {
	const limit = 200 * time.Millisecond
	cases := []struct {
		name    string
		handler http.HandlerFunc
		edit    func(*Options)
		late    bool
	}{
		{"response header", stalled(false), func(o *Options) { o.ResponseHeaderTimeout = limit / 2 }, false},
		{"whole request", stalled(true), func(o *Options) { o.RequestTimeout = limit }, false},
		{"body read after the limit", okHandler("complete"), func(o *Options) { o.RequestTimeout = limit }, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := httptest.NewTLSServer(tc.handler)
			defer srv.Close()
			opts := testOptions(targetFor(t, srv, "127.0.0.1"))
			tc.edit(&opts)
			c := mustClient(t, opts, hooks{classify: loopbackAs(classPrivate)})
			start := time.Now()
			err := getAfter(c, srv.URL, tc.late, limit)
			var ne net.Error
			if !errors.As(err, &ne) || !ne.Timeout() || !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("want a timeout, got %v", err)
			}
			if time.Since(start) > 3*time.Second {
				t.Fatal("the timeout did not stop the request in time")
			}
		})
	}
}

// getAfter sends a GET request and reads the body. With late, it reads the body only when limit has passed since the
// response came, and so since the request started.
func getAfter(c *Client, rawURL string, late bool, limit time.Duration) error {
	resp, err := c.Get(context.Background(), rawURL)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if late {
		time.Sleep(limit + time.Millisecond)
	}
	_, err = io.ReadAll(resp.Body)
	return err
}

// TestLimitedBodyEndsInTime reads a body before and after the limits of its request, to the end and only a part of
// it: a late read fails, with an error that stays.
func TestLimitedBodyEndsInTime(t *testing.T) {
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	cases := []struct {
		name string
		ctx  context.Context
		end  time.Time
		want error
	}{
		{"in time", context.Background(), inAnHour(), nil},
		{"after the time limit", context.Background(), time.Now().Add(-time.Second), context.DeadlineExceeded},
		{"after the request ended", canceled, inAnHour(), context.Canceled},
	}
	const body = `{"a":1} `
	readers := map[string]func(io.Reader) error{
		"to the end":   func(r io.Reader) error { _, err := io.ReadAll(r); return err },
		"io.ReadFull":  func(r io.Reader) error { _, err := io.ReadFull(r, make([]byte, 2)); return err },
		"json.Decoder": func(r io.Reader) error { var v map[string]int; return json.NewDecoder(r).Decode(&v) },
	}
	for _, tc := range cases {
		for name, read := range readers {
			t.Run(tc.name+", "+name, func(t *testing.T) {
				for _, limit := range []int64{int64(len(body)), 100} {
					b := newLimitedBody(tc.ctx, io.NopCloser(strings.NewReader(body)), limit, tc.end)
					err := read(b)
					if !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
						t.Fatalf("limit %d: read = %v, want %v", limit, err, tc.want)
					}
					if _, again := b.Read(make([]byte, 1)); tc.want != nil && again != err {
						t.Errorf("limit %d: a second read = %v, want %v", limit, again, err)
					}
				}
			})
		}
	}
}

func inAnHour() time.Time { return time.Now().Add(time.Hour) }

func TestTLSHandshakeTimeout(t *testing.T) {
	// The listener accepts and never answers, so the handshake waits for the server hello.
	srv := httptest.NewUnstartedServer(okHandler(""))
	defer srv.Listener.Close()
	done := make(chan struct{})
	defer close(done)
	go func() {
		for {
			conn, err := srv.Listener.Accept()
			if err != nil {
				return
			}
			go func() { <-done; _ = conn.Close() }()
		}
	}()
	port, _ := strconv.Atoi(strings.Split(srv.Listener.Addr().String(), ":")[1])
	opts := testOptions(Target{Scheme: "https", Host: "127.0.0.1", Port: uint16(port), PrivateHost: true,
		RootCAs: x509.NewCertPool()})
	opts.TLSHandshakeTimeout = 100 * time.Millisecond
	c := mustClient(t, opts, hooks{classify: loopbackAs(classPrivate)})
	start := time.Now()
	_, err := c.Get(context.Background(), "https://127.0.0.1:"+strconv.Itoa(port)+"/")
	if !errors.Is(err, context.DeadlineExceeded) || !strings.Contains(err.Error(), "TLS handshake") {
		t.Fatalf("want a handshake deadline, got %v", err)
	}
	if time.Since(start) > 3*time.Second {
		t.Fatal("the handshake timeout did not stop the request in time")
	}
}

func TestGetBadURL(t *testing.T) {
	c := mustClient(t, testOptions(Target{Scheme: "https", Host: "example.com"}), hooks{})
	if _, err := c.Get(context.Background(), "://bad"); err == nil {
		t.Fatal("want an error for a bad URL")
	}
}

func TestTooLargeErrorText(t *testing.T) {
	if got := (&TooLargeError{Limit: 5}).Error(); got != "upstream response is larger than the limit of 5 bytes" {
		t.Errorf("Error() = %q", got)
	}
}

// TestLimitedBodyAtTheLimit reads a body of exactly the limit: the probe past the limit finds the end, not more.
func TestLimitedBodyAtTheLimit(t *testing.T) {
	b := newLimitedBody(context.Background(), io.NopCloser(strings.NewReader("abc")), 3, inAnHour())
	got, err := io.ReadAll(b)
	if err != nil || string(got) != "abc" {
		t.Errorf("ReadAll = %q, %v", got, err)
	}
}
