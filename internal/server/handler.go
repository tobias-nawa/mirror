// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"strings"
)

// The bare health endpoints of decision 0040.
const (
	livezPath  = "/livez"
	readyzPath = "/readyz"
)

// retryAfterSeconds is the Retry-After of a node that may not serve. A load balancer takes a closed node out within
// its check interval, which is a few seconds by default, so a client that retries after 5 seconds reaches a node
// that serves.
const retryAfterSeconds = "5"

// forwardingHeaders are removed from every request before the handler of the caller sees it, so that no other
// package reads a client address from a header.
var forwardingHeaders = []string{"X-Forwarded-For", "Forwarded", "X-Real-Ip"}

type clientAddrKey struct{}

// ClientAddr returns the address of the client that sent the request: the peer of the connection, or the address
// that a trusted proxy reported. It is false for a context that did not come from a Server.
func ClientAddr(ctx context.Context) (netip.Addr, bool) {
	a, ok := ctx.Value(clientAddrKey{}).(netip.Addr)
	return a, ok && a.IsValid()
}

// front is the handler of one generation: health endpoints, the serving state, the client address, and the body
// limit come before the handler of the caller.
type front struct {
	srv  *Server
	gen  *generation
	cfg  *Config
	next http.Handler
}

func (f *front) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if f.gen != nil && f.gen.retired.Load() {
		// A connection of a retired generation still has the old limits and trust rules; it ends after this
		// response.
		w.Header().Set("Connection", "close")
	}
	if f.cfg.Health && (r.URL.Path == livezPath || r.URL.Path == readyzPath) {
		f.serveHealth(w, r)
		return
	}
	if !f.srv.serving.Load() {
		w.Header().Set("Retry-After", retryAfterSeconds)
		w.Header().Set("Connection", "close")
		http.Error(w, "this node does not serve now; retry later", http.StatusServiceUnavailable)
		return
	}
	addr, err := f.clientAddr(r)
	if err != nil {
		w.Header().Set("Connection", "close")
		http.Error(w, "bad request: "+err.Error(), http.StatusBadRequest)
		return
	}
	if r.ContentLength > f.cfg.Limits.MaxBodyBytes {
		w.Header().Set("Connection", "close")
		http.Error(w, "request body too large", http.StatusRequestEntityTooLarge)
		return
	}
	for _, h := range forwardingHeaders {
		r.Header.Del(h)
	}
	r = r.WithContext(context.WithValue(r.Context(), clientAddrKey{}, addr))
	r.Body = http.MaxBytesReader(w, r.Body, f.cfg.Limits.MaxBodyBytes)
	f.next.ServeHTTP(w, r)
}

// serveHealth answers /livez and /readyz without a token and with one word, so that the answer tells nothing about
// the node.
func (f *front) serveHealth(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("Content-Type", "text/plain; charset=utf-8")
	h.Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.Set("Allow", "GET, HEAD")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}
	code, body := http.StatusOK, "ok\n"
	if r.URL.Path == readyzPath && !f.srv.ready() {
		code, body = http.StatusServiceUnavailable, "not ready\n"
	}
	w.WriteHeader(code)
	if r.Method == http.MethodGet {
		_, _ = io.WriteString(w, body)
	}
}

// clientAddr returns the client address of a request by the rule of the port. Untrusted peers never get here when
// the address comes from a proxy: the listener closes their connections.
func (f *front) clientAddr(r *http.Request) (netip.Addr, error) {
	info, ok := r.Context().Value(connInfoKey{}).(*connInfo)
	if !ok || !info.peer.IsValid() {
		return netip.Addr{}, errors.New("the address of the connection is unknown")
	}
	switch f.cfg.ClientAddress {
	case FromProxyProtocol:
		if info.proxy == nil {
			return netip.Addr{}, errors.New("the connection has no PROXY protocol header")
		}
		return info.proxy.clientAddr()
	case FromForwardedFor:
		return lastForwardedFor(r.Header)
	}
	return info.peer, nil
}

// lastForwardedFor returns the last entry of the X-Forwarded-For header: the one the trusted proxy wrote. The
// entries before it come from the client and are ignored.
func lastForwardedFor(h http.Header) (netip.Addr, error) {
	values := h.Values("X-Forwarded-For")
	if len(values) == 0 {
		return netip.Addr{}, errors.New("the trusted proxy sent no X-Forwarded-For header")
	}
	last := values[len(values)-1]
	if i := strings.LastIndexByte(last, ','); i >= 0 {
		last = last[i+1:]
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(last))
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("the last X-Forwarded-For entry is not an IP address")
	}
	return addr.Unmap(), nil
}
