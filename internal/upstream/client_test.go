// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package upstream

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func TestNewRefusesBadOptions(t *testing.T) {
	good := Target{Scheme: "https", Host: "registry.example.com"}
	pool := x509.NewCertPool()
	bearer, _ := BearerCredential("abc")
	cases := []struct {
		name string
		edit func(*Options)
	}{
		{"no target", func(o *Options) { o.Targets = nil }},
		{"no size limit", func(o *Options) { o.MaxBytes = 0 }},
		{"no dial timeout", func(o *Options) { o.DialTimeout = 0 }},
		{"no TLS timeout", func(o *Options) { o.TLSHandshakeTimeout = 0 }},
		{"no header timeout", func(o *Options) { o.ResponseHeaderTimeout = 0 }},
		{"no request timeout", func(o *Options) { o.RequestTimeout = -1 }},
		{"negative redirects", func(o *Options) { o.MaxRedirects = -1 }},
		{"too many redirects", func(o *Options) { o.MaxRedirects = 11 }},
		{"unknown scheme", func(o *Options) { o.Targets[0].Scheme = "ftp" }},
		{"http without permission", func(o *Options) { o.Targets[0].Scheme = "http" }},
		{"plain HTTP with https", func(o *Options) { o.Targets[0].PlainHTTP, o.Targets[0].PrivateHost = true, true }},
		{"plain HTTP without private host", func(o *Options) {
			o.Targets[0].Scheme, o.Targets[0].PlainHTTP = "http", true
		}},
		{"CA pool without private host", func(o *Options) { o.Targets[0].RootCAs = pool }},
		{"credential over plain HTTP", func(o *Options) {
			o.Targets[0] = Target{Scheme: "http", Host: "a.example.com", PrivateHost: true, PlainHTTP: true, Credential: bearer}
		}},
		{"duplicate origin", func(o *Options) {
			o.Targets = append(o.Targets, Target{Scheme: "https", Host: "Registry.Example.com", Port: 443})
		}},
		{"empty host", func(o *Options) { o.Targets[0].Host = "" }},
		{"host with port", func(o *Options) { o.Targets[0].Host = "example.com:443" }},
		{"host with user info", func(o *Options) { o.Targets[0].Host = "user@example.com" }},
		{"host with trailing dot", func(o *Options) { o.Targets[0].Host = "example.com." }},
		{"host with empty label", func(o *Options) { o.Targets[0].Host = "a..example.com" }},
		{"label with leading hyphen", func(o *Options) { o.Targets[0].Host = "-a.example.com" }},
		{"label too long", func(o *Options) { o.Targets[0].Host = strings.Repeat("a", 64) + ".com" }},
		{"host too long", func(o *Options) { o.Targets[0].Host = strings.Repeat("a.", 127) + "com" }},
		{"address with a zone", func(o *Options) { o.Targets[0].Host = "fe80::1%eth0" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			opts := testOptions(good)
			opts.Targets = append([]Target(nil), opts.Targets...)
			tc.edit(&opts)
			if _, err := New(opts); err == nil {
				t.Fatal("New accepted the options")
			}
		})
	}
	if _, err := New(testOptions(good)); err != nil {
		t.Fatalf("New refused good options: %v", err)
	}
}

func TestGetOverTLS(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	res := newResolver().add("registry.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(targetFor(t, srv, "registry.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	status, body, err := get(c, urlFor(srv, "registry.example.com", "/x"))
	if err != nil || status != 200 || body != "hello" {
		t.Fatalf("got %d %q %v", status, body, err)
	}
}

func TestGetIPAddressTarget(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("ip"))
	defer srv.Close()
	c := mustClient(t, testOptions(targetFor(t, srv, "127.0.0.1")), hooks{classify: loopbackAs(classPrivate)})
	if _, body, err := get(c, srv.URL); err != nil || body != "ip" {
		t.Fatalf("got %q %v", body, err)
	}
}

func TestUnknownCARefused(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	tg := targetFor(t, srv, "registry.example.com")
	tg.RootCAs, tg.PrivateHost = nil, false
	res := newResolver().add("registry.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(tg), hooks{classify: loopbackAs(classPublic), resolver: res})
	_, _, err := get(c, urlFor(srv, "registry.example.com", "/"))
	var unknown x509.UnknownAuthorityError
	if !errors.As(err, &unknown) {
		t.Fatalf("want an unknown authority error, got %v", err)
	}
}

func TestRequestRefused(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	res := newResolver().add("registry.example.com", addrs("127.0.0.1")).add("other.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(targetFor(t, srv, "registry.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	cases := []struct {
		name string
		url  string
	}{
		{"host not a target", urlFor(srv, "other.example.com", "/")},
		{"subdomain of a target", urlFor(srv, "a.registry.example.com", "/")},
		{"other port", "https://registry.example.com:1/"},
		{"plain HTTP to an https target", strings.Replace(urlFor(srv, "registry.example.com", "/"), "https", "http", 1)},
		{"user info", strings.Replace(urlFor(srv, "registry.example.com", "/"), "//", "//u:p@", 1)},
		{"port zero", "https://registry.example.com:0/"},
		{"bad host", "https://bad_host/"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, err := get(c, tc.url)
			if !isRefused(err) {
				t.Fatalf("want a refusal, got %v", err)
			}
		})
	}
	if res.count("other.example.com") != 0 {
		t.Fatal("a host that is not a target was looked up")
	}
}

func TestHostHeaderOverrideRefused(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	c := mustClient(t, testOptions(targetFor(t, srv, "127.0.0.1")), hooks{classify: loopbackAs(classPrivate)})
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, srv.URL, strings.NewReader("body"))
	req.Host = "internal.example.com"
	if _, err := c.Do(req); !isRefused(err) {
		t.Fatalf("want a refusal, got %v", err)
	}
}

func TestPlainHTTP(t *testing.T) {
	srv := httptest.NewServer(okHandler("plain"))
	defer srv.Close()
	res := newResolver().add("pkg.example.com", addrs("127.0.0.1"))
	opts := testOptions(targetFor(t, srv, "pkg.example.com"))
	t.Run("private address", func(t *testing.T) {
		c := mustClient(t, opts, hooks{classify: loopbackAs(classPrivate), resolver: res})
		if _, body, err := get(c, urlFor(srv, "pkg.example.com", "/")); err != nil || body != "plain" {
			t.Fatalf("got %q %v", body, err)
		}
	})
	t.Run("public address refused", func(t *testing.T) {
		c := mustClient(t, opts, hooks{classify: loopbackAs(classPublic), resolver: res})
		if _, _, err := get(c, urlFor(srv, "pkg.example.com", "/")); !isRefused(err) {
			t.Fatalf("want a refusal, got %v", err)
		}
	})
}

func TestNoAutomaticDecompression(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write([]byte("decompressed"))
	_ = zw.Close()
	compressed := buf.String()
	var sawGzip atomic.Bool
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawGzip.Store(strings.Contains(r.Header.Get("Accept-Encoding"), "gzip"))
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write([]byte(compressed))
	}))
	defer srv.Close()
	c := mustClient(t, testOptions(targetFor(t, srv, "127.0.0.1")), hooks{classify: loopbackAs(classPrivate)})
	_, body, err := get(c, srv.URL)
	if err != nil || body != compressed {
		t.Fatalf("want the compressed bytes, got %q %v", body, err)
	}
	if sawGzip.Load() {
		t.Fatal("the client asked for gzip")
	}
}

func TestNoProxyFromEnvironment(t *testing.T) {
	var proxied atomic.Bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		proxied.Store(true)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer proxy.Close()
	t.Setenv("HTTPS_PROXY", proxy.URL)
	t.Setenv("HTTP_PROXY", proxy.URL)
	srv := httptest.NewServer(okHandler("direct"))
	defer srv.Close()
	res := newResolver().add("pkg.example.com", addrs("127.0.0.1"))
	c := mustClient(t, testOptions(targetFor(t, srv, "pkg.example.com")),
		hooks{classify: loopbackAs(classPrivate), resolver: res})
	if _, body, err := get(c, urlFor(srv, "pkg.example.com", "/")); err != nil || body != "direct" {
		t.Fatalf("got %q %v", body, err)
	}
	if proxied.Load() {
		t.Fatal("the request went through the proxy from the environment")
	}
}

func TestNewUsesRealCheck(t *testing.T) {
	srv := httptest.NewTLSServer(okHandler("hello"))
	defer srv.Close()
	tg := targetFor(t, srv, "127.0.0.1")
	c, err := New(testOptions(tg))
	if err != nil {
		t.Fatal(err)
	}
	defer c.CloseIdleConnections()
	if _, _, err := get(c, srv.URL); !isRefused(err) || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("want a refusal of loopback, got %v", err)
	}
}
