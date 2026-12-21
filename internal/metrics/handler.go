// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package metrics

import (
	"bytes"
	"compress/gzip"
	"context"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
)

// Refusal is the answer to a request whose credential the caller refused: Status is 401, 403, 429, or 503, and
// RetryAfter is the number of seconds of a Retry-After header, or 0 for none. Message holds no value of the request.
type Refusal struct {
	Status     int
	RetryAfter int
	Message    string
}

// Options are what the route needs from the caller, who imports the rest of mirror.
type Options struct {
	// Check checks the credential of r. It returns a release func that the handler calls after the answer, or a
	// refusal.
	Check func(r *http.Request) (release func(), refusal *Refusal)
	// Collect returns the families of one scrape.
	Collect func(ctx context.Context) ([]Family, error)
	Logger  *slog.Logger
}

// Path is the one route of the metrics port.
const Path = "/metrics"

// msgUnavailable is the body of a scrape whose numbers cannot be read; the log has the category.
const msgUnavailable = "mirror cannot read its numbers now\n"

// Handler returns the router of the metrics port: GET and HEAD of /metrics, and 404 or 405 for anything else.
func Handler(o Options) http.Handler {
	if o.Logger == nil {
		o.Logger = slog.Default()
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Cache-Control", "no-store")
		if r.URL.Path != Path {
			plain(w, http.StatusNotFound, "not found\n")
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			h.Set("Allow", "GET, HEAD")
			plain(w, http.StatusMethodNotAllowed, "method not allowed; use GET\n")
			return
		}
		release, refusal := o.Check(r)
		if refusal != nil {
			refuse(w, refusal)
			return
		}
		if release != nil {
			defer release()
		}
		serve(w, r, o)
	})
}

// refuse answers a request whose credential was refused.
func refuse(w http.ResponseWriter, rf *Refusal) {
	if rf.RetryAfter > 0 {
		w.Header().Set("Retry-After", strconv.Itoa(rf.RetryAfter))
	}
	if rf.Status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", "Bearer")
	}
	plain(w, rf.Status, rf.Message+"\n")
}

// serve writes the exposition of one scrape into a buffer, so a failure answers 503 instead of a cut document,
// then sends it, compressed when the client asks for gzip.
func serve(w http.ResponseWriter, r *http.Request, o Options) {
	var buf bytes.Buffer
	fams, err := o.Collect(r.Context())
	if err == nil {
		err = Write(&buf, fams)
	}
	if err != nil {
		// The error can name a value of the database; the log gets a fixed category only.
		o.Logger.Error("a scrape of the metrics port failed", "category", "metrics")
		plain(w, http.StatusServiceUnavailable, msgUnavailable)
		return
	}
	h := w.Header()
	h.Set("Content-Type", ContentType)
	h.Set("Vary", "Accept-Encoding")
	body := buf.Bytes()
	if acceptsGzip(r.Header.Values("Accept-Encoding")) {
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		// Writes to a bytes.Buffer do not fail.
		_, _ = zw.Write(body)
		_ = zw.Close()
		body = z.Bytes()
		h.Set("Content-Encoding", "gzip")
	}
	h.Set("Content-Length", strconv.Itoa(len(body)))
	w.WriteHeader(http.StatusOK)
	if r.Method == http.MethodHead {
		return
	}
	// A client that leaves gets no more; nothing else depends on this write.
	_, _ = w.Write(body)
}

// acceptsGzip reports whether the Accept-Encoding values accept gzip (RFC 9110, section 12.5.3): every entry is
// read, an entry for gzip decides by its quality, and without one the wildcard does. A quality of 0 means "not
// acceptable", so gzip;q=0 refuses gzip even when * allows everything else.
func acceptsGzip(values []string) bool {
	gzipQ, anyQ := -1.0, -1.0
	for _, v := range values {
		for part := range strings.SplitSeq(v, ",") {
			coding, params, _ := strings.Cut(part, ";")
			switch coding = strings.TrimSpace(coding); {
			case strings.EqualFold(coding, "gzip"):
				gzipQ = max(gzipQ, quality(params))
			case coding == "*":
				anyQ = max(anyQ, quality(params))
			}
		}
	}
	if gzipQ >= 0 {
		return gzipQ > 0
	}
	return anyQ > 0
}

// quality reads the q parameter of an Accept-Encoding entry: a missing q counts as 1, and one that does not parse
// as 0, so a broken header gets the plain answer.
func quality(params string) float64 {
	for p := range strings.SplitSeq(params, ";") {
		name, value, ok := strings.Cut(strings.TrimSpace(p), "=")
		if !ok || !strings.EqualFold(strings.TrimSpace(name), "q") {
			continue
		}
		q, err := strconv.ParseFloat(strings.TrimSpace(value), 64)
		if err != nil {
			return 0
		}
		return q
	}
	return 1
}

// plain answers status with a short text.
func plain(w http.ResponseWriter, status int, text string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(text))
}
