// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package apihttp

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"strconv"
	"time"
)

const msgInternal = "mirror hit an internal error; the log of the node has the details"

// maxFieldErrors bounds the field errors of a problem: the schema bounds Problem.errors with maxItems 100.
const maxFieldErrors = 100

// FieldError names one field or query parameter of an invalid request.
type FieldError struct {
	Pointer string `json:"pointer"`
	Message string `json:"message"`
}

// Problem is a problem details object (RFC 9457) with the extension members of docs/concepts/08-api.md.
// RetryAfter is not in the body: it becomes the Retry-After header of rate-limited.
type Problem struct {
	Type       string       `json:"type"`
	Status     int          `json:"status"`
	Title      string       `json:"title"`
	Detail     string       `json:"detail"`
	Code       string       `json:"code"`
	Errors     []FieldError `json:"errors,omitempty"`
	Existing   string       `json:"existing,omitempty"`
	RetryAfter int          `json:"-"`
}

// WriteProblem writes p as application/problem+json, with WWW-Authenticate on unauthenticated and Retry-After on
// rate-limited. errors is written only with invalid-request, existing only with already-exists and job-running.
func WriteProblem(w http.ResponseWriter, p Problem) {
	h := w.Header()
	switch p.Code {
	case CodeUnauthenticated:
		// RFC 6750, section 3.
		h.Set("WWW-Authenticate", `Bearer realm="mirror"`)
	case CodeRateLimited:
		h.Set("Retry-After", strconv.Itoa(max(p.RetryAfter, 1)))
	}
	if p.Code != CodeInvalidRequest {
		p.Errors = nil
	}
	p.Errors = p.Errors[:min(len(p.Errors), maxFieldErrors)]
	if p.Code != CodeAlreadyExists && p.Code != CodeJobRunning {
		p.Existing = ""
	}
	writeBody(w, p.Status, "application/problem+json", p)
}

// WriteJSON writes v as application/json with status.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	writeBody(w, status, "application/json", v)
}

func writeBody(w http.ResponseWriter, status int, contentType string, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		// Every answer is a struct of strings, numbers, and lists; Marshal fails only on a bug.
		status, contentType = http.StatusInternalServerError, "application/problem+json"
		b = []byte(`{"type":"https://github.com/tobias-nawa/mirror/blob/main/docs/use/api-problems.md#internal",` +
			`"status":500,"title":"Internal error","detail":"mirror could not write the answer","code":"internal"}`)
	}
	w.Header().Set("Content-Type", contentType)
	w.WriteHeader(status)
	_, _ = w.Write(append(b, '\n'))
}

// Answer is what an operation answers: a status and a body that WriteJSON writes, or Raw bytes of ContentType.
type Answer struct {
	Status      int
	Body        any
	Raw         []byte
	ContentType string
	// Location is the path of a resource that the call created, such as a job, for the Location header.
	Location string
	// ETag is the entity tag of the object in the answer, quoted, for the ETag header.
	ETag string
}

// Call is one call of an operation: its id for the log, its time limit, and how an error becomes a problem.
type Call struct {
	Operation string
	Timeout   time.Duration
	Problem   func(error) Problem
	Log       *slog.Logger
}

// Serve runs fn within the time limit of the call and writes its answer, or the problem of its error. An internal
// problem is logged with the operation id, a fixed text; the core logs the cause, and nothing of the request reaches
// the log. When the client went away, nothing is written: nobody reads it.
func Serve(w http.ResponseWriter, r *http.Request, c Call, fn func(ctx context.Context) (Answer, error)) {
	ctx, cancel := context.WithTimeout(r.Context(), c.Timeout)
	defer cancel()
	res, err := fn(ctx)
	if err != nil {
		if r.Context().Err() != nil {
			return
		}
		p := c.Problem(err)
		if p.Status == http.StatusInternalServerError {
			c.Log.Error("an API operation failed", "operation", c.Operation)
		}
		WriteProblem(w, p)
		return
	}
	if res.Location != "" {
		w.Header().Set("Location", res.Location)
	}
	if res.ETag != "" {
		w.Header().Set("ETag", res.ETag)
	}
	if res.Status == http.StatusNoContent {
		// RFC 9110, section 15.3.5: a 204 answer has no content.
		w.WriteHeader(res.Status)
		return
	}
	if res.Raw != nil {
		w.Header().Set("Content-Type", res.ContentType)
		w.WriteHeader(res.Status)
		_, _ = w.Write(res.Raw)
		return
	}
	WriteJSON(w, res.Status, res.Body)
}

// TimeText writes t in RFC 3339 in UTC with Z, or "" for the zero time, which omitempty leaves out.
func TimeText(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}
