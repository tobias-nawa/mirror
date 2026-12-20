// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package hostcall

import (
	"bytes"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func frameBytes(n uint32, body string) []byte {
	b := binary.BigEndian.AppendUint32(nil, n)
	return append(b, body...)
}

func TestReadFrame(t *testing.T) {
	for _, c := range []struct {
		name  string
		in    []byte
		limit int
		want  string
		err   error
	}{
		{"one frame", frameBytes(2, "{}"), 10, "{}", nil},
		{"at the limit", frameBytes(4, "{\"\"}"), 4, "{\"\"}", nil},
		{"length 0", frameBytes(0, ""), 10, "", ErrFrame},
		{"over the limit", frameBytes(11, strings.Repeat("x", 11)), 10, "", ErrFrame},
		{"huge length, no body", frameBytes(1<<31, ""), MaxRequest, "", ErrFrame},
		{"negative limit", frameBytes(1, "x"), -1, "", ErrFrame},
		{"short header", []byte{0, 0}, 10, "", io.ErrUnexpectedEOF},
		{"no header", nil, 10, "", io.EOF},
		{"short body", frameBytes(5, "ab"), 10, "", io.ErrUnexpectedEOF},
		{"header only", frameBytes(5, ""), 10, "", io.ErrUnexpectedEOF},
	} {
		t.Run(c.name, func(t *testing.T) {
			got, err := ReadFrame(bytes.NewReader(c.in), c.limit)
			if !errors.Is(err, c.err) || string(got) != c.want {
				t.Errorf("ReadFrame = %q, %v; want %q, %v", got, err, c.want, c.err)
			}
		})
	}
}

// countingReader fails the test when more than the header is read for a frame over the limit.
type countingReader struct {
	r    io.Reader
	read int
}

func (c *countingReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.read += n
	return n, err
}

func TestReadFrameStopsBeforeTheBody(t *testing.T) {
	r := &countingReader{r: bytes.NewReader(frameBytes(MaxRequest+1, strings.Repeat("x", MaxRequest+1)))}
	if _, err := ReadFrame(r, MaxRequest); !errors.Is(err, ErrFrame) || r.read != headerSize {
		t.Errorf("ReadFrame read %d bytes, %v", r.read, err)
	}
}

func TestWriteFrame(t *testing.T) {
	var b bytes.Buffer
	if err := WriteFrame(&b, map[string]int{"a": 1}, 100); err != nil {
		t.Fatal(err)
	}
	got, err := ReadFrame(&b, 100)
	if err != nil || string(got) != `{"a":1}` {
		t.Errorf("round trip %q, %v", got, err)
	}
	if err := WriteFrame(&b, strings.Repeat("x", 20), 10); !errors.Is(err, ErrFrame) || b.Len() != 0 {
		t.Errorf("a frame over the limit: %v, %d bytes written", err, b.Len())
	}
	if err := WriteFrame(&b, func() {}, 10); err == nil {
		t.Errorf("a value without JSON form was written")
	}
	if err := WriteFrame(failWriter{}, 1, 10); err == nil {
		t.Errorf("a failed write returned nil")
	}
}

type failWriter struct{}

func (failWriter) Write([]byte) (int, error) { return 0, errors.New("broken") }

func FuzzReadFrame(f *testing.F) {
	f.Add(frameBytes(2, "{}"))
	f.Add(frameBytes(0, ""))
	f.Add(frameBytes(MaxRequest+1, "x"))
	f.Add([]byte{0xff, 0xff, 0xff, 0xff})
	f.Add(frameBytes(uint32(len(`{"protocol":1,"version":"dev (unknown)","call":"status","confirmed":false}`)),
		`{"protocol":1,"version":"dev (unknown)","call":"status","confirmed":false}`))
	f.Fuzz(func(t *testing.T, in []byte) {
		body, err := ReadFrame(bytes.NewReader(in), MaxRequest)
		if err != nil {
			return
		}
		if len(body) == 0 || len(body) > MaxRequest || len(body) > len(in)-headerSize {
			t.Fatalf("ReadFrame returned %d bytes from %d", len(body), len(in))
		}
		req, cerr := DecodeRequest(body, "dev (unknown)")
		if cerr == nil && (req.Call == "" || req.Protocol != Protocol) {
			t.Fatalf("DecodeRequest accepted %q", body)
		}
		if cerr != nil && cerr.Code != CodeBadRequest && cerr.Code != CodeVersionMismatch {
			t.Fatalf("DecodeRequest code %q", cerr.Code)
		}
	})
}
