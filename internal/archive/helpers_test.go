// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"testing"
	"time"
)

// testLimits are small, so that a test hits them with little data.
func testLimits() Limits {
	return Limits{
		MaxEntries:   8,
		MaxEntrySize: 1 << 20,
		MaxTotalSize: 2 << 20,
		MaxInputSize: 1 << 20,
		MaxDuration:  time.Minute,
	}
}

// kind names an error for a table: "" for nil, "limit:<limit>", "rule:<rule>", or "other".
func kind(err error) string {
	var le *LimitError
	var re *RuleError
	switch {
	case err == nil:
		return ""
	case errors.As(err, &le):
		return "limit:" + le.Limit
	case errors.As(err, &re):
		return "rule:" + re.Rule
	}
	return "other"
}

// zipEntry is one entry for buildZip. With raw set, body is written as the compressed data and the header is kept
// as given, sizes and CRC included.
type zipEntry struct {
	hdr  zip.FileHeader
	body []byte
	raw  bool
}

func zfile(name, body string) zipEntry {
	return zipEntry{hdr: zip.FileHeader{Name: name, Method: zip.Deflate}, body: []byte(body)}
}

func zdir(name string) zipEntry {
	return zipEntry{hdr: zip.FileHeader{Name: name}}
}

func buildZip(tb testing.TB, entries ...zipEntry) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		var fw io.Writer
		var err error
		if e.raw {
			fw, err = w.CreateRaw(&hdr)
		} else {
			fw, err = w.CreateHeader(&hdr)
		}
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := fw.Write(e.body); err != nil {
			tb.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

func deflate(tb testing.TB, data []byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w, err := flate.NewWriter(&buf, flate.BestCompression)
	if err != nil {
		tb.Fatal(err)
	}
	if _, err := w.Write(data); err != nil {
		tb.Fatal(err)
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// tarEntry is one entry for buildTar.
type tarEntry struct {
	hdr  tar.Header
	body string
}

func tfile(name, body string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeReg, Mode: 0o644, Size: int64(len(body))}, body: body}
}

func tdir(name string) tarEntry {
	return tarEntry{hdr: tar.Header{Name: name, Typeflag: tar.TypeDir, Mode: 0o755}}
}

func buildTar(tb testing.TB, entries ...tarEntry) []byte {
	tb.Helper()
	var buf bytes.Buffer
	w := tar.NewWriter(&buf)
	for _, e := range entries {
		hdr := e.hdr
		if err := w.WriteHeader(&hdr); err != nil {
			tb.Fatal(err)
		}
		if _, err := io.WriteString(w, e.body); err != nil {
			tb.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		tb.Fatal(err)
	}
	return buf.Bytes()
}

// rawTarHeader builds a ustar header block by hand, for types that tar.Writer does not write.
func rawTarHeader(name string, typeflag byte, size int) []byte {
	b := make([]byte, 512)
	copy(b[0:100], name)
	copy(b[100:108], "0000644\x00")
	copy(b[108:116], "0000000\x00")
	copy(b[116:124], "0000000\x00")
	copy(b[124:136], fmt.Sprintf("%011o\x00", size))
	copy(b[136:148], "00000000000\x00")
	b[156] = typeflag
	copy(b[257:265], "ustar\x0000")
	copy(b[148:156], "        ")
	sum := 0
	for _, c := range b {
		sum += int(c)
	}
	copy(b[148:156], fmt.Sprintf("%06o\x00 ", sum))
	return b
}

// rawTarBlock pads data to a full 512-byte block.
func rawTarBlock(data string) []byte {
	b := make([]byte, (len(data)+511)/512*512)
	copy(b, data)
	return b
}

// paxRecord formats one PAX record; its length counts itself.
func paxRecord(key, value string) string {
	rest := " " + key + "=" + value + "\n"
	n := len(rest) + 1
	for len(fmt.Sprint(n))+len(rest) != n {
		n++
	}
	return fmt.Sprint(n) + rest
}

func gzipBytes(tb testing.TB, members ...[]byte) []byte {
	tb.Helper()
	var buf bytes.Buffer
	for _, m := range members {
		w, err := gzip.NewWriterLevel(&buf, gzip.BestCompression)
		if err != nil {
			tb.Fatal(err)
		}
		if _, err := w.Write(m); err != nil {
			tb.Fatal(err)
		}
		if err := w.Close(); err != nil {
			tb.Fatal(err)
		}
	}
	return buf.Bytes()
}

// readAll reads every entry and returns the names and contents it saw.
func readAll(seen *[]string) WalkFunc {
	return func(e Entry, content io.Reader) error {
		b, err := io.ReadAll(content)
		if err != nil {
			return err
		}
		*seen = append(*seen, fmt.Sprintf("%s=%s", e.Name, b))
		return nil
	}
}

// failingReader returns its error on every read.
type failingReader struct{ err error }

func (f failingReader) Read([]byte) (int, error)          { return 0, f.err }
func (f failingReader) ReadAt([]byte, int64) (int, error) { return 0, f.err }

// stepClock makes every reading of the clock one minute later than the one before, so a read passes MaxDuration
// of testLimits at its first check, whatever the real clock does.
func stepClock(t *testing.T) {
	t.Helper()
	start := time.Now()
	calls := 0
	now = func() time.Time {
		calls++
		return start.Add(time.Duration(calls) * time.Minute)
	}
	t.Cleanup(func() { now = time.Now })
}
