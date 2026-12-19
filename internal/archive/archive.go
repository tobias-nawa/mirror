// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

// Package archive reads inside upstream archives and decompresses upstream data in memory, as a stream, with fixed
// limits on the number of entries, the size of one entry, the total size after decompression, the input size, and
// the time (decision 0021).
//
// The package never writes a file, never builds a path or a command from an entry name, and never runs what it
// reads. An entry name is returned as data, after it passed the name rules of this package.
//
// The rules are stricter than those of the go command for a module zip, on purpose: a name with a trailing space
// or a Windows device name, two names that collide only under simple upper case folding (U+0131 "le" next to
// "file"), an entry with the mode of a symbolic link or another special file, and a directory entry with a
// method other than store or deflate are refused, although the go command accepts them. Each of these makes one
// archive mean different files on Linux, macOS, and Windows, and mirror fails closed rather than follow the most
// lenient client.
package archive

import (
	"context"
	"errors"
	"fmt"
	"io"
	"time"
)

// Limits bounds one read of an archive or a compressed stream. Every field must be above zero.
type Limits struct {
	// MaxEntries is the most entries an archive may have: files, directories, and the folders that names imply.
	MaxEntries int
	// MaxEntrySize is the most bytes one entry may have after decompression.
	MaxEntrySize int64
	// MaxTotalSize is the most bytes all entries, or a whole gzip stream, may have after decompression.
	MaxTotalSize int64
	// MaxInputSize is the most bytes of input: the zip file, the compressed gzip stream, or the tar stream.
	MaxInputSize int64
	// MaxDuration is the most time one read may take, from its start to its last entry.
	MaxDuration time.Duration
}

// DefaultLimits returns the limits of a Go module zip, the first archive mirror reads.
func DefaultLimits() Limits {
	return Limits{
		// The classic zip end record counts entries in 16 bits (APPNOTE.TXT 4.4.21 and 4.4.22,
		// https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT); more entries need Zip64.
		MaxEntries: 65535,
		// "A module zip file may be at most 500 MiB in size. The total uncompressed size of its files is also
		// limited to 500 MiB." (https://go.dev/ref/mod#zip-files). One file may use the whole budget.
		MaxEntrySize: 500 << 20,
		MaxTotalSize: 500 << 20,
		MaxInputSize: 500 << 20,
		// Inflate runs at about 300 MiB/s on one core (Go 1.27, Go source text), so 500 MiB takes about 2 s.
		// 60 s leaves room for a slow host and for the work of the caller on each entry.
		MaxDuration: 60 * time.Second,
	}
}

func (l Limits) validate() error {
	checks := []struct {
		name  string
		value int64
	}{
		{LimitEntries, int64(l.MaxEntries)},
		{LimitEntrySize, l.MaxEntrySize},
		{LimitTotalSize, l.MaxTotalSize},
		{LimitInputSize, l.MaxInputSize},
		{LimitTime, int64(l.MaxDuration)},
	}
	for _, c := range checks {
		if c.value <= 0 {
			return fmt.Errorf("archive: limit %s is %d: set it above 0", c.name, c.value)
		}
	}
	return nil
}

// Entry is one entry of an archive, as its header declares it.
type Entry struct {
	// Name is the name as stored in the archive. It passed the name rules; a directory name may end in a slash.
	Name string
	// Dir reports a directory entry. Its content is empty.
	Dir bool
	// Size is the size after decompression that the header declares. The content reader fails when the content
	// is shorter or longer.
	Size int64
}

// WalkFunc is called once per entry, in archive order. The content reader is valid only until WalkFunc returns;
// the walk reads what is left of it, so that every entry counts against the limits and has its checksum checked.
// An error from WalkFunc ends the walk and is returned unchanged.
type WalkFunc func(e Entry, content io.Reader) error

// now is the clock of the time limit. Tests replace it, because the clock of Windows can show the same time for two
// reads that a test expects to be apart.
var now = time.Now

// meter holds the limits and the counters of one read. The first error it records is returned by every later
// call, so a caller that drops an error still gets it at the end of the walk.
type meter struct {
	ctx      context.Context
	lim      Limits
	deadline time.Time
	total    int64
	err      error
}

func newMeter(ctx context.Context, lim Limits) (*meter, error) {
	if err := lim.validate(); err != nil {
		return nil, err
	}
	return &meter{ctx: ctx, lim: lim, deadline: now().Add(lim.MaxDuration)}, nil
}

func (m *meter) fail(err error) error {
	if m.err == nil {
		m.err = err
	}
	return m.err
}

// check runs between entries and before every read.
func (m *meter) check() error {
	if m.err != nil {
		return m.err
	}
	if m.ctx.Err() != nil {
		return m.fail(fmt.Errorf("archive: read stopped: %w", context.Cause(m.ctx)))
	}
	if !now().Before(m.deadline) {
		return m.fail(&LimitError{Limit: LimitTime, Max: int64(m.lim.MaxDuration)})
	}
	return nil
}

// wrap turns an error of a standard library reader into a format error, unless the meter already recorded the
// cause: a limit, a stop, or a failed input read reaches the archive reader as an error of its input.
func (m *meter) wrap(name string, err error) error {
	if m.err != nil {
		return m.err
	}
	return m.fail(&RuleError{Rule: RuleFormat, Name: name, Err: err})
}

// inputReader counts the bytes of a stream input against MaxInputSize.
type inputReader struct {
	m *meter
	r io.Reader
	n int64
}

func (in *inputReader) Read(p []byte) (int, error) {
	if err := in.m.check(); err != nil {
		return 0, err
	}
	// One byte past the limit shows that the input is longer, without reading more of it. room+1 is computed only
	// when room is below len(p), so it cannot overflow.
	if room := in.m.lim.MaxInputSize - in.n; int64(len(p)) > room {
		p = p[:room+1]
	}
	n, err := in.r.Read(p)
	in.n += int64(n)
	if in.n > in.m.lim.MaxInputSize {
		return 0, in.m.fail(&LimitError{Limit: LimitInputSize, Max: in.m.lim.MaxInputSize})
	}
	if err != nil && err != io.EOF {
		return n, in.m.fail(fmt.Errorf("archive: read input: %w", err))
	}
	return n, err
}

var errNegativeOffset = errors.New("zip: an offset points before the start of the input")

// inputReaderAt checks the time and the context before every read of a zip input.
type inputReaderAt struct {
	m *meter
	r io.ReaderAt
}

func (in inputReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if err := in.m.check(); err != nil {
		return 0, err
	}
	// archive/zip computes offsets from fields of the archive, and a crafted archive makes them negative. That is
	// a broken archive, not a failed read of the input.
	if off < 0 {
		return 0, errNegativeOffset
	}
	n, err := in.r.ReadAt(p, off)
	if err != nil && err != io.EOF {
		return n, in.m.fail(fmt.Errorf("archive: read input: %w", err))
	}
	return n, err
}

// entryReader counts the decompressed bytes of one entry against max and of all entries against MaxTotalSize. It
// counts what the decompressor returns, never what a header declares.
type entryReader struct {
	m    *meter
	r    io.Reader
	name string
	max  int64
	n    int64
}

func (e *entryReader) Read(p []byte) (int, error) {
	m := e.m
	if err := m.check(); err != nil {
		return 0, err
	}
	if room := min(e.max-e.n, m.lim.MaxTotalSize-m.total); int64(len(p)) > room {
		p = p[:room+1]
	}
	n, err := e.r.Read(p)
	e.n += int64(n)
	m.total += int64(n)
	if m.total > m.lim.MaxTotalSize {
		return 0, m.fail(&LimitError{Limit: LimitTotalSize, Max: m.lim.MaxTotalSize, Name: e.name})
	}
	if e.n > e.max {
		return 0, m.fail(&LimitError{Limit: LimitEntrySize, Max: e.max, Name: e.name})
	}
	if err != nil && err != io.EOF {
		return n, m.wrap(e.name, err)
	}
	return n, err
}

// drain reads what the caller left of an entry.
func (e *entryReader) drain() error {
	_, err := io.Copy(io.Discard, e)
	return err
}

type emptyReader struct{}

func (emptyReader) Read([]byte) (int, error) { return 0, io.EOF }
