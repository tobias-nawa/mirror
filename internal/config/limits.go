// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package config

// The config file is written by an operator and is trusted, but a broken or generated file must not make the parser
// use memory or time without a bound. Every limit is far above what a real file needs.
const (
	// MaxFileSize is the largest config file in bytes. A caller reads at most MaxFileSize+1 bytes and passes them to
	// Parse, which refuses the file. The commented default file of `mirror config init` has about 9 KB; 1 MiB leaves
	// room for about 10000 deny entries of 100 bytes each.
	MaxFileSize = 1 << 20

	// maxLineLength is the longest line in bytes, without the line break. A path can have 4096 bytes on Linux
	// (PATH_MAX in limits.h); 8 KiB holds such a path with its key and a comment.
	maxLineLength = 8 << 10

	// maxDepth is the most names in one table header. The deepest table of the config reference,
	// [mirrors.<name>.packages."<package>".policy], has 5.
	maxDepth = 8

	// maxEntries is the most keys, tables, and list entries in one file. A file of MaxFileSize holds about 200000 of
	// the shortest keys ("a=1" and a line break); a real file with 10000 deny entries of 3 keys and a header each
	// stays under 50000.
	maxEntries = 50000

	// maxErrors is the most findings Parse reports. Twenty lines fit on one terminal screen of 24 lines with the
	// command; the findings after a broken line are often follow-up errors.
	maxErrors = 20
)

// limits holds the bounds of one parse. Tests raise them to parse a printed document that grew past them.
type limits struct {
	fileSize   int
	lineLength int
	depth      int
	entries    int
}

var defaultLimits = limits{fileSize: MaxFileSize, lineLength: maxLineLength, depth: maxDepth, entries: maxEntries}
