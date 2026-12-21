// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package internal_test

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"slices"
	"strings"
)

// The test builds RPM packages itself, so that a test of the real client needs no rpmbuild. The format is the
// RPM v4 package file format (https://rpm-software-management.github.io/rpm/manual/format_v4.html): a lead, a
// signature header, a header, and a gzip cpio payload. Tags and types are those of rpmtag.h of rpm 6.0.

// Header data types.
const (
	rpmInt32       = 4
	rpmInt16       = 3
	rpmString      = 6
	rpmBin         = 7
	rpmStringArray = 8
	rpmI18NString  = 9
)

// Tags of the signature header and the header.
const (
	tagHeaderSignatures  = 62
	tagHeaderImmutable   = 63
	tagI18NTable         = 100
	sigTagSize           = 1000
	sigTagSHA256         = 273
	tagName              = 1000
	tagVersion           = 1001
	tagRelease           = 1002
	tagSummary           = 1004
	tagDescription       = 1005
	tagBuildTime         = 1006
	tagSize              = 1009
	tagLicense           = 1014
	tagOS                = 1021
	tagArch              = 1022
	tagFileSizes         = 1028
	tagFileModes         = 1030
	tagFileRdevs         = 1033
	tagFileMtimes        = 1034
	tagFileDigests       = 1035
	tagFileLinkTos       = 1036
	tagFileFlags         = 1037
	tagFileUserName      = 1039
	tagFileGroupName     = 1040
	tagProvideName       = 1047
	tagRPMVersion        = 1064
	tagSourceRPM         = 1044
	tagFileVerifyFlags   = 1045
	tagFileDevices       = 1095
	tagFileInodes        = 1096
	tagFileLangs         = 1097
	tagProvideFlags      = 1112
	tagProvideVersion    = 1113
	tagDirIndexes        = 1116
	tagBaseNames         = 1117
	tagDirNames          = 1118
	tagPayloadFormat     = 1124
	tagPayloadCompressor = 1125
	tagPayloadFlags      = 1126
	tagFileDigestAlgo    = 5011
	tagPayloadDigest     = 5092
	tagPayloadDigestAlgo = 5093
)

// rpmDigestSHA256 is the digest algorithm 8 of OpenPGP (RFC 4880, section 9.4), the number rpm uses for SHA-256.
const rpmDigestSHA256 = 8

// rpmFlagEqual is RPMSENSE_EQUAL, the flag of a "name = version" provide.
const rpmFlagEqual = 8

type rpmEntry struct {
	tag, typ uint32
	count    uint32
	data     []byte
}

// rpmHeader collects the entries of one header.
type rpmHeader struct{ entries []rpmEntry }

func (h *rpmHeader) str(tag uint32, s string) {
	h.entries = append(h.entries, rpmEntry{tag, rpmString, 1, append([]byte(s), 0)})
}

func (h *rpmHeader) i18n(tag uint32, s string) {
	h.entries = append(h.entries, rpmEntry{tag, rpmI18NString, 1, append([]byte(s), 0)})
}

func (h *rpmHeader) strs(tag uint32, ss ...string) {
	var b []byte
	for _, s := range ss {
		b = append(append(b, s...), 0)
	}
	h.entries = append(h.entries, rpmEntry{tag, rpmStringArray, uint32(len(ss)), b})
}

func (h *rpmHeader) int32s(tag uint32, vs ...uint32) {
	b := make([]byte, 4*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint32(b[4*i:], v)
	}
	h.entries = append(h.entries, rpmEntry{tag, rpmInt32, uint32(len(vs)), b})
}

func (h *rpmHeader) int16s(tag uint32, vs ...uint16) {
	b := make([]byte, 2*len(vs))
	for i, v := range vs {
		binary.BigEndian.PutUint16(b[2*i:], v)
	}
	h.entries = append(h.entries, rpmEntry{tag, rpmInt16, uint32(len(vs)), b})
}

// bytes returns the header with an immutable region of tag region: the index, sorted by tag, then the data, with
// the region trailer at its end.
func (h *rpmHeader) bytes(region uint32) []byte {
	entries := slices.Clone(h.entries)
	slices.SortFunc(entries, func(a, b rpmEntry) int { return int(a.tag) - int(b.tag) })
	var data bytes.Buffer
	var index bytes.Buffer
	put := func(tag, typ, off, count uint32) {
		for _, v := range []uint32{tag, typ, off, count} {
			_ = binary.Write(&index, binary.BigEndian, v)
		}
	}
	n := uint32(len(entries) + 1)
	type placed struct{ tag, typ, off, count uint32 }
	var list []placed
	for _, e := range entries {
		align := map[uint32]int{rpmInt16: 2, rpmInt32: 4}[e.typ]
		for align > 0 && data.Len()%align != 0 {
			data.WriteByte(0)
		}
		list = append(list, placed{e.tag, e.typ, uint32(data.Len()), e.count})
		data.Write(e.data)
	}
	trailer := uint32(data.Len())
	for _, v := range []uint32{region, rpmBin, uint32(-int32(n * 16)), 16} {
		_ = binary.Write(&data, binary.BigEndian, v)
	}
	put(region, rpmBin, trailer, 16)
	for _, p := range list {
		put(p.tag, p.typ, p.off, p.count)
	}
	var out bytes.Buffer
	out.Write([]byte{0x8e, 0xad, 0xe8, 0x01, 0, 0, 0, 0})
	_ = binary.Write(&out, binary.BigEndian, n)
	_ = binary.Write(&out, binary.BigEndian, uint32(data.Len()))
	out.Write(index.Bytes())
	out.Write(data.Bytes())
	return out.Bytes()
}

// cpioNewc returns a cpio archive in the newc format with one regular file and the trailer.
func cpioNewc(name string, body []byte, mode uint32) []byte {
	var b bytes.Buffer
	entry := func(name string, body []byte, mode, nlink uint32) {
		fmt.Fprintf(&b, "070701%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x%08x", 1, mode, 0, 0, nlink, 0,
			len(body), 0, 0, 0, 0, len(name)+1, 0)
		b.WriteString(name)
		b.WriteByte(0)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
		b.Write(body)
		for b.Len()%4 != 0 {
			b.WriteByte(0)
		}
	}
	entry(name, body, mode, 1)
	entry("TRAILER!!!", nil, 0, 1)
	return b.Bytes()
}

// buildRPM returns a noarch RPM of name, version, and release with one file, /usr/share/<name>/seed, holding seed.
func buildRPM(name, version, release, seed string) []byte {
	const mode = 0o100644
	body := []byte(seed + "\n")
	dir := "/usr/share/" + name + "/"
	var payload bytes.Buffer
	gz := gzip.NewWriter(&payload)
	_, _ = gz.Write(cpioNewc("."+dir+"seed", body, mode))
	_ = gz.Close()
	fileSum := sha256.Sum256(body)
	payloadSum := sha256.Sum256(payload.Bytes())

	var h rpmHeader
	h.strs(tagI18NTable, "C")
	h.str(tagName, name)
	h.str(tagVersion, version)
	h.str(tagRelease, release)
	h.i18n(tagSummary, "test package "+name)
	h.i18n(tagDescription, "A package that a test of mirror built.")
	h.int32s(tagBuildTime, 1765000000)
	h.int32s(tagSize, uint32(len(body)))
	h.str(tagLicense, "MIT")
	h.str(tagOS, "linux")
	h.str(tagArch, "noarch")
	h.int32s(tagFileSizes, uint32(len(body)))
	h.int16s(tagFileModes, uint16(mode&0xffff))
	h.int16s(tagFileRdevs, 0)
	h.int32s(tagFileMtimes, 1765000000)
	h.strs(tagFileDigests, hex.EncodeToString(fileSum[:]))
	h.strs(tagFileLinkTos, "")
	h.int32s(tagFileFlags, 0)
	h.strs(tagFileUserName, "root")
	h.strs(tagFileGroupName, "root")
	h.int32s(tagFileVerifyFlags, 0xffffffff)
	h.int32s(tagFileDevices, 1)
	h.int32s(tagFileInodes, 1)
	h.strs(tagFileLangs, "")
	h.strs(tagProvideName, name)
	h.int32s(tagProvideFlags, rpmFlagEqual)
	h.strs(tagProvideVersion, version+"-"+release)
	h.str(tagSourceRPM, name+"-"+version+"-"+release+".src.rpm")
	h.str(tagRPMVersion, "6.0.2")
	h.int32s(tagDirIndexes, 0)
	h.strs(tagBaseNames, "seed")
	h.strs(tagDirNames, dir)
	h.str(tagPayloadFormat, "cpio")
	h.str(tagPayloadCompressor, "gzip")
	h.str(tagPayloadFlags, "9")
	h.int32s(tagFileDigestAlgo, rpmDigestSHA256)
	h.strs(tagPayloadDigest, hex.EncodeToString(payloadSum[:]))
	h.int32s(tagPayloadDigestAlgo, rpmDigestSHA256)
	header := h.bytes(tagHeaderImmutable)

	headerSum := sha256.Sum256(header)
	var sig rpmHeader
	sig.str(sigTagSHA256, hex.EncodeToString(headerSum[:]))
	sig.int32s(sigTagSize, uint32(len(header)+payload.Len()))
	signature := sig.bytes(tagHeaderSignatures)
	for len(signature)%8 != 0 {
		signature = append(signature, 0)
	}

	var out bytes.Buffer
	lead := make([]byte, 96)
	copy(lead, []byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0, 0, 1})
	copy(lead[10:76], strings.Join([]string{name, version, release}, "-"))
	binary.BigEndian.PutUint16(lead[76:], 1)
	binary.BigEndian.PutUint16(lead[78:], 5)
	out.Write(lead)
	out.Write(signature)
	out.Write(header)
	out.Write(payload.Bytes())
	return out.Bytes()
}
