// Copyright the mirror contributors.
// SPDX-License-Identifier: MIT

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/url"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/tobias-nawa/mirror/internal/hostcall"
	"github.com/tobias-nawa/mirror/internal/service"
	"github.com/tobias-nawa/mirror/internal/service/admin"
	"github.com/tobias-nawa/mirror/internal/store"
)

// The calls of `mirror quarantine` run the operations of the admin API (internal/service/admin) with the operator of
// the host as the caller, so a delete checks the ETag and writes quarantine.delete as the API does.

// hostCaller is the operator of the host as the caller of an operation of the API.
func hostCaller(by hostcall.Caller) (service.APICaller, *hostcall.Error) {
	actor, cerr := localActor(by)
	if cerr != nil {
		return service.APICaller{}, cerr
	}
	as, notes, cerr := localAuditActor(by)
	if cerr != nil {
		return service.APICaller{}, cerr
	}
	return service.HostCaller(actor, as, notes), nil
}

func (o hostOps) ListQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineListArgs,
	emit func(hostcall.QuarantineInfo) error) *hostcall.Error {
	who, cerr := hostCaller(by)
	if cerr != nil {
		return cerr
	}
	if cerr := quarantineFilter(args); cerr != nil {
		return cerr
	}
	v := url.Values{"limit": {strconv.Itoa(service.MaxPageSize)}}
	for name, value := range map[string]string{"mirror": args.Mirror, "package": args.Package,
		"cause": args.Cause} {
		if value != "" {
			v.Set(name, value)
		}
	}
	ops := admin.New(o.api)
	for {
		q, err := service.ParseQuery(v.Encode(), "limit", "cursor", "mirror", "package", "cause")
		if err != nil {
			return o.failed(hostcall.CallQuarantineList, err)
		}
		page, err := ops.ListQuarantined(ctx, who, q)
		if err != nil {
			return o.failed(hostcall.CallQuarantineList, err)
		}
		for _, f := range page.Items {
			if err := emit(quarantineInfo(f)); err != nil {
				// The connection is gone, so nobody reads an answer; a client that leaves is no fault of the server.
				o.log.Info("the client left during a call", "category", "local-socket",
					"call", hostcall.CallQuarantineList)
				return &hostcall.Error{Code: hostcall.CodeInternal, Message: "the client left"}
			}
		}
		if page.Next == "" {
			return nil
		}
		v.Set("cursor", page.Next)
	}
}

// quarantineFilter checks the filters of a list. A message never repeats a value: it may be a token pasted by
// mistake.
func quarantineFilter(args hostcall.QuarantineListArgs) *hostcall.Error {
	if cerr := checkArgUpTo("--mirror", args.Mirror, maxMirrorArg); cerr != nil {
		return cerr
	}
	// The filter of the API is shorter than a package name of the audit log.
	if cerr := checkArgUpTo("--package", args.Package, service.MaxNameFilter); cerr != nil {
		return cerr
	}
	switch args.Cause {
	case "", store.CauseMalware, store.CauseBlobDamaged:
		return nil
	}
	return invalid("--cause: the value is malware or blob-damaged")
}

func (o hostOps) GetQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (
	hostcall.QuarantineInfo, *hostcall.Error) {
	who, cerr := hostCaller(by)
	if cerr != nil {
		return hostcall.QuarantineInfo{}, cerr
	}
	if cerr := checkSHA256(args.SHA256); cerr != nil {
		return hostcall.QuarantineInfo{}, cerr
	}
	f, err := admin.New(o.api).GetQuarantined(ctx, who, args.SHA256)
	if err != nil {
		return hostcall.QuarantineInfo{}, o.failed(hostcall.CallQuarantineGet, err)
	}
	return quarantineInfo(f), nil
}

func (o hostOps) DeleteQuarantine(ctx context.Context, by hostcall.Caller, args hostcall.QuarantineFileArgs) (
	hostcall.QuarantineDeleted, *hostcall.Error) {
	who, cerr := hostCaller(by)
	if cerr != nil {
		return hostcall.QuarantineDeleted{}, cerr
	}
	if cerr := checkSHA256(args.SHA256); cerr != nil {
		return hostcall.QuarantineDeleted{}, cerr
	}
	if args.ETag == "" {
		return hostcall.QuarantineDeleted{}, invalid("the call names no ETag; read the file first")
	}
	err := admin.New(o.api).DeleteQuarantined(ctx, who, args.SHA256, []string{args.ETag})
	if err != nil {
		return hostcall.QuarantineDeleted{}, o.failed(hostcall.CallQuarantineDelete, err)
	}
	return hostcall.QuarantineDeleted{SHA256: args.SHA256}, nil
}

// shaForm reports whether s has the form of a sha256 as mirror names a file: 64 digits 0-9 and a-f.
func shaForm(s string) bool {
	ok := len(s) == 64
	for i := 0; ok && i < len(s); i++ {
		c := s[i]
		ok = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
	}
	return ok
}

// checkSHA256 refuses a name of a file that is not a sha256.
func checkSHA256(s string) *hostcall.Error {
	if !shaForm(s) {
		// The value is not repeated: it may be a token pasted by mistake.
		return invalid("the sha256 is not valid: it has 64 digits 0-9 and a-f, as mirror quarantine list shows")
	}
	return nil
}

// quarantineInfo is f for the local socket. The time is the one of the API; a time that does not parse is zero.
func quarantineInfo(f admin.QuarantinedView) hostcall.QuarantineInfo {
	moved, _ := time.Parse(time.RFC3339Nano, f.MovedAt)
	return hostcall.QuarantineInfo{SHA256: f.SHA256, Cause: f.Cause, ExpectedSHA256: f.ExpectedSHA256, Size: f.Size,
		Type: f.Type, Package: f.Package, Version: f.Version, Report: f.Report, Mirrors: f.Mirrors,
		MirrorsTruncated: f.MirrorsTruncated, MovedAt: moved.UTC(), Present: f.Present, ETag: f.ETag}
}

// runQuarantine runs `mirror quarantine <command>`: the files in quarantine of the running mirror, and their
// deletion (docs/concepts/11-host-operation.md, The command list).
func runQuarantine(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		quarantineUsage(stderr)
		return exitUsage
	}
	switch args[0] {
	case "list":
		return quarantineList(args[1:], stdout, stderr)
	case "delete":
		return quarantineDelete(args[1:], stdout, stderr)
	case "help", "-h", "--help":
		quarantineUsage(stdout)
		return exitOK
	}
	fmt.Fprintf(stderr, "mirror: unknown command \"quarantine %s\"\n\n", echoArg(args[0]))
	quarantineUsage(stderr)
	return exitUsage
}

func quarantineUsage(w io.Writer) {
	fmt.Fprint(w, `Usage: mirror quarantine <command> [--config <path>]

Commands:
  list [--mirror <name>] [--package <name>] [--cause malware|blob-damaged] [--json]
            the files in quarantine, the latest moved first; "here" says whether this node holds a copy
  delete <sha256> [--yes] [--json]
            remove a file from quarantine: its quarantine mark and the copy of this node. The hash record
            stays. Asks first, and needs --yes without a terminal.

Exit code 5: mirror is not running.
`)
}

// quarantineColumns are the columns of `mirror quarantine list`.
var quarantineColumns = []string{"sha256", "cause", "moved", "size", "package", "version", "here"}

func quarantineList(args []string, stdout, stderr io.Writer) int {
	set, file := hostFlags("mirror quarantine list", stderr)
	var a hostcall.QuarantineListArgs
	set.StringVar(&a.Mirror, "mirror", "", "only the files of the mirror with this `name`")
	set.StringVar(&a.Package, "package", "", "only the files of the package with this `name`")
	set.StringVar(&a.Cause, "cause", "", "only the files of this `cause`: malware or blob-damaged")
	asJSON := set.Bool("json", false, "print one JSON object per file")
	if code := tokenParse(set, args); code >= 0 {
		return code
	}
	if set.NArg() > 0 {
		fmt.Fprintln(stderr, "mirror quarantine list: takes no argument; name a package with --package")
		return exitUsage
	}
	return tokenCall(*file, stderr, func(ctx context.Context, c *hostcall.Client) int {
		enc := json.NewEncoder(stdout)
		tw := tabwriter.NewWriter(stdout, 0, 0, 2, ' ', 0)
		if !*asJSON {
			fmt.Fprintln(tw, strings.Join(quarantineColumns, "\t"))
		}
		exit, err := c.Call(ctx, hostcall.CallQuarantineList, a, false, func(raw json.RawMessage) error {
			var f hostcall.QuarantineInfo
			if err := hostcall.Strict(raw, &f); err != nil {
				return fmt.Errorf("mirror sent a file that is not valid: %w", err)
			}
			if *asJSON {
				return enc.Encode(f)
			}
			_, err := fmt.Fprintln(tw, strings.Join(quarantineRow(f), "\t"))
			return err
		})
		return endList(tw, stderr, exit, err)
	})
}

// quarantineRow is the line of f, each value made safe for a terminal and none empty.
func quarantineRow(f hostcall.QuarantineInfo) []string {
	size, here := "-", "no"
	if f.Size != nil {
		size = byteText(*f.Size)
	}
	if f.Present {
		here = "yes"
	}
	row := []string{f.SHA256, f.Cause, f.MovedAt.UTC().Format(minuteForm), size, f.Package, f.Version, here}
	for i, v := range row {
		if v = printable(v); v == "" {
			v = "-"
		}
		row[i] = v
	}
	return row
}

// quarantineDelete removes a file from quarantine. It reads the file first: the question names what the file is,
// and the delete carries the ETag of that read, so a file that changed in between stays.
func quarantineDelete(args []string, stdout, stderr io.Writer) int {
	set, path := hostFlags("mirror quarantine delete", stderr)
	yes := set.Bool("yes", false, "delete the file without the question")
	asJSON := set.Bool("json", false, "print one JSON object")
	sum, code := shaArg(set, args)
	if code >= 0 {
		return code
	}
	return tokenCall(*path, stderr, func(ctx context.Context, c *hostcall.Client) int {
		args := hostcall.QuarantineFileArgs{SHA256: sum}
		f, code := callOne[hostcall.QuarantineInfo](ctx, c, hostcall.CallQuarantineGet, args, false, stderr)
		if code != exitOK {
			return code
		}
		if !*yes && !confirmDelete(f, stderr) {
			return exitFail
		}
		args.ETag = f.ETag
		got, code := callOne[hostcall.QuarantineDeleted](ctx, c, hostcall.CallQuarantineDelete, args, true, stderr)
		if code != exitOK {
			return code
		}
		if *asJSON {
			if err := json.NewEncoder(stdout).Encode(got); err != nil {
				return exitFail
			}
			return exitOK
		}
		fmt.Fprintf(stdout, "deleted %s\n", printable(got.SHA256))
		return exitOK
	})
}

// shaArg parses the flags of a command that takes one sha256, and returns it, and the exit code when the command
// ends here or -1. A sha256 has the form of the secret part of a token, so the check for tokens skips an argument of
// exactly that form; no message repeats it before mirror found the file.
func shaArg(set *flag.FlagSet, args []string) (string, int) {
	var sums, rest []string
	for _, a := range args {
		if shaForm(a) {
			sums = append(sums, a)
		} else {
			rest = append(rest, a)
		}
	}
	other, code := parseMixed(set, rest)
	if code >= 0 {
		return "", code
	}
	if len(sums) != 1 || len(other) != 0 {
		fmt.Fprintf(set.Output(), "%s: give one sha256 of 64 digits 0-9 and a-f, as mirror quarantine list shows\n",
			set.Name())
		return "", exitUsage
	}
	return sums[0], -1
}

// confirmDelete asks the operator on the terminal and reports whether the answer is y. Without a terminal it
// refuses and names --yes. The file exists, so its sha256 is no secret and the question may name it.
func confirmDelete(f hostcall.QuarantineInfo, stderr io.Writer) bool {
	in, terminal := answerIn()
	if !terminal {
		fmt.Fprintln(stderr, "mirror quarantine delete: no terminal to ask; pass --yes to delete the file without "+
			"the question")
		return false
	}
	what := f.Cause
	if f.Package != "" {
		what += ", " + printable(f.Package) + " " + printable(f.Version)
	}
	fmt.Fprintf(stderr, "Delete %s (%s) from quarantine? Its quarantine mark and the copy of this node are "+
		"removed. [y/N] ", printable(f.SHA256), printable(what))
	line, _ := bufio.NewReaderSize(io.LimitReader(in, 64), 64).ReadString('\n')
	if strings.EqualFold(strings.TrimSpace(line), "y") {
		return true
	}
	fmt.Fprintln(stderr, "mirror quarantine delete: canceled; nothing changed. Pass --yes to delete it without "+
		"the question.")
	return false
}
