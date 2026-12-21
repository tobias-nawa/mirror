#!/bin/sh
# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Linux and macOS (docs/concepts/15-updates.md, docs/decisions/0083-one-signed-manifest-and-an-online-timestamp.md):
#
#   curl -fsSL https://github.com/tobias-nawa/mirror/releases/latest/download/install.sh | sh
#   sh install.sh [--version vX.Y.Z] [--user] [--yes]
#
# It downloads the release manifest and its signature into a new private temporary folder, checks the signature with
# ssh-keygen against the release keys below, reads the manifest by every rule of its format, and takes the size and
# SHA-256 of the binary from it. Without --version it also checks the release timestamp, which says that this
# manifest is the newest one; when it cannot, it says so and asks. Any other failed check stops the script before it
# runs anything. Then it runs `mirror install` as a dry run and, after the person agrees, with --apply; mirror install
# places the binary and sets up the service. The script writes nothing outside the temporary folder and removes it on
# exit.
#
# Everything runs in functions, and only the last line calls main: a download that stops halfway leaves a script
# that defines functions and runs nothing.
set -eu

# The allowed_signers lines (ssh-keygen(1), ALLOWED SIGNERS) of the main and the spare release key and of the timestamp
# key. The release process (#46) sets them; a script that still holds a placeholder refuses to run. A release key may be
# on a security key (key type sk-ssh-ed25519, PROTOCOL.u2f); the line then has no touch-required, because the released
# ssh-keygen, up to OpenSSH 10.6p2, refuses that option, and the script checks the flag "user present" itself.
release_main='mirror-release namespaces="mirror-release" PLACEHOLDER-main-release-key'
release_spare='mirror-release namespaces="mirror-release" PLACEHOLDER-spare-release-key'
release_timestamp='mirror-release-timestamp namespaces="mirror-release-timestamp" PLACEHOLDER-timestamp-key'
releases='https://github.com/tobias-nawa/mirror/releases'
# Downloads and their redirects use HTTPS only.
proto='=https'
nl='
'

die() {
    printf 'mirror install script: %s\n' "$1" >&2
    exit 1
}

say() {
    printf 'mirror install script: %s\n' "$1" >&2
}

# clean removes control characters, so text from the system cannot steer the terminal.
clean() {
    printf '%s' "$1" | tr -cd '[:print:]'
}

parse_args() {
    version=latest
    user=
    yes=0
    while [ $# -gt 0 ]; do
        case $1 in
        --version)
            [ $# -ge 2 ] || die "--version needs a value such as v0.3.0"
            version=$2
            shift 2
            ;;
        --user)
            user=--user
            shift
            ;;
        --yes)
            yes=1
            shift
            ;;
        *) die "unknown argument \"$(clean "$1")\"; the arguments are --version vX.Y.Z, --user, and --yes" ;;
        esac
    done
    case $version in
    *"$nl"*) die "--version has a line break" ;;
    esac
    if [ "$version" != latest ] &&
        ! printf '%s\n' "$version" | grep -Eq '^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$'; then
        die "--version \"$(clean "$version")\" is not a release such as v0.3.0 or v0.3.0-rc.1"
    fi
}

# check_keys refuses placeholders and any allowed_signers line other than an Ed25519 key, or an Ed25519 security key
# for a release key, in the namespace of the file it signs.
check_keys() {
    case $release_main$release_spare$release_timestamp in
    *PLACEHOLDER*) die "this script holds no release key yet, so it cannot check a release. Nothing was written." ;;
    esac
    for line in "release $release_main" "release $release_spare" "timestamp $release_timestamp"; do
        printf '%s\n' "$line" | awk '
            { ns = ($1 == "release") ? "mirror-release" : "mirror-release-timestamp"; opt = "namespaces=\"" ns "\"" }
            NF == 5 && $2 == ns && $3 == opt && $5 ~ /^[A-Za-z0-9+\/]+=*$/ &&
                ($4 == "ssh-ed25519" || ($1 == "release" && $4 ~ /^sk-ssh-ed25519@openssh\.com$/)) { ok = 1 }
            END { exit !ok }' ||
            die "a key line of this script is not an Ed25519 key of its namespace. Nothing was written."
    done
}

pick_system() {
    os=$(uname -s)
    arch=$(uname -m)
    case $os in
    Linux) goos=linux ;;
    Darwin) goos=darwin ;;
    *) die "unsupported system \"$(clean "$os")\"; this script installs on Linux and macOS. Nothing was written." ;;
    esac
    # A shell under Rosetta 2 reports x86_64 on Apple silicon; the native binary is the one to install.
    if [ "$goos" = darwin ] && [ "$arch" = x86_64 ] &&
        [ "$(sysctl -n sysctl.proc_translated 2>/dev/null || true)" = 1 ]; then
        arch=arm64
    fi
    case $arch in
    x86_64 | amd64) goarch=amd64 ;;
    aarch64 | arm64) goarch=arm64 ;;
    *) die "unsupported architecture \"$(clean "$arch")\"; releases have amd64 and arm64. Nothing was written." ;;
    esac
}

check_tools() {
    command -v curl >/dev/null 2>&1 || die "curl is missing; install it and run this again. Nothing was written."
    if ! command -v ssh-keygen >/dev/null 2>&1; then
        die "ssh-keygen is missing, which checks the signature of the release; install the OpenSSH client (the package openssh-client or openssh) and run this again. Nothing was written."
    fi
    # OpenSSH before 8.1 has no -Y and fails in its option parser; a current one complains about missing arguments.
    case $(ssh-keygen -Y verify </dev/null 2>&1 || true) in
    *option*) die "ssh-keygen is older than OpenSSH 8.1 and cannot check signatures; update the OpenSSH client and run this again. Nothing was written." ;;
    esac
    if command -v sha256sum >/dev/null 2>&1; then
        sha256() { sha256sum "$1" | awk '{ print tolower($1) }'; }
    elif command -v shasum >/dev/null 2>&1; then
        sha256() { shasum -a 256 "$1" | awk '{ print tolower($1) }'; }
    else
        die "sha256sum or shasum is missing; install one and run this again. Nothing was written."
    fi
}

# get downloads $1 to $2, at most $3 bytes. -q comes first, so no .curlrc of the person changes the download.
get() {
    curl -q -fsSL --proto "$proto" --proto-redir "$proto" --tlsv1.2 --retry 2 --max-filesize "$3" -o "$2" "$1" \
        2>/dev/null
}

fetch() {
    get "$@" || die "cannot download $1, or it has more than $3 bytes. Nothing was installed."
}

# bytes prints the size of a file.
bytes() {
    n=$(wc -c <"$1")
    echo $((n + 0))
}

# text_rules prints why a signed text file breaks the rules of concept 15: at most $2 bytes, printable ASCII, a line
# end after the last line.
text_rules() {
    if [ "$(bytes "$1")" -gt "$2" ]; then
        echo "it has more than $2 bytes"
    elif [ "$(tail -c 1 "$1" | od -An -tx1 | tr -d ' \n')" != 0a ]; then
        echo "it does not end with a line end"
    elif [ "$(LC_ALL=C tr -d '\n -~' <"$1" | wc -c)" -ne 0 ]; then
        echo "it holds a byte that is not printable ASCII"
    else
        return 0
    fi
    return 1
}

# verify checks the SSH signature $3 of the file $4 with the allowed_signers lines in $1 for the namespace $2.
verify() {
    printf '%s\n' "$1" >"$tmp/allowed_signers"
    [ "$(bytes "$3")" -le 4096 ] &&
        ssh-keygen -Y verify -f "$tmp/allowed_signers" -I "$2" -n "$2" -s "$3" <"$4" >/dev/null 2>&1
}

# present fails when the signature $1, which ssh-keygen accepted, comes from a security key without the flag "user
# present" (0x01). It decodes the armor and walks the SSHSIG blob (PROTOCOL.sshsig) to the signature, whose flags
# byte follows the Ed25519 signature for the key type sk-ssh-ed25519 (PROTOCOL.u2f).
present() {
    LC_ALL=C awk '
    BEGIN {
        s = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for (i = 0; i < 64; i++) v[substr(s, i + 1, 1)] = i
    }
    function u32(p) { return ((b[p] * 256 + b[p + 1]) * 256 + b[p + 2]) * 256 + b[p + 3] }
    /^-----/ { next }
    { text = text $0 }
    END {
        for (i = 1; i <= length(text); i++) {
            c = substr(text, i, 1)
            if (c == "=") break
            acc = acc * 64 + v[c]; bits += 6
            if (bits >= 8) { bits -= 8; b[n++] = int(acc / 2 ^ bits); acc = acc % 2 ^ bits }
        }
        p = 10
        for (f = 0; f < 4; f++) p += 4 + u32(p)
        end = p + 4 + u32(p); p += 4
        type = ""
        for (i = 0; i < u32(p); i++) type = type sprintf("%c", b[p + 4 + i])
        if (end != n) exit 1
        if (type !~ /^sk-ssh-ed25519@openssh\.com$/) exit 0
        p += 4 + u32(p); p += 4 + u32(p)
        exit !(p + 5 == end && b[p] % 2 == 1)
    }' "$1"
}

# parse reads a signed file by every rule of its format (docs/concepts/15-updates.md): each line in its order, one
# space between fields, numbers without a leading zero and in range, and nothing else. For the manifest it prints
# its version, channel, sequence, revocations, and the line of the binary for this system; for the timestamp it
# prints nothing and compares it with the manifest. On a break it prints the reason and fails.
parse() {
    LC_ALL=C awk -v kind="$1" -v os="$goos" -v arch="$goarch" -v now="${3-}" -v mseq="${4-}" -v mhash="${5-}" '
    function bad(msg) { print "line " NR ": " msg; failed = 1; exit 1 }
    function upto(s, hi) {
        if (s !~ /^(0|[1-9][0-9]*)$/) return 0
        if (length(s) != length(hi)) return length(s) < length(hi)
        return (s "") <= (hi "")
    }
    function isdate(s,   y, mo, d, dim) {
        if (s !~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]:[0-9][0-9]:[0-9][0-9]Z$/) return 0
        y = substr(s, 1, 4) + 0; mo = substr(s, 6, 2) + 0; d = substr(s, 9, 2) + 0
        if (mo < 1 || mo > 12 || d < 1 || substr(s, 12, 2) + 0 > 23 || substr(s, 15, 2) + 0 > 59 ||
            substr(s, 18, 2) + 0 > 59)
            return 0
        dim = substr("312831303130313130313031", mo * 2 - 1, 2) + 0
        if (mo == 2 && y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)) dim = 29
        return d <= dim
    }
    function secs(s,   y, m, days) {
        y = substr(s, 1, 4) + 400; m = substr(s, 6, 2) + 0
        if (m <= 2) { y--; m += 12 }
        days = 365 * y + int(y / 4) - int(y / 100) + int(y / 400) + int((153 * (m - 3) + 2) / 5) + substr(s, 9, 2)
        return days * 86400 + substr(s, 12, 2) * 3600 + substr(s, 15, 2) * 60 + substr(s, 18, 2)
    }
    function sequence() { if ($2 == "0" || !upto($2, "9223372036854775807")) bad("bad sequence") }
    function want(key, n) { if ($1 != key || NF != n) bad("want the line \"" key "\" with " (n - 1) " value(s)") }
    $0 == "" || /^ / || / $/ || /  / { bad("the line is empty or has a space too many") }
    kind == "manifest" && NR == 1 { want("mirror-release-manifest", 2); if ($2 != "1") bad("format version is not 1") }
    kind == "manifest" && NR == 2 {
        want("version", 2); version = $2
        if (version !~ /^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-rc\.[1-9][0-9]*)?$/) bad("bad version")
        n = split(version, part, /[.-]/)
        for (i = 1; i <= n; i++) if (length(part[i]) > 9 + (i == 1)) bad("a number of the version is too large")
    }
    kind == "manifest" && NR == 3 {
        want("channel", 2)
        if ($2 != (version ~ /-rc\./ ? "candidate" : "stable")) bad("the channel does not fit the version")
        channel = $2
    }
    kind == "manifest" && NR == 4 { want("sequence", 2); sequence(); seq = $2 }
    kind == "manifest" && NR == 5 { want("published", 2); if (!isdate($2)) bad("bad date") }
    kind == "manifest" && NR == 6 { want("schema", 2); if (!upto($2, "2147483647")) bad("bad schema") }
    kind == "manifest" && NR > 6 && $1 == "revoke" {
        want("revoke", 2)
        if (files > 0) bad("a revoke line after the files")
        if ($2 !~ /^SHA256:[A-Za-z0-9+\/]+$/ || length($2) != 50 || index("AEIMQUYcgkosw048", substr($2, 50)) == 0)
            bad("the revoke value is not a key id")
        if (++revokes > 2 || ($2 in revoked)) bad("more than 2 revoke lines, or one key twice")
        revoked[$2] = 1; order[revokes] = $2
        next
    }
    kind == "manifest" && NR > 6 {
        want("file", 4)
        if (++files > 32) bad("more than 32 files")
        if ($2 !~ /^[a-z0-9._-]+$/ || length($2) > 128 || $2 == "." || $2 == ".." || ($2 in seen))
            bad("a bad or repeated file name")
        seen[$2] = 1
        if ($3 == "0" || !upto($3, "268435456")) bad("a file size out of range")
        if ($4 !~ /^[0-9a-f]+$/ || length($4) != 64) bad("a hash that is not a SHA-256 in lowercase hex")
        if ($2 == "mirror_" version "_" os "_" arch) binary = $3 " " $4
    }
    kind == "timestamp" && NR == 1 { want("mirror-release-timestamp", 2); if ($2 != "1") bad("format version is not 1") }
    kind == "timestamp" && NR == 2 { want("sequence", 2); sequence(); seq = $2 }
    kind == "timestamp" && NR == 3 {
        want("manifest", 2); hash = $2
        if (hash !~ /^[0-9a-f]+$/ || length(hash) != 64) bad("bad hash")
    }
    kind == "timestamp" && NR == 4 { want("issued", 2); if (!isdate($2)) bad("bad date"); issued = $2 }
    kind == "timestamp" && NR == 5 {
        want("expires", 2); if (!isdate($2)) bad("bad date"); expires = $2
        if (secs(expires) <= secs(issued) || secs(expires) - secs(issued) > 604800)
            bad("expires must be after issued and at most 7 days later")
    }
    kind == "timestamp" && NR > 5 { bad("an unexpected line") }
    END {
        if (failed) exit 1
        if (kind == "manifest" && (NR < 6 || files == 0)) { print "a line is missing"; exit 1 }
        if (kind == "timestamp" && NR < 5) { print "a line is missing"; exit 1 }
        if (kind == "timestamp" && !((now "") < (expires ""))) { print "it expired on " expires; exit 1 }
        if (kind == "timestamp" && (seq "") != (mseq "")) {
            print "it names the manifest with sequence " seq ", not this one with " mseq; exit 1
        }
        if (kind == "timestamp" && (hash "") != (mhash "")) {
            print "it names another manifest of sequence " seq; exit 1
        }
        if (kind == "manifest") {
            print "version " version; print "channel " channel; print "sequence " seq
            for (i = 1; i <= revokes; i++) print "revoke " order[i]
            if (binary != "") print "binary " binary
        }
    }' "$2"
}

# key_id prints the SHA-256 fingerprint of the key in an allowed_signers line, as ssh-keygen -l prints it.
key_id() {
    printf '%s\n' "$1" | awk '{ print $3, $4 }' >"$tmp/key.pub"
    ssh-keygen -l -E sha256 -f "$tmp/key.pub" | awk '{ print $2 }'
}

# check_revokes allows a revoke line that names a key of this script only as the spare key revoking the main key
# (docs/concepts/15-updates.md, Keys). A line that names another key has no effect.
check_revokes() {
    ids=$(sed -n 's/^revoke //p' "$tmp/parsed")
    [ -n "$ids" ] || return 0
    main_id=$(key_id "$release_main")
    while read -r id; do
        if [ "$id" = "$main_id" ]; then
            verify "$release_spare" mirror-release "$tmp/release-manifest.sig" "$tmp/release-manifest" ||
                die "the release manifest revokes the main key, but the spare key did not sign it. Nothing was installed."
        elif [ "$id" = "$(key_id "$release_spare")" ] || [ "$id" = "$(key_id "$release_timestamp")" ]; then
            die "the release manifest revokes a key that only the spare key may revoke, and only the main key. Nothing was installed."
        fi
    done <<EOF
$ids
EOF
}

# check_manifest downloads and checks the manifest and sets release, size, and expected for the binary.
check_manifest() {
    if [ "$version" = latest ]; then
        base="$releases/latest/download"
    else
        base="$releases/download/$version"
    fi
    fetch "$base/release-manifest" "$tmp/release-manifest" 65536
    fetch "$base/release-manifest.sig" "$tmp/release-manifest.sig" 4096
    if ! why=$(text_rules "$tmp/release-manifest" 65536); then
        die "the release manifest breaks its format: $why. Nothing was installed."
    fi
    if ! verify "$release_main$nl$release_spare" mirror-release "$tmp/release-manifest.sig" "$tmp/release-manifest"; then
        die "the signature of the release manifest does not match the release keys; this download is not a release of mirror. Nothing was installed."
    fi
    present "$tmp/release-manifest.sig" ||
        die "the release manifest was signed on a security key without the flag \"user present\". Nothing was installed."
    parse manifest "$tmp/release-manifest" >"$tmp/parsed" ||
        die "the release manifest breaks its format: $(clean "$(cat "$tmp/parsed")"). Nothing was installed."
    check_revokes
    release=$(sed -n 's/^version //p' "$tmp/parsed")
    sequence=$(sed -n 's/^sequence //p' "$tmp/parsed")
    if [ "$version" != latest ] && [ "$release" != "$version" ]; then
        die "the release manifest is for $release, not $version. Nothing was installed."
    fi
    if [ "$version" = latest ] && [ "$(sed -n 's/^channel //p' "$tmp/parsed")" != stable ]; then
        die "the newest release names the release candidate $release. Nothing was installed."
    fi
    asset="mirror_${release}_${goos}_${goarch}"
    line=$(sed -n 's/^binary //p' "$tmp/parsed")
    [ -n "$line" ] || die "the release manifest of $release lists no binary for $goos $goarch. Nothing was installed."
    size=${line% *}
    expected=${line#* }
}

# freshness prints why the timestamp does not confirm the manifest as the newest one, and fails; or succeeds.
freshness() {
    if ! get "$base/release-timestamp" "$tmp/release-timestamp" 4096 ||
        ! get "$base/release-timestamp.sig" "$tmp/release-timestamp.sig" 4096; then
        echo "there is no release timestamp"
        return 1
    fi
    if ! why=$(text_rules "$tmp/release-timestamp" 4096); then
        echo "the release timestamp breaks its format: $why"
        return 1
    fi
    if ! verify "$release_timestamp" mirror-release-timestamp "$tmp/release-timestamp.sig" "$tmp/release-timestamp"; then
        echo "the signature of the release timestamp does not match the timestamp key"
        return 1
    fi
    if ! why=$(parse timestamp "$tmp/release-timestamp" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$sequence" \
        "$(sha256 "$tmp/release-manifest")"); then
        echo "the release timestamp fails a check: $(clean "$why")"
        return 1
    fi
}

# confirm_newest asks before it installs a release that the timestamp does not confirm as the newest one. --yes does
# not answer this question; a pinned --version skips the check.
confirm_newest() {
    [ "$version" = latest ] || return 0
    why=$(freshness) && return 0
    say "the newest release is unknown: $why. The manifest of $release is signed, but nothing confirms that it is the newest release; whoever serves the download could hold back a newer one."
    printf 'Install %s anyway? [y/N] ' "$release" >&2
    if ! reply=$(answer); then
        die "no terminal to ask; name the version to install with --version $release. Nothing was installed."
    fi
    case $reply in
    y | Y) ;;
    *) die "canceled. Nothing was installed." ;;
    esac
}

# answer reads one line from the person: from the terminal when the script itself came through a pipe.
answer() {
    if [ -t 0 ]; then
        read -r reply || reply=
    elif (: </dev/tty) 2>/dev/null; then
        read -r reply </dev/tty || reply=
    else
        return 1
    fi
    printf '%s' "$reply"
}

# run runs the verified binary. Its questions read from the terminal, also when the script came through a pipe; without
# a terminal it reads nothing, so it never sees the rest of a piped script.
run() {
    if [ -t 0 ]; then
        "$@"
    elif (: </dev/tty) 2>/dev/null; then
        "$@" </dev/tty
    else
        "$@" </dev/null
    fi
}

# dry_run runs mirror install without --apply. Exit code 126 means the system would not run the file.
dry_run() {
    rc=0
    run "$tmp/mirror" install ${user:+"$user"} || rc=$?
    case $rc in
    0) ;;
    126) die "the system does not run programs in $tmp; the folder may be mounted noexec. Run the script again with TMPDIR set to a folder that allows programs. Nothing was installed." ;;
    *) die "mirror install exited with code $rc. Nothing was installed." ;;
    esac
}

main() {
    parse_args "$@"
    check_keys
    pick_system
    check_tools

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/mirror-install.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    chmod 700 "$tmp"

    check_manifest
    confirm_newest
    fetch "$releases/download/$release/$asset" "$tmp/mirror" "$size"
    if [ "$(bytes "$tmp/mirror")" != "$size" ]; then
        die "$asset has $(bytes "$tmp/mirror") bytes, but the release manifest says $size. Nothing was installed."
    fi
    actual=$(sha256 "$tmp/mirror")
    if [ "$actual" != "$expected" ]; then
        die "the SHA-256 of $asset is $actual, but the release manifest says $expected. Nothing was installed."
    fi
    chmod 700 "$tmp/mirror"
    say "$asset matches the release manifest of $release."
    printf '\n' >&2

    dry_run
    if [ "$yes" = 1 ]; then
        set -- --apply --yes
    else
        printf '\nApply these changes? [y/N] ' >&2
        if ! reply=$(answer); then
            die "no terminal to ask; run the script again with --yes to apply the changes. Nothing was installed."
        fi
        case $reply in
        y | Y) set -- --apply ;;
        *) die "canceled. Nothing was installed." ;;
        esac
    fi
    if [ -n "$user" ] || [ "$(id -u)" = 0 ]; then
        run "$tmp/mirror" install ${user:+"$user"} "$@"
    else
        command -v sudo >/dev/null 2>&1 || die "mirror install --apply needs root, and sudo is missing; run the script as root."
        run sudo "$tmp/mirror" install "$@"
    fi
}

main "$@"
