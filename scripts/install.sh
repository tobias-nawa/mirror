#!/bin/sh
# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Linux and macOS (docs/concepts/15-updates.md, docs/decisions/0083-one-signed-manifest-and-an-online-timestamp.md):
#
#   curl -fsSL https://github.com/tobias-nawa/mirror/releases/latest/download/install.sh | sh
#   sh install.sh [--version vX.Y.Z] [--user] [--yes]
#
# It checks the signed release manifest and takes the size and SHA-256 of the binary from it; without --version it
# also checks the release timestamp and asks when that cannot confirm the newest release. Any other failed check stops
# it before it runs anything. Then it runs `mirror install` as a dry run, asks, and runs it with --apply. It writes
# only into a private temporary folder, which it removes. Only the last line calls main, so a download that stops
# halfway runs nothing.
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

say() { printf 'mirror install script: %s\n' "$1" >&2; }
die() {
    say "$1"
    exit 1
}
# clean removes control characters, so text from the system cannot steer the terminal.
clean() { printf '%s' "$1" | tr -cd '[:print:]'; }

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
        --user) user=--user && shift ;;
        --yes) yes=1 && shift ;;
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
    # get reads the final URL through -w %{stderr}, which curl has since 7.63.0 (curl(1), --write-out).
    v=$(curl --version 2>/dev/null | awk 'NR == 1 { print $2 }')
    major=${v%%.*} minor=${v#*.} && minor=${minor%%.*}
    if ! printf '%s\n' "$v" | grep -Eq '^[0-9]+\.[0-9]+' || [ "$major" -lt 7 ] || { [ "$major" = 7 ] && [ "$minor" -lt 63 ]; }; then
        die "curl $(clean "$v") is older than 7.63.0, which this script needs; update curl and run this again. Nothing was written."
    fi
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

# get downloads $1 to $2, or prints why it cannot: more than $3 bytes, a failed download, or a redirect to a host
# other than the release host and release-assets.githubusercontent.com, where GitHub serves release assets
# (docs/concepts/15-updates.md, The daily check). head stops the copy one byte past the limit, also with curl before
# 8.4.0, whose --max-filesize does nothing when the server sends no size. -q comes first, so no .curlrc of the person
# changes the download.
get() {
    rm -f "$tmp/curl.failed"
    { curl -q -fsL --proto "$proto" --proto-redir "$proto" --tlsv1.2 --retry 2 --max-filesize "$3" \
        -w '%{stderr}%{url_effective}' -o - "$1" 2>"$tmp/curl.url" || : >"$tmp/curl.failed"; } |
        head -c "$(($3 + 1))" >"$2"
    if [ "$(bytes "$2")" -gt "$3" ]; then
        echo "$1 has more than $3 bytes"
        return 1
    fi
    if [ -e "$tmp/curl.failed" ]; then
        echo "cannot download $1, or it has more than $3 bytes"
        return 1
    fi
    home=${releases#*://}
    home=${home%%/*}
    host=$(cat "$tmp/curl.url")
    host=${host#*://}
    host=${host%%/*}
    [ "$host" = "$home" ] || [ "$host" = release-assets.githubusercontent.com ] ||
        { echo "the download of $1 ended on the host $(clean "$host"), not on the release host" && return 1; }
}

fetch() {
    why=$(get "$@") || die "$why. Nothing was installed."
}

# bytes prints the size of a file.
bytes() { n=$(wc -c <"$1") && echo $((n + 0)); }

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

# sig_form prints why the SSH signature $1 for the namespace $2 breaks the form that mirror reads, and fails
# (docs/concepts/15-updates.md, The signature): the armor with its exact begin and end lines, base64 lines of at most
# 76 characters and nothing else, strict base64; then the blob (PROTOCOL.sshsig) with every length inside its field,
# version 1, an empty reserved field, the hash sha512, an Ed25519 key or an Ed25519 security key (PROTOCOL.u2f), and
# no byte left over. A security key signature needs the flag "user present" (0x01). ssh-keygen accepts more, such as
# spaces in the armor and a reserved field with bytes, so this check comes first.
sig_form() {
    [ "$(bytes "$1")" -le 4096 ] || { echo "it has more than 4096 bytes" && return 1; }
    [ "$(LC_ALL=C tr -d '\n -~' <"$1" | wc -c)" -eq 0 ] || { echo "it holds a byte that is not printable ASCII" && return 1; }
    LC_ALL=C awk -v ns="$2" '
    function bad(m) { print m; failed = 1; exit 1 }
    function u32(p) { return ((b[p] * 256 + b[p + 1]) * 256 + b[p + 2]) * 256 + b[p + 3] }
    function str(p, e) {
        if (p + 4 > e || p + 4 + u32(p) > e) bad("a field of the signature is longer than its place")
        at = p + 4; len = u32(p)
        return at + len
    }
    function text(p, n,   i, t) {
        for (i = 0; i < n; i++) {
            if (b[p + i] < 32 || b[p + i] > 126) return "\n"
            t = t sprintf("%c", b[p + i])
        }
        return t
    }
    BEGIN {
        s = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        for (i = 0; i < 64; i++) v[substr(s, i + 1, 1)] = i
    }
    NR == 1 { if ($0 != "-----BEGIN SSH SIGNATURE-----") bad("the begin line is missing"); next }
    ended { bad("a line follows the end line") }
    $0 == "-----END SSH SIGNATURE-----" { ended = 1; next }
    $0 == "" || length($0) > 76 || /[^A-Za-z0-9+\/=]/ { bad("a line is empty, longer than 76, or not base64") }
    { body = body $0 }
    END {
        if (failed) exit 1
        if (!ended || body == "") bad("the end line or the base64 lines are missing")
        m = length(body); pad = 0
        if (substr(body, m) == "=") pad = 1
        if (substr(body, m - 1) == "==") pad = 2
        if (m % 4 != 0 || index(substr(body, 1, m - pad), "=") > 0) bad("the base64 is not strict")
        for (i = 1; i <= m - pad; i++) {
            acc = acc * 64 + v[substr(body, i, 1)]; bits += 6
            if (bits >= 8) { bits -= 8; b[n++] = int(acc / 2 ^ bits); acc = acc % 2 ^ bits }
        }
        if (acc != 0) bad("the base64 is not strict")
        if (n < 10 || text(0, 6) != "SSHSIG" || u32(6) != 1) bad("the blob does not start with SSHSIG version 1")
        p = str(10, n); key = at; keyend = p
        p = str(p, n); if (text(at, len) != ns) bad("the namespace is not " ns)
        p = str(p, n); if (len != 0) bad("the reserved field is not empty")
        p = str(p, n); if (text(at, len) != "sha512") bad("the hash is not sha512")
        p = str(p, n); sig = at; sigend = p
        if (p != n) bad("bytes follow the last field")
        q = str(key, keyend); type = text(at, len)
        q = str(q, keyend); if (len != 32) bad("the public key is not 32 bytes")
        sk = type ~ /^sk-ssh-ed25519@openssh\.com$/
        if (sk) q = str(q, keyend)
        else if (type != "ssh-ed25519") bad("the key is not an Ed25519 key")
        if (q != keyend) bad("bytes follow the public key")
        q = str(sig, sigend); if (text(at, len) != type) bad("the signature and its key have different types")
        q = str(q, sigend); if (len != 64) bad("the signature is not 64 bytes")
        if (sk) {
            if (q + 5 > sigend) bad("the flags of the security key are missing")
            if (b[q] % 2 != 1) bad("it was made on a security key without the flag \"user present\"")
            q += 5
        }
        if (q != sigend) bad("bytes follow the signature")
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
    why=$(text_rules "$tmp/release-manifest" 65536) || die "the release manifest breaks its format: $why. Nothing was installed."
    why=$(sig_form "$tmp/release-manifest.sig" mirror-release) ||
        die "the signature of the release manifest breaks its form: $why. Nothing was installed."
    if ! verify "$release_main$nl$release_spare" mirror-release "$tmp/release-manifest.sig" "$tmp/release-manifest"; then
        die "the signature of the release manifest does not match the release keys; this download is not a release of mirror. Nothing was installed."
    fi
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
    ts=$tmp/release-timestamp
    { why=$(get "$base/release-timestamp" "$ts" 4096) && why=$(get "$base/release-timestamp.sig" "$ts.sig" 4096); } ||
        { echo "there is no release timestamp: $why" && return 1; }
    why=$(text_rules "$ts" 4096) || { echo "the release timestamp breaks its format: $why" && return 1; }
    why=$(sig_form "$ts.sig" mirror-release-timestamp) ||
        { echo "the signature of the release timestamp breaks its form: $why" && return 1; }
    verify "$release_timestamp" mirror-release-timestamp "$ts.sig" "$ts" ||
        { echo "the signature of the release timestamp does not match the timestamp key" && return 1; }
    why=$(parse timestamp "$ts" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" "$sequence" "$(sha256 "$tmp/release-manifest")") ||
        { echo "the release timestamp fails a check: $(clean "$why")" && return 1; }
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
    if [ -t 0 ]; then read -r reply || reply=; elif (: </dev/tty) 2>/dev/null; then read -r reply </dev/tty || reply=
    else return 1; fi
    printf '%s' "$reply"
}

# run runs the verified binary. Its questions read from the terminal, also when the script came through a pipe; without
# a terminal it reads nothing, so it never sees the rest of a piped script.
run() {
    if [ -t 0 ]; then "$@"; elif (: </dev/tty) 2>/dev/null; then "$@" </dev/tty; else "$@" </dev/null; fi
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
    # get stops past the size; a shorter file fails the SHA-256.
    fetch "$releases/download/$release/$asset" "$tmp/mirror" "$size"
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
