#!/bin/sh
# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Installs mirror on Linux and macOS (docs/decisions/0080-install-scripts-check-a-signed-sha256sums.md):
#
#   curl -fsSL https://github.com/tobias-nawa/mirror/releases/latest/download/install.sh | sh
#   sh install.sh [--version vX.Y.Z] [--user] [--yes]
#
# It downloads SHA256SUMS, its signature, and the binary of one release into a new private temporary folder, checks
# the signature with ssh-keygen against the release key below and the hash of the binary, and stops on any mismatch
# before it runs anything. Then it runs `mirror install` as a dry run and, after the person agrees, with --apply;
# mirror install places the binary and sets up the service. The script writes nothing outside the temporary folder
# and removes it on exit.
#
# Everything runs in functions, and only the last line calls main: a download that stops halfway leaves a script
# that defines functions and runs nothing.
set -eu

# The allowed_signers line of the release key (ssh-keygen(1), ALLOWED SIGNERS). The release process (#46) sets it; a
# script that still holds the placeholder refuses to run.
release_signer='mirror-release namespaces="mirror-release" PLACEHOLDER-no-release-key-yet'
releases='https://github.com/tobias-nawa/mirror/releases'
# Downloads and their redirects use HTTPS only.
proto='=https'
nl='
'

die() {
    printf 'mirror install script: %s\n' "$1" >&2
    exit 1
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
        ! printf '%s\n' "$version" | grep -Eq '^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?$'; then
        die "--version \"$(clean "$version")\" is not a release such as v0.3.0"
    fi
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

# fetch downloads $1 to $2. -q comes first, so no .curlrc of the person changes the download.
fetch() {
    curl -q -fsSL --proto "$proto" --proto-redir "$proto" --tlsv1.2 --retry 2 -o "$2" "$1" ||
        die "cannot download $1. Nothing was installed."
}

# verify_sums downloads SHA256SUMS and its signature, checks the signature, and sets asset, release, and expected
# from the one line for this system.
verify_sums() {
    if [ "$version" = latest ]; then
        base="$releases/latest/download"
    else
        base="$releases/download/$version"
    fi
    fetch "$base/SHA256SUMS" "$tmp/SHA256SUMS"
    fetch "$base/SHA256SUMS.sig" "$tmp/SHA256SUMS.sig"
    printf '%s\n' "$release_signer" >"$tmp/allowed_signers"
    if ! ssh-keygen -Y verify -f "$tmp/allowed_signers" -I mirror-release -n mirror-release \
        -s "$tmp/SHA256SUMS.sig" <"$tmp/SHA256SUMS" >/dev/null 2>&1; then
        die "the signature of SHA256SUMS does not match the release key; this download is not a release of mirror. Nothing was installed."
    fi
    # The signed list names the version, so an older signed SHA256SUMS cannot pass for the requested release.
    # Exactly one line names the binary for this system, in the form mirror_<version>_<os>_<arch>.
    lines=$(awk -v os="$goos" -v arch="$goarch" '
        $2 ~ ("^mirror_v[0-9][0-9A-Za-z.-]*_" os "_" arch "$") { print }' "$tmp/SHA256SUMS")
    case $lines in
    "") die "the signed SHA256SUMS lists no binary for $goos $goarch. Nothing was installed." ;;
    *"$nl"*) die "the signed SHA256SUMS lists more than one binary for $goos $goarch. Nothing was installed." ;;
    esac
    expected=$(printf '%s\n' "$lines" | awk 'NF == 2 && length($1) == 64 && $1 ~ /^[0-9a-fA-F]+$/ { print tolower($1) }')
    asset=$(printf '%s\n' "$lines" | awk '{ print $2 }')
    release=${asset#mirror_}
    release=${release%_"$goos"_"$goarch"}
    [ -n "$expected" ] || die "the line for $asset in SHA256SUMS has no SHA-256 hash. Nothing was installed."
    if [ "$version" != latest ] && [ "$release" != "$version" ]; then
        die "the signed SHA256SUMS is for $(clean "$release"), not $version. Nothing was installed."
    fi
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
    case $release_signer in
    *PLACEHOLDER*) die "this script holds no release key yet, so it cannot check a release. Nothing was written." ;;
    esac
    pick_system
    check_tools

    tmp=$(mktemp -d "${TMPDIR:-/tmp}/mirror-install.XXXXXXXX")
    trap 'rm -rf "$tmp"' EXIT
    trap 'exit 1' HUP INT TERM
    chmod 700 "$tmp"

    verify_sums
    fetch "$releases/download/$release/$asset" "$tmp/mirror"
    actual=$(sha256 "$tmp/mirror")
    if [ "$actual" != "$expected" ]; then
        die "the SHA-256 of $asset is $actual, but the signed SHA256SUMS says $expected. Nothing was installed."
    fi
    chmod 700 "$tmp/mirror"
    printf 'mirror install script: %s matches the signed SHA256SUMS of %s.\n\n' "$asset" "$(clean "$release")" >&2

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
