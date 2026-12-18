#!/bin/bash
# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Makes the labels of a repository equal to .github/labels.tsv (name, color, description): creates and updates the
# labels in the file and deletes every label that is not in it. Used by .github/workflows/labels.yml.
#
# Usage: scripts/sync-labels.sh OWNER/REPO [--apply]    (without --apply it only prints what it would do)
set -euo pipefail

usage() {
    echo "usage: $0 OWNER/REPO [--apply]" >&2
    exit 2
}

[[ $# -ge 1 && $# -le 2 && $1 == */* ]] || usage
repo=$1
apply=0
if [[ $# -eq 2 ]]; then
    [[ $2 == --apply ]] || usage
    apply=1
fi

# Runs the command with --apply, prints it otherwise.
run() {
    if ((apply)); then
        "$@" >/dev/null
    else
        printf '%q ' "$@"
        printf '\n'
    fi
}

wanted=()
while IFS=$'\t' read -r name color description; do
    [[ -z $name || $name == \#* ]] && continue
    wanted+=("$name")
    run gh label create "$name" --repo "$repo" --color "$color" --description "$description" --force
done <"$(dirname "$0")/../.github/labels.tsv"

# An empty file would delete every label; treat it as a mistake.
((${#wanted[@]} > 0)) || { echo "no labels in .github/labels.tsv" >&2; exit 1; }

while IFS= read -r existing; do
    [[ -z $existing ]] && continue
    keep=0
    for name in "${wanted[@]}"; do
        [[ $name == "$existing" ]] && keep=1 && break
    done
    ((keep)) || run gh label delete "$existing" --repo "$repo" --yes
done < <(gh label list --repo "$repo" --limit 1000 --json name --jq '.[].name')
