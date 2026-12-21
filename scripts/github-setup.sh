#!/bin/bash
# Copyright the mirror contributors.
# SPDX-License-Identifier: MIT
#
# Sets the GitHub repository settings that exist only as API settings: rulesets, merge options, security features,
# and the Actions policy. Everything that can live in files is under .github/. See docs/contribute/github.md.
#
# Usage: scripts/github-setup.sh OWNER/REPO [--apply]
# Without --apply it changes nothing: it reads every setting and prints `ok` or `DIFFERS` (exit code 1 if one
# differs). With --apply it sets them first; that needs `gh auth login` as an admin of the repository. Run it again at
# any time: every call sets a state, none toggles, and the rulesets are found by name and updated.
#
# Only settings that are free for public repositories are used.
#   REQUIRED_APPROVALS  approving reviews a pull request needs (default 0; set 1 once there is a second maintainer,
#                       because nobody can approve their own pull request)
set -euo pipefail

# The summary job of each workflow that runs on pull requests (check.yml, pr-meta.yml). The code scanning result of
# CodeQL is required through its own rule.
REQUIRED_CHECKS=(check-ok pr-meta-ok)
REQUIRED_APPROVALS=${REQUIRED_APPROVALS:-0}
# Role id of "Repository admin" in bypass lists. The REST reference does not list the ids; check the ruleset page by
# hand after the first run (docs/contribute/github.md, "Check by hand").
ADMIN_ROLE_ID=5
API_VERSION=2026-03-10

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
[[ $REQUIRED_APPROVALS =~ ^[0-9]+$ ]] || { echo "REQUIRED_APPROVALS must be a number" >&2; exit 2; }
command -v gh >/dev/null || { echo "gh is required" >&2; exit 1; }
command -v jq >/dev/null || { echo "jq is required" >&2; exit 1; }

differs=0

api() { gh api -H "X-GitHub-Api-Version:$API_VERSION" "$@"; }

report() {
    if [[ $1 == true ]]; then
        echo "ok       $2"
    else
        echo "DIFFERS  $2"
        differs=1
    fi
}

# setting NAME READ_ROUTE FILTER METHOD WRITE_ROUTE [JSON]
# Sends the request with --apply, then reads the setting back. FILTER is a jq expression that is true when the
# setting has the wanted value; the word 204 means that the read route answers "204 No Content" when it is on.
setting() {
    local name=$1 read_route=$2 filter=$3 method=$4 write_route=$5 body=${6:-}
    if ((apply)); then
        if [[ -n $body ]]; then
            api -X "$method" "repos/$repo$write_route" --input - <<<"$body" >/dev/null
        else
            api -X "$method" "repos/$repo$write_route" >/dev/null
        fi
    fi
    # Right after a write GitHub can still answer with the old value, so with --apply the read is tried a few times.
    local state=false tries=1
    ((apply)) && tries=5
    while ((tries-- > 0)); do
        if [[ $filter == 204 ]]; then
            api --silent "repos/$repo$read_route" 2>/dev/null && state=true
        else
            state=$(api "repos/$repo$read_route" 2>/dev/null | jq -r "$filter" 2>/dev/null) || state=false
        fi
        [[ $state == true ]] && break
        ((tries > 0)) && sleep 2
    done
    report "$state" "$name"
}

# ruleset JSON: creates the ruleset, or updates the one with the same name, then compares what GitHub stores with
# the JSON. GitHub adds default fields to a rule, so a rule counts as equal when it contains every wanted field; the
# bypass list and the number of rules must match exactly, so an added bypass shows up as a difference.
ruleset() {
    local body=$1 name id actual=null
    name=$(jq -r .name <<<"$body")
    id=$(api "repos/$repo/rulesets" --paginate --jq ".[] | select(.name == \"$name\") | .id" | head -n 1)
    if ((apply)); then
        if [[ -n $id ]]; then
            api -X PUT "repos/$repo/rulesets/$id" --input - <<<"$body" >/dev/null
        else
            id=$(api -X POST "repos/$repo/rulesets" --input - --jq .id <<<"$body")
        fi
    fi
    [[ -z $id ]] || actual=$(api "repos/$repo/rulesets/$id")
    report "$(jq -n --argjson a "$actual" --argjson w "$body" '
        def actors: map({actor_id, actor_type, bypass_mode}) | sort_by(.actor_id);
        $a != null and $a.enforcement == $w.enforcement and $a.target == $w.target
        and $a.conditions == $w.conditions
        and (($a.bypass_actors // []) | actors) == ($w.bypass_actors | actors)
        and ($a.rules | length) == ($w.rules | length) and ($a.rules | contains($w.rules))')" "ruleset \"$name\""
}

# Rule types: https://docs.github.com/en/rest/repos/rules#create-a-repository-ruleset (request body, "rules")
main_ruleset() {
    local checks owners=false
    checks=$(printf '%s\n' "${REQUIRED_CHECKS[@]}" | jq -R '{context: .}' | jq -s .)
    # .github/CODEOWNERS only asks for a review. With approvals required it also makes the owner's review mandatory;
    # with 0 approvals (one maintainer) the maintainer would block their own pull requests.
    ((REQUIRED_APPROVALS > 0)) && owners=true
    jq -n --argjson checks "$checks" --argjson approvals "$REQUIRED_APPROVALS" --argjson owners "$owners" '{
        name: "main",
        target: "branch",
        enforcement: "active",
        conditions: {ref_name: {include: ["~DEFAULT_BRANCH"], exclude: []}},
        bypass_actors: [],
        rules: [
            {type: "deletion"},
            {type: "non_fast_forward"},
            {type: "required_linear_history"},
            {type: "pull_request", parameters: {
                required_approving_review_count: $approvals,
                dismiss_stale_reviews_on_push: true,
                require_code_owner_review: $owners,
                require_last_push_approval: false,
                required_review_thread_resolution: true,
                allowed_merge_methods: ["squash"]}},
            {type: "required_status_checks", parameters: {
                # Not strict: an up-to-date rule sends every open pull request back into CI after each merge; the push
                # run on main checks the merged combination instead (docs/contribute/github.md)
                strict_required_status_checks_policy: false,
                required_status_checks: $checks}},
            {type: "code_scanning", parameters: {code_scanning_tools: [
                {tool: "CodeQL", alerts_threshold: "errors", security_alerts_threshold: "high_or_higher"}]}}
        ]}'
}

# Release tags, part 1: only an admin creates one.
tags_create_ruleset() {
    jq -n --argjson admin "$ADMIN_ROLE_ID" '{
        name: "release tags: create",
        target: "tag",
        enforcement: "active",
        conditions: {ref_name: {include: ["refs/tags/v*"], exclude: []}},
        bypass_actors: [{actor_type: "RepositoryRole", actor_id: $admin, bypass_mode: "always"}],
        rules: [{type: "creation"}]}'
}

# Release tags, part 2: nobody moves or deletes one, admins included. A release that people verified by its tag must
# not change afterwards.
tags_frozen_ruleset() {
    jq -n '{
        name: "release tags: frozen",
        target: "tag",
        enforcement: "active",
        conditions: {ref_name: {include: ["refs/tags/v*"], exclude: []}},
        bypass_actors: [],
        rules: [{type: "update"}, {type: "deletion"}, {type: "non_fast_forward"}]}'
}

((apply)) || echo "# Read only for $repo: nothing is changed. Add --apply to set what differs."

ruleset "$(main_ruleset)"
ruleset "$(tags_create_ruleset)"
ruleset "$(tags_frozen_ruleset)"

# https://docs.github.com/en/rest/repos/repos#update-a-repository
setting "merge: squash only, pull request title and text become the commit" "" \
    '.allow_squash_merge and (.allow_merge_commit or .allow_rebase_merge | not)
     and .squash_merge_commit_title == "PR_TITLE" and .squash_merge_commit_message == "PR_BODY"' \
    PATCH "" '{"allow_squash_merge": true, "allow_merge_commit": false, "allow_rebase_merge": false,
               "squash_merge_commit_title": "PR_TITLE", "squash_merge_commit_message": "PR_BODY"}'
setting "merge: branch deleted after merge, auto-merge and branch update allowed" "" \
    '.delete_branch_on_merge and .allow_auto_merge and .allow_update_branch' \
    PATCH "" '{"delete_branch_on_merge": true, "allow_auto_merge": true, "allow_update_branch": true}'
setting "features: issues and discussions on, wiki and projects off" "" \
    '.has_issues and .has_discussions and (.has_wiki or .has_projects | not)' \
    PATCH "" '{"has_issues": true, "has_discussions": true, "has_wiki": false, "has_projects": false}'
setting "secret scanning with push protection" "" \
    '.security_and_analysis.secret_scanning.status == "enabled"
     and .security_and_analysis.secret_scanning_push_protection.status == "enabled"' \
    PATCH "" '{"security_and_analysis": {"secret_scanning": {"status": "enabled"},
               "secret_scanning_push_protection": {"status": "enabled"}}}'
# https://docs.github.com/en/rest/repos/repos#enable-vulnerability-alerts
setting "Dependabot alerts" /vulnerability-alerts 204 PUT /vulnerability-alerts
# https://docs.github.com/en/rest/repos/repos#enable-automated-security-fixes
setting "Dependabot security updates" /automated-security-fixes '.enabled and (.paused | not)' \
    PUT /automated-security-fixes
# https://docs.github.com/en/rest/repos/repos#enable-private-vulnerability-reporting-for-a-repository
setting "private vulnerability reporting" /private-vulnerability-reporting .enabled \
    PUT /private-vulnerability-reporting
# https://docs.github.com/en/rest/repos/repos#enable-immutable-releases
setting "immutable releases" /immutable-releases .enabled PUT /immutable-releases
# https://docs.github.com/en/rest/actions/permissions#set-github-actions-permissions-for-a-repository
setting "Actions: only actions pinned to a full commit SHA" /actions/permissions \
    '.enabled and .sha_pinning_required' \
    PUT /actions/permissions '{"enabled": true, "allowed_actions": "all", "sha_pinning_required": true}'
# https://docs.github.com/en/rest/actions/permissions#set-default-workflow-permissions-for-a-repository
setting "Actions: the default token only reads, workflows cannot approve pull requests" \
    /actions/permissions/workflow \
    '.default_workflow_permissions == "read" and (.can_approve_pull_request_reviews | not)' \
    PUT /actions/permissions/workflow \
    '{"default_workflow_permissions": "read", "can_approve_pull_request_reviews": false}'
# https://docs.github.com/en/rest/actions/permissions#set-the-fork-pr-contributor-approval-permissions-for-a-repository
setting "Actions: a maintainer approves workflow runs of every outside contributor" \
    /actions/permissions/fork-pr-contributor-approval '.approval_policy == "all_external_contributors"' \
    PUT /actions/permissions/fork-pr-contributor-approval '{"approval_policy": "all_external_contributors"}'

echo
echo "# Labels (.github/labels.tsv)"
sync_args=("$repo")
((apply)) && sync_args+=(--apply)
"$(dirname "$0")/sync-labels.sh" "${sync_args[@]}"

if ((differs)); then
    echo
    echo "At least one setting differs. Run with --apply as an admin, or see docs/contribute/github.md." >&2
    exit 1
fi
