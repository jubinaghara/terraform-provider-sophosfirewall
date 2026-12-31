#!/usr/bin/env bash
# Publishes the current HEAD as a release of jubinaghara/sophosfirewall.
#
# The public repository (remote "registry") has its own history, so a release
# is one snapshot commit of HEAD's tree on top of registry/main, tagged
# vX.Y.Z. The tag starts the signed GoReleaser workflow; the Terraform
# Registry picks the release up a few minutes later.
#
#   scripts/release.sh 23.3.0 message.txt          # dry run: checks + shows the commit
#   scripts/release.sh 23.3.0 message.txt --push   # also push main + tag, wait, verify
#
# message.txt is the commit message ("v23.3.0: ..." plus body). Before
# running: CHANGELOG.md has the version, Makefile VERSION is bumped,
# `go generate ./...` is committed, `make check` passes, and the work is
# committed. Only push after the user has approved the release.
set -euo pipefail
ver=${1:?version, e.g. 23.3.0}; msg=${2:?commit message file}; push=${3:-}
root="$(cd "$(dirname "$0")/.." && pwd)"; cd "$root"
repo=jubinaghara/terraform-provider-sophosfirewall

[ -z "$(git status --porcelain --untracked-files=no)" ] || { echo "commit your changes first"; exit 1; }
grep -q "^## $ver " CHANGELOG.md || { echo "CHANGELOG.md has no '## $ver' entry"; exit 1; }
grep -q "^VERSION ?= $ver" Makefile || { echo "Makefile VERSION is not $ver"; exit 1; }
git rev-parse -q --verify "refs/tags/v$ver" >/dev/null && { echo "tag v$ver exists"; exit 1; }

# Never publish secrets or local state.
bad=$(git ls-files | grep -iE 'tfstate|firewall_details|openapi|dev\.tfrc' || true)
[ -z "$bad" ] || { echo "sensitive files tracked: $bad"; exit 1; }
if [ -f firewall_details.txt ]; then
    SFOS_QUIET=1 source scripts/env.sh
    if [ -n "${SFOS_API_KEY:-}" ] && git grep -q -F "${SFOS_API_KEY:0:16}" HEAD; then echo "API key found in tree"; exit 1; fi
fi

git fetch -q registry
commit=$(git commit-tree "$(git rev-parse 'HEAD^{tree}')" -p registry/main -F "$msg")
echo "release commit $commit on registry/main ($(git rev-parse --short registry/main))"
git diff --stat registry/main "$commit" | tail -1

if [ "$push" != --push ]; then echo "dry run: add --push to publish"; exit 0; fi
git tag -a "v$ver" "$commit" -m "v$ver"
git push registry "$commit:refs/heads/main"
git push registry "v$ver"
git branch -f registry-main "$commit"

sleep 15
run=$(gh run list --repo "$repo" --workflow Release --limit 1 --json databaseId -q '.[0].databaseId')
echo "waiting for release workflow $run ..."
gh run watch "$run" --repo "$repo" --exit-status --interval 30 >/dev/null && echo "release workflow: success"
echo "assets: $(gh release view "v$ver" --repo "$repo" --json assets -q '.assets | length')"
for i in $(seq 1 20); do
    latest=$(curl -s "https://registry.terraform.io/v1/providers/jubinaghara/sophosfirewall" | python -I -c 'import json,sys; print(json.load(sys.stdin).get("version"))')
    [ "$latest" = "$ver" ] && break
    sleep 30
done
echo "registry latest: $latest"
