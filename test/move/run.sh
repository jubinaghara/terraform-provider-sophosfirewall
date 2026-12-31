#!/usr/bin/env bash
# Live check of rule positioning: creates three disabled drop rules TF-Move-A/B/C
# at the bottom, moves B to the top and back to the bottom, creates TF-Move-T
# at the top, and asserts the firewall's rule order after every step. Then
# destroys everything. Regression test for the SFOS move endpoint accepting
# only before/after (the provider translates top/bottom).
#
#   test/move/run.sh
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
SFOS_QUIET=1 source "$root/scripts/env.sh"
export TF_CLI_CONFIG_FILE="$("$root/scripts/dev-build.sh" --print)" || exit 1
cd "$here"
fail=0

order() { "$root/scripts/sfos.sh" names firewall/rules/ipv4 | grep '^TF-Move' | tr '\n' ' ' | sed 's/ $//'; }
first() { "$root/scripts/sfos.sh" names firewall/rules/ipv4 | head -1; }
last() { "$root/scripts/sfos.sh" names firewall/rules/ipv4 | tail -1; }
expect() { # description actual expected
    if [ "$2" = "$3" ]; then echo "ok    $1: $2"; else echo "FAIL  $1: got '$2', want '$3'"; fail=1; fi
}
apply() { terraform apply -auto-approve -no-color "$@" >"$here/last.log" 2>&1 || { echo "apply failed:"; grep -A8 '^Error' "$here/last.log"; fail=1; }; }

apply
expect "create at bottom" "$(order)" "TF-Move-A TF-Move-B TF-Move-C"
expect "C is last rule" "$(last)" "TF-Move-C"
apply -var b_position=top
expect "B moved to top" "$(first)" "TF-Move-B"
apply -var b_position=bottom
expect "B moved to bottom" "$(last)" "TF-Move-B"
apply -var b_position=bottom -var with_top=true
expect "T created at top" "$(first)" "TF-Move-T"
terraform plan -detailed-exitcode -no-color -var b_position=bottom -var with_top=true >/dev/null 2>&1
expect "re-plan exit code" "$?" "0"
terraform destroy -auto-approve -no-color -var with_top=true >"$here/last.log" 2>&1
expect "destroy" "$(order)" ""
rm -f "$here/last.log"
[ $fail -eq 0 ] && echo PASS || echo FAILED
exit $fail
