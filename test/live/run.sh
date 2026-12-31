#!/usr/bin/env bash
# Full live cycle against a real firewall with the provider built from this
# checkout: create -> data source checks -> re-plan (no changes) -> in-place
# update (v2) -> checks -> re-plan -> destroy -> leftover sweep -> Port3 reset.
#
#   test/live/run.sh                  # everything, static routes excluded
#   test/live/run.sh --static-routes  # include the blackhole static route
#   test/live/run.sh --keep           # stop before destroy (inspect on the firewall)
#   test/live/run.sh --destroy        # only destroy (after --keep or a failed run)
#
# Logs go to test/live/logs/ (gitignored). Exit code is non-zero on the
# first failing step; the objects created so far are then left in place, so
# rerun or use --destroy. Credentials come from scripts/env.sh.
set -uo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
root="$(cd "$here/../.." && pwd)"
logs="$here/logs"
mkdir -p "$logs"

routes=false keep=false only_destroy=false
for a in "$@"; do
    case "$a" in
        --static-routes) routes=true ;;
        --keep) keep=true ;;
        --destroy) only_destroy=true ;;
        *) sed -n '2,13p' "$0"; exit 2 ;;
    esac
done

SFOS_QUIET=1 source "$root/scripts/env.sh"
export TF_CLI_CONFIG_FILE="$("$root/scripts/dev-build.sh" --print)" || { echo "build failed"; exit 1; }
export TF_IN_AUTOMATION=1
cd "$here"
base=(-no-color -var "static_routes=$routes")
n=0

step() { # name expected-exit command...
    local name=$1 want=$2; shift 2
    n=$((n + 1))
    local log="$logs/$(printf '%02d' $n)-$name.log"
    local start=$SECONDS
    "$@" >"$log" 2>&1
    local rc=$?
    printf '%-12s exit %-3s %4ss  %s\n' "$name" "$rc" "$((SECONDS - start))" \
        "$(grep -hoE 'Apply complete! Resources: .*|Destroy complete! Resources: .*|No changes\.' "$log" | head -1)"
    if [ "$rc" != "$want" ]; then
        grep -E '^(Error|  # |  [~+-] )' -A6 "$log" | head -40
        echo "FAILED: see $log"
        exit 1
    fi
}

checks() { # all data_source_checks must be true
    local out total bad
    out=$(terraform output -no-color -json data_source_checks)
    total=$(printf '%s' "$out" | python -I -c 'import json,sys; print(len(json.load(sys.stdin)))')
    bad=$(printf '%s' "$out" | python -I -c 'import json,sys; print(" ".join(k for k,v in json.load(sys.stdin).items() if v is not True))')
    echo "checks       $((total - $(wc -w <<<"$bad")))/$total true ${bad:+ FALSE: $bad}"
    [ -z "$bad" ] || exit 1
}

reset_port3() {
    curl -sk -m 60 -X PATCH "$SFOS_ENDPOINT/api/firewall-config/v1/network/interfaces/network-interfaces/Port3" \
        -H "Authorization: Bearer $SFOS_API_KEY" -H 'Content-Type: application/merge-patch+json' \
        -d '{"zone":null,"ipv4":{"assignmentType":"static","ipv4Address":"","cidr":0},"mtu":1500,"mss":1460}' \
        -o /dev/null -w 'port3 reset  HTTP %{http_code}\n'
}

if ! $only_destroy; then
    step create 0 terraform apply -auto-approve "${base[@]}"
    checks
    step replan 0 terraform plan -detailed-exitcode "${base[@]}"
    step update 0 terraform apply -auto-approve "${base[@]}" -var v2=true
    checks
    step replan-v2 0 terraform plan -detailed-exitcode "${base[@]}" -var v2=true
    if $keep; then echo "kept: run test/live/run.sh --destroy when done"; exit 0; fi
fi
step destroy 0 terraform destroy -auto-approve "${base[@]}" -var v2=true
echo "state        $(terraform state list | wc -l | tr -d ' ') resources left"
reset_port3
"$root/scripts/sfos.sh" sweep TF-Live TFLive
