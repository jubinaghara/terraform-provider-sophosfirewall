#!/usr/bin/env bash
# Small client for the SFOS Firewall Configuration REST API, for probing the
# real JSON shapes before writing or fixing a resource.
#
#   scripts/sfos.sh get    web/policies/Default%20Policy   # one object (pretty JSON)
#   scripts/sfos.sh get    web/policies                    # first page of a collection
#   scripts/sfos.sh names  firewall/rules/ipv4             # every name, in order (all pages)
#   scripts/sfos.sh keys   web/policies                    # field names/types of the first item
#   scripts/sfos.sh post   web/url-groups '{"name":"TF-Probe","urls":["a.example"]}'
#   scripts/sfos.sh patch  web/url-groups/TF-Probe '{"description":"x"}'
#   scripts/sfos.sh delete web/url-groups/TF-Probe
#   scripts/sfos.sh sweep  [prefix...]                     # leftover test objects (default TF-Live TFLive TF-Probe TF-Move)
#
# Paths are relative to /api/firewall-config/v1 and must be URL-encoded
# (space = %20). Credentials come from scripts/env.sh. Name probe objects
# TF-Probe-* and delete them afterwards.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
SFOS_QUIET=1 source "$here/env.sh"
base="$SFOS_ENDPOINT/api/firewall-config/v1"
auth="Authorization: Bearer $SFOS_API_KEY"

pretty() { python -I -c 'import json,sys; t=sys.stdin.read(); print(json.dumps(json.loads(t),indent=2) if t.strip() else "")' 2>/dev/null || cat; }
req() { # method path [body]
    local m=$1 p=$2 b=${3:-}
    local ct='application/json'; [ "$m" = PATCH ] && ct='application/merge-patch+json'
    if [ -n "$b" ]; then
        curl -sk -m 60 -X "$m" "$base/$p" -H "$auth" -H "Content-Type: $ct" -d "$b" -w '\n# HTTP %{http_code}\n'
    else
        curl -sk -m 60 -X "$m" "$base/$p" -H "$auth" -w '\n# HTTP %{http_code}\n'
    fi
}

# Collections the provider manages (keep in sync with internal/provider/registry.go).
collections=(
    network/addresses/ipv4 network/addresses/ipv6 network/addresses/mac network/addresses/fqdn
    network/address-groups/country network/address-groups/ipv4 network/address-groups/ipv6 network/address-groups/fqdn
    network/services network/service-groups network/zones network/interfaces/network-interfaces
    network/dhcp/server/servers/ipv4 network/dns/host-entries
    routing/static-unicast-routes/ipv4 routing/gateways/custom/ipv4 sd-wan/routes/ipv4
    firewall/rules/ipv4 nat/rules/ipv4 administration/schedules authentication/user-groups
    web/url-groups web/policies web/exceptions traffic-shaping/policies
    intrusion-prevention/policies application/policies
)

cmd=${1:-}; shift || true
case "$cmd" in
    get) req GET "$1" | pretty ;;
    post) req POST "$1" "$2" ;;
    patch) req PATCH "$1" "$2" ;;
    delete) req DELETE "$1" ;;
    names)
        p=1
        while :; do
            out=$(curl -sk -m 60 "$base/$1?page=$p&pageSize=100" -H "$auth")
            res=$(printf '%s' "$out" | python -I -c '
import json,sys
d=json.load(sys.stdin); it=d.get("items",[])
for i in it: print(i.get("name"))
print("#COUNT %d %d" % (len(it), (d.get("pages") or {}).get("size",0)))')
            printf '%s\n' "$res" | grep -v '^#COUNT'
            read -r _ count size <<<"$(printf '%s\n' "$res" | grep '^#COUNT')"
            if [ "$count" -eq 0 ] || [ "$count" -lt "$size" ]; then break; fi
            p=$((p + 1)); [ $p -gt 200 ] && break
        done ;;
    keys)
        curl -sk -m 60 "$base/$1" -H "$auth" | python -I -c '
import json,sys
d=json.load(sys.stdin); it=d.get("items",[d])
def walk(o,pre=""):
    if isinstance(o,dict):
        for k,v in o.items(): walk(v, pre+"."+k if pre else k)
    elif isinstance(o,list):
        print(f"{pre}[]  ({len(o)} items)");
        if o: walk(o[0], pre+"[]")
    else: print(f"{pre} = {json.dumps(o)[:60]}")
walk(it[0] if it else {})' ;;
    sweep)
        prefixes=("$@"); [ ${#prefixes[@]} -eq 0 ] && prefixes=(TF-Live TFLive TF-Probe TF-Move)
        left=0
        for c in "${collections[@]}"; do
            [ "$c" = network/interfaces/network-interfaces ] && continue # adopted ports and VLANs share names
            found=$("$0" names "$c" | grep -E "^($(IFS='|'; echo "${prefixes[*]}"))" || true)
            if [ -n "$found" ]; then echo "$c: $(echo "$found" | tr '\n' ' ')"; left=1; fi
        done
        found=$("$0" names network/interfaces/network-interfaces | grep -E "^($(IFS='|'; echo "${prefixes[*]}"))" || true)
        [ -n "$found" ] && { echo "interfaces: $(echo "$found" | tr '\n' ' ')"; left=1; }
        [ $left -eq 0 ] && echo "clean: no objects named ${prefixes[*]}*" ;;
    *) sed -n '2,15p' "$0"; exit 1 ;;
esac
