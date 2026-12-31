# Source this (bash / Git Bash / WSL):   source scripts/env.sh
#
# Exports SFOS_ENDPOINT, SFOS_API_KEY and SFOS_INSECURE from firewall_details.txt
# in the repository root (gitignored). Expected lines in that file:
#   firewall_ip: 172.16.16.16
#   port: 4444
#   API key: <key>
# The key is never printed in full.

_sfos_root="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")/.." && pwd)"
_sfos_details="$_sfos_root/firewall_details.txt"

if [ ! -f "$_sfos_details" ]; then
    echo "scripts/env.sh: $_sfos_details not found" >&2
else
    _sfos_get() {
        grep -m1 -iE "^[[:space:]]*$1[[:space:]]*:" "$_sfos_details" | sed -E 's/^[^:]*:[[:space:]]*//' | tr -d '\r' | sed -E 's/[[:space:]]+$//'
    }
    export SFOS_ENDPOINT="https://$(_sfos_get 'firewall_ip'):$(_sfos_get 'port')"
    export SFOS_API_KEY="$(_sfos_get 'api[ _-]?key')"
    export SFOS_INSECURE=true # factory self-signed certificate
    [ -z "$SFOS_QUIET" ] && echo "SFOS_ENDPOINT=$SFOS_ENDPOINT  SFOS_API_KEY=${SFOS_API_KEY:0:6}... (hidden)"
    unset -f _sfos_get
fi
unset _sfos_root _sfos_details
