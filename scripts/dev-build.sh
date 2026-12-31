#!/usr/bin/env bash
# Builds the provider into bin/dev/ and writes bin/dev/dev.tfrc, a Terraform
# CLI configuration whose dev_overrides point jubinaghara/sophosfirewall at
# that build (no `terraform init` needed). Both are gitignored.
#
#   scripts/dev-build.sh                       # build only
#   export TF_CLI_CONFIG_FILE="$(scripts/dev-build.sh --print)"   # build + use
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
out="$root/bin/dev"
mkdir -p "$out"
exe=terraform-provider-sophosfirewall
[ "$(go env GOOS)" = windows ] && exe="$exe.exe"
(cd "$root" && go build -o "$out/$exe" .)

dir="$out"
command -v cygpath >/dev/null && dir="$(cygpath -m "$out")" # Git Bash: C:/... form for Terraform
cat >"$out/dev.tfrc" <<EOF
provider_installation {
  dev_overrides {
    "jubinaghara/sophosfirewall" = "$dir"
  }
  direct {}
}
EOF
if [ "${1:-}" = --print ]; then
    echo "$out/dev.tfrc"
else
    echo "built $out/$exe"
    echo "use it: export TF_CLI_CONFIG_FILE=\"$out/dev.tfrc\""
fi
