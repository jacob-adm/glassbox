#!/bin/sh
# Prove the `metadata` finding on a real cloud server: found while the provider's address answers,
# and gone once a firewall rule blocks it. Changes the firewall for a few seconds and needs sudo.
#
#   ci/cloud.sh PATH-TO-LINUX-GLASSBOX
#
# Where the address does not answer, nothing is proved: it says so and passes.
set -eu
[ $# -eq 1 ] || { sed -n '2,7p' "$0"; exit 2; }
at=169.254.169.254
answers() { [ "$(curl -s -m 3 -o /dev/null -w '%{http_code}' "http://$at/")" != 000 ]; }
found() {
    out=$("$1" workload 2>&1) || true
    printf '%s' "$out" | grep -qE '^(PASS|FAIL): ' || { printf 'WRONG no result from glassbox:\n%s\n' "$out"; exit 1; }
    printf '%s' "$out" | grep -F "hands out this machine's credentials answers ($at)"
}

if ! answers; then
    echo "::warning::NOT TESTED: $at does not answer on this machine, so the metadata finding was not proved"
    exit 0
fi
found "$1" || { echo "WRONG $at answers and was not found"; "$1" workload || true; exit 1; }
echo "ok    the cloud's credentials address is found"
trap 'sudo iptables -D OUTPUT -d $at -j REJECT' EXIT
sudo iptables -I OUTPUT -d "$at" -j REJECT
if answers; then echo "WRONG the firewall rule did not block $at"; exit 1; fi
if found "$1"; then echo "WRONG $at is blocked and was still found"; exit 1; fi
echo "ok    it is not found once it is blocked"
