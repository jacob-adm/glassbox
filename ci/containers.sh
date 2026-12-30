#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Check `glassbox workload` in real containers: a badly isolated server must fail, the same server
# isolated must pass, and ordinary images must pass with their default settings.
#
#   ci/containers.sh PATH-TO-A-LINUX-GLASSBOX [IMAGE...]    # images: alpine python:3-slim nginx
#
# Needs Docker. Everything it starts is named glassbox-check-PID and removed at the end.
set -eu
[ $# -ge 1 ] || { sed -n '3,9p' "$0"; exit 2; }
gb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
shift
[ $# -gt 0 ] || set -- alpine python:3-slim nginx
n=glassbox-check-$$
status=0
clean() {
    docker rm -f "$n-backup" "$n-bad" >/dev/null 2>&1 || true
    docker network rm "$n-internal" "$n-public" >/dev/null 2>&1 || true
}
trap clean EXIT
expect() { # NAME WANTED-EXIT GOT TEXT-WANTED OUTPUT
    if [ "$2" = "$3" ] && printf '%s' "$5" | grep -qF -- "$4"; then
        echo "ok    $1"
    else
        echo "WRONG $1: exit $3, wanted $2 and '$4'"; printf '%s\n' "$5"; status=1
    fi
}
image=$1
docker network create --internal "$n-internal" >/dev/null
docker network create "$n-public" >/dev/null
# The internal system: a real listener on a network that the public server has no business on.
docker run -d --name "$n-backup" --network "$n-internal" "$image" sh -c 'while :; do nc -l -p 9000 </dev/null || nc -l 9000 </dev/null; done' >/dev/null
ip=$(docker inspect "$n-backup" --format "{{(index .NetworkSettings.Networks \"$n-internal\").IPAddress}}")

docker create --name "$n-bad" --network "$n-public" -v "$gb:/gb:ro" --entrypoint /gb "$image" workload --allow /gb --deny "$ip:9000" >/dev/null
docker network connect "$n-internal" "$n-bad"
code=0; out=$(docker start -a "$n-bad" 2>&1) || code=$?
expect "server on the internal network fails" 1 "$code" "$ip:9000 accepts a connection" "$out"

run() { docker run --rm --network "$n-public" -v "$gb:/gb:ro" --entrypoint /gb "$@" 2>&1; }
code=0; out=$(run "$image" workload --allow /gb --deny "$ip:9000") || code=$?
expect "the same server, isolated, passes" 0 "$code" "$ip:9000 accepts no connection" "$out"
code=0; out=$(run --privileged "$image" workload --allow /gb) || code=$?
expect "privileged fails" 1 "$code" "administrator rights" "$out"
code=0; out=$(run -v /var/run/docker.sock:/var/run/docker.sock "$image" workload --allow /gb) || code=$?
expect "Docker socket fails" 1 "$code" "Docker API answers" "$out"
code=0; out=$(run -v "$(dirname "$gb"):/backups:ro" "$image" workload --allow /gb) || code=$?
expect "host folder fails" 1 "$code" "/backups comes from the host and can be read" "$out"
for i in "$@"; do
    code=0; out=$(run "$i" workload --allow /gb) || code=$?
    expect "$i with its default settings passes" 0 "$code" "PASS" "$out"
done
exit $status
