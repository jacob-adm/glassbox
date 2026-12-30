#!/bin/bash
# harden.sh NAME IMAGE WAIT PORT USER [DOCKER-ARGS... -- COMMAND...]: the same image with ordinary Docker options:
# read-only, no extra rights, a user that is not root, /tmp in memory where nothing can be started. Is it still answering?
set -u; cd "$(dirname "$0")"; n=$1 image=$2 secs=$3 port=$4 user=$5; shift 5; opts=(); while [ $# -gt 0 ] && [ "$1" != -- ]; do opts+=("$1"); shift; done; [ $# -gt 0 ] && shift
c=s26h-$n; o=${OUT:-out}/$n.hard
rm -f "$o".{txt,log,start.txt}  # nothing of an earlier run may count for this one
echo "wait $secs, port $port, user $user, options: ${opts[*]-}, command: $*" | sed -E "s#((KEY|PASSWORD|TOKEN|SECRET)=)[^ ,]+#\1...#g" >"$o.options"
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$c" >/dev/null
docker create --platform linux/arm64 --name "$c" --network "$c" --read-only --cap-drop ALL --security-opt no-new-privileges --user "$user" \
  --tmpfs /tmp:noexec,nosuid,mode=1777 --tmpfs /var/tmp:noexec,nosuid,mode=1777 -v "$GLASSBOX:/glassbox-check:ro" ${opts[@]+"${opts[@]}"} "$image" "$@" >/dev/null 2>"$o.start.txt"
docker start "$c" >/dev/null 2>>"$o.start.txt"; sleep "$secs"
state=$(docker inspect "$c" --format '{{.State.Status}} exit={{.State.ExitCode}}'); http=none
if [ "${state%% *}" = running ]; then
  http=$(docker run --rm --network "container:$c" alpine wget -S -T 8 -O /dev/null "http://127.0.0.1:$port/" 2>&1 | grep -m1 -oE 'HTTP/[0-9.]+ [0-9]+' || echo none)
  docker exec "$c" /glassbox-check workload --public --allow /glassbox-check >"$o.txt" 2>&1
fi
docker logs --tail 12 "$c" >"$o.log" 2>&1; docker rm -fv "$c" >/dev/null; docker network rm "$c" >/dev/null
echo "$state, answers: $http" >>"$o.options"
echo "$n: $state, answers: $http, places to put a program: $(grep -c 'a program put in' "${OUT:-out}/$n.txt") -> $(grep -c 'a program put in' "$o.txt" 2>/dev/null)"
