#!/bin/bash
# run.sh NAME IMAGE WAIT [DOCKER-ARGS... -- COMMAND...]: starts one image alone, checks it from inside, removes it. out/NAME.*
set -u; cd "$(dirname "$0")"; n=$1 image=$2 secs=$3; shift 3; opts=(); while [ $# -gt 0 ] && [ "$1" != -- ]; do opts+=("$1"); shift; done; [ $# -gt 0 ] && shift
gb=${GLASSBOX:?the published Linux ARM64 glassbox}; c=s26-$n; o=${OUT:-out}/$n
rm -f "$o".{txt,json,tools,log,start.txt}  # nothing of an earlier run may count for this one
echo "wait $secs, options: ${opts[*]-}, command: $*" | sed -E "s#((KEY|PASSWORD|TOKEN|SECRET)=)[^ ,]+#\1...#g" >"$o.options"
docker pull -q --platform linux/arm64 "$image" >/dev/null 2>"$o.pull" || { echo "$n: PULL FAILED $(tail -1 "$o.pull")"; exit 1; }; rm -f "$o.pull"
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$c" >/dev/null
docker run -d --platform linux/arm64 --name "$c" --network "$c" ${opts[@]+"${opts[@]}"} "$image" "$@" >/dev/null 2>"$o.start.txt"
sleep "$secs"
state=$(docker inspect "$c" --format '{{.State.Status}} exit={{.State.ExitCode}}')
docker image inspect "$image" --format '{"image":{{json (index .RepoDigests 0)}},"created":{{json .Created}},"size":{{.Size}},"user":{{json .Config.User}},"env":{{json .Config.Env}},"entrypoint":{{json .Config.Entrypoint}},"cmd":{{json .Config.Cmd}},"volumes":{{json .Config.Volumes}}}' >"$o.image.json"
docker logs --tail 15 "$c" >"$o.log" 2>&1
code=-; if [ "${state%% *}" = running ]; then
  docker cp -q "$gb" "$c:/glassbox-check"
  docker exec "$c" /glassbox-check workload --public >"$o.txt" 2>&1; code=$?
  docker exec "$c" /glassbox-check workload --public --audit-json >"$o.json" 2>/dev/null
  # glassbox gives a total when an image holds many programs, so the tools of question 4 and the user are asked for here
  docker exec "$c" sh -c 'echo "uid $(id -u)"; for t in curl wget nc ssh apt apk pip pip3 npm uv git python3 perl gcc node sudo; do command -v $t >/dev/null 2>&1 && echo "$t"; done' >"$o.tools" 2>&1
fi
docker rm -fv "$c" >/dev/null; docker network rm "$c" >/dev/null
echo "$state" >>"$o.options"
echo "$n: $state, glassbox exit $code, $(grep -c '^!' "$o.txt" 2>/dev/null) findings, $(tail -1 "$o.txt" 2>/dev/null)"
