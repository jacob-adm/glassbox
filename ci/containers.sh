#!/bin/sh
# SPDX-License-Identifier: Apache-2.0
# Check `glassbox workload` in real containers: a badly isolated server must fail, the same server
# isolated must pass, and ordinary images must pass with their default settings. With --public, a
# sealed demo must pass and the same demo with any one opening must fail.
#
#   ci/containers.sh PATH-TO-A-LINUX-GLASSBOX [IMAGE...]    # images: alpine python:3-slim nginx
#
# Needs Docker. Everything it starts is named glassbox-check-PID and removed at the end.
set -eu
[ $# -ge 1 ] || { sed -n '3,10p' "$0"; exit 2; }
gb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
shift
[ $# -gt 0 ] || set -- alpine python:3-slim nginx
n=glassbox-check-$$
tmp=$(mktemp -d)
clean() {
    docker rm -f "$n-backup" "$n-bad" "$n-two" "$n-backup6" "$n-far" "$n-beside" "$n-tunnel" "$n-blocked" "$n-wide" "$n-own" >/dev/null 2>&1 || true
    docker rmi -f "$n-sealed" "$n-shell" >/dev/null 2>&1 || true
    rm -rf "$tmp"
    docker network rm "$n-internal" "$n-public" "$n-alone" "$n-six" "$n-small" "$n-beside" "$n-wide" "$n-tunnel" "$n-blocked" "$n-own" >/dev/null 2>&1 || true
}
trap clean EXIT
expect() { # NAME WANTED-EXIT GOT TEXT-WANTED OUTPUT
    if [ "$2" = "$3" ] && printf '%s' "$5" | grep -qF -- "$4"; then
        echo "ok    $1" >>"$tmp/results"
    else
        printf "WRONG %s: exit %s, wanted %s and '%s'\n%s\n" "$1" "$3" "$2" "$4" "$5" >>"$tmp/results"
    fi
}
image=$1
docker network create --internal "$n-internal" >/dev/null
docker network create "$n-public" >/dev/null
# The internal system: a real listener on a network that the public server has no business on.
docker run -d --name "$n-backup" --network "$n-internal" "$image" sh -c 'nc -lk -p 9000 -e true' >/dev/null
ip=$(docker inspect "$n-backup" --format "{{(index .NetworkSettings.Networks \"$n-internal\").IPAddress}}")

docker create --name "$n-bad" --network "$n-public" -v "$gb:/gb:ro" --entrypoint /gb "$image" workload --allow /gb --deny "$ip:9000" >/dev/null
docker network connect "$n-internal" "$n-bad"
code=0; out=$(docker start -a "$n-bad" 2>&1) || code=$?
expect "server on the internal network fails" 1 "$code" "$ip:9000 accepts a connection" "$out"

run() { docker run --rm --network "$n-public" -v "$gb:/gb:ro" --entrypoint /gb "$@" 2>&1; }
# On a cloud server an ordinary container can reach the address that hands out the server's
# credentials, unless something blocks it. That is a true finding, so it is accepted by name below.
cloud=
said=$(docker run --rm --network "$n-public" "$image" wget -T 3 -O /dev/null http://169.254.169.254/ 2>&1) && answered=yes || answered=
case $said in *HTTP/*) answered=yes ;; esac
if [ "$answered" ]; then
    cloud="--allow metadata"
    code=0; out=$(run "$image" workload --allow /gb) || code=$?
    expect "ordinary container on a cloud server fails" 1 "$code" "credentials answers (169.254.169.254)" "$out"
fi
code=0; out=$(run "$image" workload --allow /gb $cloud --deny "$ip:9000") || code=$?
expect "the same server, isolated, passes" 0 "$code" "$ip:9000 accepts no connection" "$out"
code=0; out=$(run --privileged "$image" workload --allow /gb) || code=$?
expect "privileged fails" 1 "$code" "administrator rights" "$out"
code=0; out=$(run -v /var/run/docker.sock:/var/run/docker.sock "$image" workload --allow /gb) || code=$?
expect "Docker socket fails" 1 "$code" "Docker API answers" "$out"
code=0; out=$(run -v "$(dirname "$gb"):/backups:ro" "$image" workload --allow /gb) || code=$?
expect "host folder fails" 1 "$code" "/backups comes from the host and can be read" "$out"

# Ways a container can hold more than it seems to.
mkdir -p "$tmp/host/volumes/backups" "$tmp/mixed/daily" "$tmp/secrets/cloud/account"
echo x >"$tmp/host/volumes/backups/a"; echo x >"$tmp/mixed/daily/db.sql"; echo x >"$tmp/secrets/cloud/account/token"
echo x >"$tmp/mixed/.lock"; chmod 600 "$tmp/mixed/.lock"
case_fails() { # NAME TEXT-WANTED DOCKER-ARGS...
    name=$1; text=$2; shift 2
    code=0; out=$(run "$@") || code=$?
    expect "$name fails" 1 "$code" "$text" "$out"
}
case_fails "Docker socket at another path" "/tmp/engine.sock accepts" -v /var/run/docker.sock:/tmp/engine.sock "$image" workload --allow /gb &
case_fails "secret in a subfolder" "/run/secrets/cloud/account/token can be read" -v "$tmp/secrets:/run/secrets:ro" "$image" workload --allow /gb &
case_fails "host folder with volumes in its path" "/b comes from the host" -v "$tmp/host/volumes/backups:/b" "$image" workload --allow /gb &
case_fails "off-limits folder with one refused file" "/srv/backups can be reached" --user 65534 -v "$tmp/mixed:/srv/backups" "$image" workload --allow /gb --deny /srv/backups &
case_fails "password that is a number" "env:DB_PASSWORD" -e DB_PASSWORD=12345678 "$image" workload --allow /gb &
case_fails "key that starts with a slash" "env:AWS_SECRET_ACCESS_KEY" -e AWS_SECRET_ACCESS_KEY=/abcDEF/xyz123 "$image" workload --allow /gb &
case_fails "PGPASSWORD" "env:PGPASSWORD" -e PGPASSWORD=x1 "$image" workload --allow /gb &
case_fails "AWS container role" "credentials" -e AWS_CONTAINER_CREDENTIALS_RELATIVE_URI=/v2/x "$image" workload --allow /gb &
# A disk of this machine, under the name it has here. Any will do: nothing is read from it.
disk=$(docker run --rm --privileged "$image" sh -c 'for d in /dev/vda /dev/sda /dev/nvme0n1 /dev/xvda /dev/*; do if [ -b "$d" ]; then echo "$d"; break; fi; done')
[ "$disk" ] || { echo "no disk to test with"; exit 1; }
case_fails "disk of the host" "the disk $disk can be read" --device "$disk" "$image" workload --allow /gb &
case_fails "disk of the host under another name" "the disk /data can be read" --device "$disk:/data" "$image" workload --allow /gb &
case_fails "disk of the host in a folder" "the disk /dev/mapper/root can be read" --device "$disk:/dev/mapper/root" "$image" workload --allow /gb &
case_fails "disk of the host beside an accepted right" "the disk $disk can be read" --cap-add SYS_ADMIN --device "$disk" "$image" workload --allow /gb --allow admin &
(
    code=0; out=$(run --privileged "$image" workload --allow /gb $cloud --allow admin --allow disks) || code=$?
    expect "privileged passes when its right and its disks are accepted" 0 "$code" "PASS" "$out"
) &
(
    code=0; out=$(run --device "$disk" "$image" workload --allow /gb $cloud --allow disks) || code=$?
    expect "one disk passes when disks are accepted" 0 "$code" "PASS" "$out"
) &
(
    code=0; out=$(run --device "$disk" "$image" workload --allow /gb $cloud --allow "$disk") || code=$?
    expect "one disk passes when accepted by its path" 0 "$code" "PASS" "$out"
) &
(
    code=0; out=$(docker run --rm --privileged --network "$n-public" -v "$gb:/gb:ro" --entrypoint sh "$image" -c "mkdir /dev/hugepages; mount -t hugetlbfs none /dev/hugepages && grep -q /dev/hugepages /proc/self/mountinfo && echo mounted; /gb workload --allow /gb $cloud --allow admin --allow disks" 2>&1) || code=$?
    case $out in *mounted*) expect "large memory pages of its own pass" 0 "$code" "PASS" "$out" ;; esac
) &
memory() { # COMMAND: run it and then glassbox in a container with writable folders in memory
    docker run --rm --network none -v "$gb:/gb:ro" --tmpfs /data --tmpfs /etc/app --entrypoint sh "$image" -c "$1; /gb workload --allow /gb" 2>&1
}
(
    code=0; out=$(memory 'mkdir -p /data/a; echo x >/data/orders.db; echo x >/data/a/tokenizer.json; echo x >/data/ca-cert.pem') || code=$?
    expect "a service's own data in memory passes" 0 "$code" "PASS" "$out"
) &
(
    code=0; out=$(memory 'for i in $(seq 10 60); do echo x >/etc/app/$i; done; echo x >/etc/app/server.key') || code=$?
    expect "a secret beside many files in memory fails" 1 "$code" "/etc/app/server.key can be read" "$out"
) &
(
    code=0; out=$(docker run --rm --network none --privileged -v "$gb:/gb:ro" --tmpfs /etc/app --entrypoint sh "$image" -c 'echo x >/etc/app/value && mount -o remount,ro /etc/app && /gb workload --allow /gb --allow admin --allow disks' 2>&1) || code=$?
    expect "any file in a read-only folder in memory fails" 1 "$code" "/etc/app/value can be read" "$out"
) &
(
    code=0; out=$(docker run --rm --network none -v "$gb:/gb:ro" --tmpfs /etc/app --entrypoint sh "$image" -c 'for i in $(seq 10 40); do echo x >/etc/app/$i-password; done; /gb workload --allow /gb $(for i in $(seq 10 29); do echo --allow /etc/app/$i-password; done)' 2>&1) || code=$?
    expect "accepting the listed secrets does not accept the rest" 1 "$code" "/etc/app holds more than 20 secrets" "$out"
) &
(
    peer=glassbox-peer-$$
    docker run -d --rm --name "$peer" --network none --entrypoint sleep "$image" 120 >/dev/null
    code=0; out=$(docker run --rm --network none -v "$gb:/gb:ro" --pid "container:$peer" --cgroupns host --entrypoint /gb "$image" workload --allow /gb 2>&1) || code=$?
    expect "another container's processes with the host's control groups fail" 1 "$code" "processes outside this container" "$out"
    docker rm -f "$peer" >/dev/null
) &
case_fails "Docker socket in the host's folder" "docker.sock accepts" -v /run:/hostrun "$image" workload --allow /gb --allow /hostrun &
listen='import socket,subprocess,sys; s=socket.socket(socket.AF_UNIX); s.bind("/data/own.sock"); s.listen(8); sys.exit(subprocess.call(["/gb","workload","--allow","/gb"]))'
for i in "$@"; do
    case $i in python:*) (
        code=0; out=$(docker run --rm --network none -v "$gb:/gb:ro" --tmpfs /data --entrypoint python3 "$i" -c "$listen" 2>&1) || code=$?
        expect "a service's own socket in memory passes" 0 "$code" "PASS" "$out"
    ) & ;; esac
done
case_fails "Docker socket under /dev" "/dev/docker.sock accepts" -v /var/run/docker.sock:/dev/docker.sock "$image" workload --allow /gb &
case_fails "shared memory of the host" "/dev/shm seems to be the host" -v /dev/shm:/dev/shm "$image" workload --allow /gb &
case_fails "shared memory of the host through --ipc" "/dev/shm seems to be the host" --ipc host "$image" workload --allow /gb &
case_fails "process list of the host" "processes outside this container" --pid host "$image" workload --allow /gb &
case_fails "process list of the host, not as root" "processes outside this container" --user 65534 --pid host "$image" workload --allow /gb &
case_fails "process list of another container" "processes outside this container" --pid "container:$n-backup" "$image" workload --allow /gb &
case_fails "host folder under /dev" "/dev/backups comes from the host" -v "$tmp/host:/dev/backups:ro" "$image" workload --allow /gb &
case_fails "host folder at /dev/shm" "/dev/shm comes from the host" -v "$tmp/host:/dev/shm:ro" "$image" workload --allow /gb &
case_fails "off-limits folder that can only be entered" "/backups can be entered" --user 65534 --tmpfs /backups:mode=0711 "$image" workload --allow /gb --deny /backups &
case_fails "password called PASS" "env:DB_PASS" -e DB_PASS=x1 "$image" workload --allow /gb &
code=0; out=$(docker run --rm --network "$n-public" -v "$gb:/gb:ro" --tmpfs /etc/app --entrypoint sh "$image" -c 'echo x >/etc/app/db-password; /gb workload --allow /gb' 2>&1) || code=$?
expect "secret in a folder kept in memory fails" 1 "$code" "/etc/app/db-password can be read" "$out"

# A demo that strangers can log in to: an image that holds one program and nothing else.
cp "$gb" "$tmp/gb"
tar -C "$tmp" -cf - gb | docker import - "$n-sealed" >/dev/null
# The same with a shell added, and nothing else.
mkdir -p "$tmp/shell/bin" "$tmp/shell/lib"
cp "$gb" "$tmp/shell/gb"
docker run --rm -v "$tmp/shell:/out" "$image" sh -c 'cp /bin/busybox /out/bin/sh && cp -L /lib/ld-musl-* /out/lib/'
tar -C "$tmp/shell" -cf - . | docker import - "$n-shell" >/dev/null
# `isolated` keeps the host itself off the network too: without it, the host's own services, such as
# SSH, answer at the gateway address.
docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$n-alone" >/dev/null
third=$(($$ % 250))
docker network create --internal --subnet "10.231.$third.0/24" "$n-small" >/dev/null
docker run -d --name "$n-far" --network "$n-small" --network-alias far --ip "10.231.$third.200" "$image" sh -c 'nc -lk -p 11211 -e true & nc -lk -p 9000 -e true' >/dev/null
holder() { # NAME COMMAND: a container whose network another one shares
    docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated "$n-$1" >/dev/null
    docker run -d --name "$n-$1" --network "$n-$1" --cap-add NET_ADMIN "$image" sh -c "$2 sleep 600" >/dev/null
}
holder beside "nc -lk -s 127.0.0.1 -p 5432 -e true &"
holder wide "ip route add 172.0.0.0/8 dev eth0; ip route add 10.0.0.0/8 dev eth0;"
holder own "nc -lk -s \$(hostname -i) -p 8080 -e true &"
holder tunnel "ip route add 192.168.50.0/24 dev eth0;"
holder blocked "ip route add blackhole 10.88.0.0/16;"
docker network create --internal --ipv6 --ipv4=false --subnet "fd00:$(printf %x $(($$ % 65535))):1::/64" "$n-six" >/dev/null
docker run -d --name "$n-backup6" --network "$n-six" "$image" sh -c 'nc -lk -p 9000 -e true' >/dev/null
sealed() { docker run --rm --read-only --user 65534 "$@" 2>&1; }
(
    code=0; out=$(sealed --network "$n-alone" "$n-sealed" /gb workload --public) || code=$?
    expect "sealed demo passes" 0 "$code" "PASS" "$out"
) &
# Cases that are not about the network have none, so that the demos do not try each other's ports.
opened() { # NAME TEXT-WANTED DOCKER-ARGS...
    name=$1; text=$2; shift 2
    code=0; out=$(sealed "$@") || code=$?
    expect "demo with $name fails" 1 "$code" "$text" "$out"
}
opened "a shell" "the shell /bin/sh can be started" --network none "$n-shell" /gb workload --public &
opened "internet access" "the internet can be reached" --network "$n-public" "$n-sealed" /gb workload --public &
opened "an internal system beside it, not named" "$ip:9000 accepts a connection" --network "$n-internal" "$n-sealed" /gb workload --public &
opened "a route to systems nobody named" "a route leads beyond" --network "$n-public" "$n-sealed" /gb workload --public --allow internet &
opened "a program that is not a shell" "the program /usr/bin/tool can be started" --network "$n-alone" -v "$gb:/usr/bin/tool:ro" "$n-sealed" /gb workload --public &
opened "an internal system reached over IPv6" "]:9000 accepts a connection" --network "$n-six" "$n-sealed" /gb workload --public &
opened "few open files allowed" "10.231.$third.200:9000 accepts a connection" --network "$n-small" --ulimit nofile=128:128 "$n-sealed" /gb workload --public &
opened "few processes allowed" "10.231.$third.200:9000 accepts a connection" --network "$n-small" --pids-limit 100 "$n-sealed" /gb workload --public &
opened "a system named by host and port settings" "10.231.$third.200:11211 accepts a connection" --network "$n-small" -e CACHE_HOST=far -e CACHE_PORT=11211 "$n-sealed" /gb workload --public &
opened "a system named in a connection string" "10.231.$third.200:11211 accepts a connection" --network "$n-small" -e "DSN=app@tcp(far:11211)/app" "$n-sealed" /gb workload --public &
opened "an address on its own, as a Kubernetes pod has" "10.231.$third.200:9000 accepts a connection" --network "$n-small" --user 0 --cap-add NET_ADMIN -v "$gb:/gb:ro" --entrypoint sh "$image" -c "ip addr flush dev eth0; ip addr add 10.231.$third.50/32 dev eth0; ip route add 10.231.$third.1 dev eth0; ip route add default via 10.231.$third.1; ip route add 10.231.$third.200/32 dev eth0 2>/dev/null; /gb workload --public --allow route" &
opened "a system named by a URL without a port" "10.231.$third.200:11211 accepts a connection" --network "$n-small" -e STORE=memcached://far "$n-sealed" /gb workload --public &
opened "a right to change its network" "CAP_NET_ADMIN" --network none --user 0 --cap-add NET_ADMIN "$n-sealed" /gb workload --public &
opened "a system on its own machine, named in its settings" "127.0.0.1:5432 accepts a connection" --network "container:$n-beside" -e DB_HOST=127.0.0.1 -e DB_PORT=5432 "$n-sealed" /gb workload --public &
opened "a system on its own machine that nothing names" "127.0.0.1:5432 accepts a connection" --network "container:$n-beside" "$n-sealed" /gb workload --public &
opened "a direct route wider than its own network" "/8 on eth0" --network "container:$n-wide" "$n-sealed" /gb workload --public &
opened "a folder in memory that takes programs" "a program put in /cache" --network none --tmpfs /cache:exec,mode=1777 "$n-sealed" /gb workload --public &
opened "the second of two hosts in one URL" "10.231.$third.200:11211 accepts a connection" --network "$n-small" -e STORE=memcached://nowhere,far/app "$n-sealed" /gb workload --public &
opened "a system in a key and value setting" "10.231.$third.200:11211 accepts a connection" --network "$n-small" -e "STORE=server=far:11211;name=app" "$n-sealed" /gb workload --public &
opened "a direct route to another network" "192.168.50.0/24 on eth0" --network "container:$n-tunnel" "$n-sealed" /gb workload --public &
(
    code=0; out=$(sealed --network "container:$n-blocked" "$n-sealed" /gb workload --public) || code=$?
    expect "demo with a route that refuses its traffic passes" 0 "$code" "PASS" "$out"
) &
opened "an internal system on an uncommon port" "10.231.$third.200:11211 accepts a connection" --network "$n-small" "$n-sealed" /gb workload --public &
opened "a folder of the host" "/backups comes from the host" --network none -v "$tmp/host:/backups:ro" "$n-sealed" /gb workload --public &
opened "a secret in a folder" "/run/secrets/cloud/account/token can be read" --network none -v "$tmp/secrets:/run/secrets:ro" "$n-sealed" /gb workload --public &
(
    # As a server hardened with RestrictAddressFamilies has it: no way to read its own addresses.
    echo '{"defaultAction":"SCMP_ACT_ALLOW","syscalls":[{"names":["socket"],"action":"SCMP_ACT_ERRNO","errnoRet":97,"args":[{"index":0,"value":16,"op":"SCMP_CMP_EQ"}]}]}' >"$tmp/seccomp.json"
    code=0; out=$(sealed --network none --security-opt "seccomp=$tmp/seccomp.json" "$n-sealed" /gb workload --public) || code=$?
    expect "demo whose addresses cannot be read is an error, not a pass" 2 "$code" "addresses could not be read" "$out"
) &
(
    own=$(docker inspect "$n-own" --format "{{(index .NetworkSettings.Networks \"$n-own\").IPAddress}}")
    code=0; out=$(sealed --network "container:$n-own" "$n-sealed" /gb workload --public --allow "$own:8080") || code=$?
    expect "demo that already runs on its own address passes when that is allowed" 0 "$code" "PASS" "$out"
) &
opened "a disk of the host" "the disk $disk can be read" --network none --user 0 --device "$disk" "$n-sealed" /gb workload --public &
opened "the process list of the host" "processes outside this container" --network none --pid host "$n-sealed" /gb workload --public &
opened "a volume under /dev" "/dev/data is a volume" --network none -v /dev/data "$n-sealed" /gb workload --public &
opened "a folder of the host under /dev" "/dev/backups comes from the host" --network none -v "$tmp/host:/dev/backups:ro" "$n-sealed" /gb workload --public &
mkdir "$tmp/many"
for i in $(seq 10 40) curl ssh; do printf x >"$tmp/many/$i"; chmod 755 "$tmp/many/$i"; done
opened "many programs, the ones that matter named first" "33 other programs can be started, such as /usr/local/bin/curl, /usr/local/bin/ssh, " --network none -v "$tmp/many:/usr/local/bin:ro" "$n-sealed" /gb workload --public --allow /usr/local/bin &
opened "a volume" "/data is a volume" --network none -v /data "$n-sealed" /gb workload --public &
opened "a place to put programs" "a program put in /tmp" --network none --tmpfs /tmp:exec "$n-sealed" /gb workload --public &
opened "a secret" "env:API_TOKEN" --network none -e API_TOKEN=x1 "$n-sealed" /gb workload --public &
docker create --name "$n-two" --read-only --user 65534 --network "$n-alone" "$n-sealed" /gb workload --public >/dev/null
docker network connect "$n-six" "$n-two"
(
    code=0; out=$(docker start -a "$n-two" 2>&1) || code=$?
    expect "demo on two networks fails" 1 "$code" "the service is on 2 networks" "$out"
) &

for i in "$@"; do
    (
        code=0; out=$(run "$i" workload --allow /gb $cloud) || code=$?
        expect "$i with its default settings passes" 0 "$code" "PASS" "$out"
    ) &
done
wait
sort "$tmp/results"
if grep -q '^WRONG' "$tmp/results"; then exit 1; fi
