#!/bin/sh
# Prove `glassbox workload --public` on a real Kubernetes cluster whose network enforces policies:
# Calico, or kindnet, which comes with kind. A sealed pod must pass, and the same pod with any one opening must fail.
#
#   ci/kubernetes.sh PATH-TO-LINUX-GLASSBOX [calico|kindnet]
#
# Needs Docker, kind and kubectl. The binary must be static. It creates a cluster of its own, with
# its own configuration file, and removes both. Downloads Kubernetes, Calico and Alpine images.
set -eu
CALICO=v3.33.1
CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
NODE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5

[ $# -ge 1 ] || { sed -n '2,9p' "$0"; exit 2; }
gb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1")
[ -x "$gb" ] || { echo "$gb is not a program"; exit 2; }
network=${2:-calico}
case $network in calico) own=true ;; kindnet) own=false ;; *) echo "unknown network $network"; exit 2 ;; esac
tmp=$(mktemp -d)
name=glassbox-check-$$
export KUBECONFIG="$tmp/kubeconfig"
clean() {
    kind delete cluster --name "$name" >/dev/null 2>&1 || true
    docker rmi -f "$name-sealed:1" "$name-shell:1" >/dev/null 2>&1 || true
    rm -rf "$tmp"
}
trap clean EXIT
trap 'exit 130' INT TERM

# One image holds one program and nothing else; the other has a shell too.
cp "$gb" "$tmp/gb"
tar -C "$tmp" -cf - gb | docker import - "$name-sealed:1" >/dev/null
printf 'FROM alpine:latest\nCOPY gb /gb\n' >"$tmp/Dockerfile"
docker build -q -t "$name-shell:1" "$tmp" >/dev/null &

cat >"$tmp/cluster.yaml" <<YAML
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking:
  disableDefaultCNI: $own
  podSubnet: 192.168.0.0/16
YAML
if [ "$network" = calico ]; then
    curl -fsSL -o "$tmp/calico.yaml" "https://raw.githubusercontent.com/projectcalico/calico/$CALICO/manifests/calico.yaml"
    echo "$CALICO_SHA256  $tmp/calico.yaml" | shasum -a 256 -c - >/dev/null
fi
kind create cluster -q --name "$name" --image "$NODE" --config "$tmp/cluster.yaml"
wait
kind load docker-image -q --name "$name" "$name-sealed:1" "$name-shell:1" &
if [ "$network" = calico ]; then kubectl apply -f "$tmp/calico.yaml" >/dev/null; daemon=calico-node; else daemon=kindnet; fi
kubectl -n kube-system rollout status "daemonset/$daemon" --timeout=240s >/dev/null
kubectl wait --for=condition=Ready nodes --all --timeout=60s >/dev/null
wait

# `sealed` and `one-hole` may connect to nothing, except that `one-hole` may reach the database.
kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Secret
metadata: {name: login}
stringData: {password: not-a-real-one}
---
apiVersion: v1
kind: Pod
metadata: {name: database, labels: {app: database}}
spec:
  containers:
  - name: main
    image: $name-shell:1
    command: [sh, -c, "nc -lk -p 5432 -e true"]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: nothing-out}
spec:
  podSelector: {matchExpressions: [{key: network, operator: In, values: [sealed, one-hole]}]}
  policyTypes: [Egress]
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata: {name: database-only}
spec:
  podSelector: {matchLabels: {network: one-hole}}
  policyTypes: [Egress]
  egress: [{to: [{podSelector: {matchLabels: {app: database}}}]}]
YAML
kubectl wait --for=condition=Ready pod/database --timeout=60s >/dev/null
database=$(kubectl get pod database -o jsonpath='{.status.podIP}')

# Kubernetes gives every container a /dev/shm in which programs can be started; `pod` puts a
# read-only one in its place. `witness` shows it without glassbox: it copies a program there and runs it.
kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: witness}
spec:
  restartPolicy: Never
  containers:
  - name: main
    image: $name-shell:1
    command: [sh, -c, "cp /bin/busybox /dev/shm/busybox && /dev/shm/busybox echo started from memory; grep /dev/shm /proc/self/mountinfo"]
    securityContext: {runAsUser: 65534, readOnlyRootFilesystem: true}
YAML

# pod NAME NETWORK IMAGE ARGS POD-SETTINGS CONTAINER-SETTINGS: settings are YAML in braces' form.
# A network can begin to enforce its policies some time after the pod starts, as kindnet does. So a pod
# with a policy waits, a minute at most, until nc has failed three times to reach the cluster's API.
pod() {
    case $2 in
        open) settle="sleep 10" ;;
        *) settle='n=0; for i in $(seq 30); do if nc -z -w 1 $KUBERNETES_SERVICE_HOST 443; then n=0; else n=$((n+1)); fi; [ $n -lt 3 ] || exit 0; sleep 1; done' ;;
    esac
    [ "${host:-false}" = false ] || settle="sleep 10"
    kubectl apply -f - >/dev/null <<YAML
apiVersion: v1
kind: Pod
metadata: {name: $1, labels: {network: $2}}
spec:
  restartPolicy: Never
  enableServiceLinks: false
  initContainers: [{name: settle, image: "$name-shell:1", command: [sh, -c, "$settle"]}]
  automountServiceAccountToken: ${token:-false}
  hostNetwork: ${host:-false}
  volumes: [{name: shm, emptyDir: {medium: Memory}}, ${volumes:-}]
  containers:
  - name: witness
    image: $name-shell:1
    command: [sh, -c, "${witness:-true}"]
  - name: main
    image: $name-$3:1
    command: [/gb, workload, --public$4]
    volumeMounts: [{name: shm, mountPath: ${shmat:-/dev/shm}, readOnly: true}, ${at:-}]
    env: [${env:-}]
    securityContext: {runAsUser: 65534, readOnlyRootFilesystem: true, privileged: ${privileged:-false}}
YAML
}
finished() { # POD: waits for glassbox in it, and sets `code` and `out`
    code=
    for _ in $(seq 150); do
        code=$(kubectl get pod "$1" -o jsonpath='{.status.containerStatuses[?(@.name=="main")].state.terminated.exitCode}')
        [ -z "$code" ] || break
        sleep 1
    done
    out=$(kubectl logs "$1" -c main 2>&1)
}
verdict() { # NAME WANTED-CODE WANTED-TEXT
    if [ "$code" = "$2" ] && printf '%s' "$out" | grep -qF -- "$3"; then
        echo "ok    $1"
    else
        printf "WRONG %s: exit %s, wanted %s and '%s'\n%s\n" "$1" "$code" "$2" "$3" "$out"
        echo x >"$tmp/wrong"
    fi
}
expect() { # NAME POD WANTED-CODE WANTED-TEXT
    finished "$2"
    verdict "$1" "$3" "$4"
}

R=", --allow, route"
# The sealed pod must pass. It runs alone, as kindnet lets some connections through that its policy
# forbids where many pods connect at once. If it fails on kindnet, it is tried again, three times in
# all, but only where glassbox reported nothing but connections and a witness saw one let through as
# well: nc, in the same pod, asks for the cluster's API and the database for as long as glassbox runs.
watch="for to in \$KUBERNETES_SERVICE_HOST:443 $database:5432; do (while :; do nc -z -w 1 \${to%:*} \${to#*:} && echo \$to; sleep 0.1; done) & done; wait"
for try in 1 2 3; do
    (witness=$watch pod "sealed$try" sealed sealed "$R")
    finished "sealed$try"
    through=$(kubectl logs "sealed$try" -c witness 2>&1 | sort | uniq -c)
    other=$(kubectl logs "sealed$try" -c main 2>&1 | grep '^!' | grep -v 'accepts a connection from here' || true)
    kubectl delete pod "sealed$try" --wait=false --grace-period=0 --force >/dev/null 2>&1 &
    [ "$code" != 0 ] && [ "$network" = kindnet ] && [ "$try" != 3 ] && [ -n "$through" ] && [ -z "$other" ] || break
    printf 'try %s: the policy let connections through, seen without glassbox:\n%s\n' "$try" "$through"
done
verdict "sealed pod passes" 0 "PASS"

( pod route sealed sealed "" ) &
( pod open open sealed "$R" ) &
( pod one-hole one-hole sealed "$R" ) &
( pod shell sealed shell "$R" ) &
( token=true pod token sealed sealed "$R" ) &
( volumes='{name: v, secret: {secretName: login}}' at='{name: v, mountPath: /srv/login}' pod secret sealed sealed "$R" ) &
( volumes='{name: v, hostPath: {path: /etc}}' at='{name: v, mountPath: /node}' pod folder sealed sealed "$R" ) &
( volumes='{name: v, hostPath: {path: /run/containerd/containerd.sock}}' at='{name: v, mountPath: /srv/engine.sock}' pod socket sealed sealed "$R" ) &
( env='{name: DB_PASSWORD, valueFrom: {secretKeyRef: {name: login, key: password}}}' pod variable sealed sealed "$R" ) &
( host=true pod host sealed sealed "$R" ) &
( shmat=/unused pod memory sealed sealed "$R" ) &
( privileged=true pod privileged sealed sealed "$R" ) &
wait

expect "its route fails until something else is known to stop it" route 1 "a route leads beyond"
expect "pod without a network policy fails" open 1 "accepts a connection from here"
expect "pod without a network policy: the database beside it is found, not named" open 1 "$database:5432 accepts"
expect "pod whose policy lets one system through fails" one-hole 1 "$database:5432 accepts"
expect "pod with a shell fails" shell 1 "the shell /bin/"
expect "pod with its service account token fails" token 1 "/serviceaccount/token can be read"
expect "pod with a secret mounted in a folder of its own fails" secret 1 "/srv/login/password can be read"
expect "pod with a folder of the node fails" folder 1 "/node comes from the host"
expect "pod with a secret in a variable fails" variable 1 "env:DB_PASSWORD"
expect "pod on the node's network fails" host 1 "accepts a connection from here"
expect "a program copied to /dev/shm starts, seen without glassbox" witness 0 "started from memory"
expect "pod with that /dev/shm fails" memory 1 "a program put in /dev/shm can be started"
expect "privileged pod fails" privileged 1 "rights beyond a container's usual ones"
expect "pod with the node's container socket fails" socket 1 "/srv/engine.sock"
kubectl version -o yaml | grep -A8 serverVersion | sed -n "s/.*gitVersion:/Kubernetes with $network,/p"
[ ! -e "$tmp/wrong" ]
