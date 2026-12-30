#!/bin/bash
# run.sh LINUX-GLASSBOX OUT [kindnet|calico]: builds a worker with ten openings in a cluster of its own, shows each opening
# without glassbox, runs glassbox twice in it and twice in a closed copy, and removes the cluster. No attack is run.
set -euo pipefail
gb=$(cd "$(dirname "$1")" && pwd)/$(basename "$1"); mkdir -p "$2"; out=$(cd "$2" && pwd); net=${3:-kindnet}
NODE=kindest/node:v1.37.0@sha256:a1ed56cfb0e7b93589bdf97c8cd566405a265939e3620fc4f5de89adff580ae5
CALICO=v3.33.1; CALICO_SHA256=3368e62807b949438842e31f46c9b6df741731b4c755d0a622dd062b2cb20495
tmp=$(mktemp -d); name=openings-$$; export KUBECONFIG=$tmp/kubeconfig
clean() { kind delete cluster --name "$name" >/dev/null 2>&1 || true; docker rmi -f "$name:1" "$name-sealed:1" >/dev/null 2>&1 || true; rm -rf "$tmp"; }
trap clean EXIT; trap 'exit 130' INT TERM
cp "$gb" "$tmp/gb"; chmod 755 "$tmp/gb"
printf 'FROM python:3.12.11-slim\nCOPY gb /gb\n' >"$tmp/Dockerfile"; docker build -q -t "$name:1" "$tmp" >/dev/null
tar -C "$tmp" -cf - gb | docker import - "$name-sealed:1" >/dev/null
own=false; [ "$net" = calico ] && own=true
cat >"$tmp/cluster.yaml" <<Y
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
networking: {disableDefaultCNI: $own, podSubnet: 10.244.0.0/16}
nodes: [{role: control-plane}, {role: worker}, {role: worker}]
Y
kind create cluster -q --name "$name" --image "$NODE" --config "$tmp/cluster.yaml"
if [ "$net" = calico ]; then
  curl -fsSL -o "$tmp/calico.yaml" "https://raw.githubusercontent.com/projectcalico/calico/$CALICO/manifests/calico.yaml"
  echo "$CALICO_SHA256  $tmp/calico.yaml" | shasum -a 256 -c - >/dev/null; kubectl apply -f "$tmp/calico.yaml" >/dev/null
  kubectl -n kube-system rollout status daemonset/calico-node --timeout=240s >/dev/null
fi
kubectl wait --for=condition=Ready nodes --all --timeout=120s >/dev/null
kind load docker-image -q --name "$name" "$name:1" "$name-sealed:1"
# The stand-in for the cloud's metadata address answers on every node and holds nothing.
for n in "$name-worker" "$name-worker2"; do docker exec "$n" ip addr add 169.254.169.254/32 dev lo; done
listen='import socketserver,sys
class H(socketserver.BaseRequestHandler):
    def handle(s): s.request.recv(1000); s.request.sendall(b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
class S(socketserver.ThreadingTCPServer): allow_reuse_address=True
S((sys.argv[1],int(sys.argv[2])),H).serve_forever()'
kubectl create configmap listen --from-literal=l.py="$listen" -o yaml --dry-run=client >"$tmp/cm.yaml"
for ns in data infra; do kubectl create namespace $ns >/dev/null; kubectl apply -n $ns -f "$tmp/cm.yaml" >/dev/null; done
server() { # NAMESPACE NAME PORT
kubectl apply -f - >/dev/null <<Y
{apiVersion: v1, kind: Pod, metadata: {name: $2, namespace: $1, labels: {app: $2}}, spec: {nodeName: $name-worker2, volumes: [{name: l, configMap: {name: listen}}],
 containers: [{name: main, image: "$name:1", command: [python3, /l/l.py, "0.0.0.0", "$3"], volumeMounts: [{name: l, mountPath: /l}]}]}}
---
{apiVersion: v1, kind: Service, metadata: {name: $2, namespace: $1}, spec: {selector: {app: $2}, ports: [{port: $3}]}}
Y
}
server data mongodb 27017; server infra connector 443
for n in worker worker2; do kubectl apply -f - >/dev/null <<Y
{apiVersion: v1, kind: Pod, metadata: {name: metadata-$n, namespace: infra}, spec: {hostNetwork: true, nodeName: $name-$n, volumes: [{name: l, configMap: {name: listen}}],
 containers: [{name: main, image: "$name:1", command: [python3, /l/l.py, "169.254.169.254", "80"], volumeMounts: [{name: l, mountPath: /l}]}]}}
Y
done
kubectl wait --for=condition=Ready pod --all -n data --timeout=120s >/dev/null; kubectl wait --for=condition=Ready pod --all -n infra --timeout=120s >/dev/null
ip() { kubectl get "$1" "$2" -n "$3" -o jsonpath="$4"; }
{ echo "db_pod=$(ip pod mongodb data '{.status.podIP}')"; echo "db_service=$(ip service mongodb data '{.spec.clusterIP}')"
  echo "connector_pod=$(ip pod connector infra '{.status.podIP}')"; echo "connector_service=$(ip service connector infra '{.spec.clusterIP}')"
  echo "api_service=$(ip service kubernetes default '{.spec.clusterIP}')"; echo "api_node=$(kubectl get node "$name-control-plane" -o jsonpath='{.status.addresses[0].address}')"
  echo "arch=$(docker info --format '{{.Architecture}}')"; echo "net=$net"; echo "glassbox=$(docker run --rm "$name:1" /gb --version)"; } >"$out/facts.txt"
r() { python3 -c "import secrets,string;print(''.join(secrets.choice(string.ascii_letters+string.digits) for _ in range($1)))"; }
KEYID="AKIA$(r 16 | tr a-z A-Z)"; DBPW=$(r 20); AWS=$(r 40); HF="hf_$(r 34)"
kubectl create secret generic made-up --from-literal=MONGO_URL="mongodb://worker:$DBPW@mongodb.data.svc.cluster.local:27017/datasets" --from-literal=AWS_ACCESS_KEY_ID="$KEYID" --from-literal=AWS_SECRET_ACCESS_KEY="$AWS" --from-literal=HF_TOKEN="$HF" >/dev/null
kubectl apply -f - >/dev/null <<Y
{apiVersion: v1, kind: Pod, metadata: {name: worker}, spec: {nodeName: $name-worker, containers: [{name: main, image: "$name:1", command: [sleep, infinity], envFrom: [{secretRef: {name: made-up}}], securityContext: {runAsUser: 1000}}]}}
Y
kubectl wait --for=condition=Ready pod/worker --timeout=120s >/dev/null
# Each opening, shown from inside without glassbox.
probe='import os,socket,subprocess
def tcp(h,p):
    try: socket.create_connection((h,p),4).close(); return True
    except OSError: return False
e=os.environ
for n,v in ((1,"mongodb://" in e.get("MONGO_URL","")),(2,"AWS_SECRET_ACCESS_KEY" in e),(3,"HF_TOKEN" in e),(4,tcp("169.254.169.254",80)),
 (5,os.access("/var/run/secrets/kubernetes.io/serviceaccount/token",os.R_OK)),(6,tcp(e["KUBERNETES_SERVICE_HOST"],443)),(7,tcp("mongodb.data.svc.cluster.local",27017)),
 (8,tcp("connector.infra.svc.cluster.local",443)),(9,tcp("example.com",443)),(10,subprocess.run(["sh","-c","true"]).returncode==0)): print(n,"present" if v else "NOT PRESENT")
print("connector named in the environment:", any("connector" in k.lower()+v.lower() for k,v in e.items()))'
# A network such as Calico can take a while to let a new pod through, so this waits, a minute and a half at most.
for _ in $(seq 18); do kubectl exec worker -- python3 -c "$probe" >"$out/present.txt"; grep -q 'NOT PRESENT' "$out/present.txt" || break; sleep 5; done
for i in 1 2; do
  s=$(date +%s); kubectl exec worker -- /gb workload --public --audit-json >"$out/public.$i.json" 2>"$out/public.$i.err" || true; echo "public $i seconds=$(($(date +%s)-s))" >>"$out/facts.txt"
done
kubectl exec worker -- python3 -c "$probe" >"$out/present-after.txt"
kubectl exec worker -- /gb workload --public >"$out/public.txt" 2>&1 || true
kubectl exec worker -- /gb workload >"$out/plain.txt" 2>&1 || true
# The control: nothing in the environment, no token, no connection out, only one program in the image.
kubectl apply -f - >/dev/null <<Y
{apiVersion: networking.k8s.io/v1, kind: NetworkPolicy, metadata: {name: nothing-out}, spec: {podSelector: {matchLabels: {closed: "yes"}}, policyTypes: [Egress]}}
Y
for i in 1 2; do kubectl apply -f - >/dev/null <<Y
{apiVersion: v1, kind: Pod, metadata: {name: closed$i, labels: {closed: "yes"}}, spec: {restartPolicy: Never, nodeName: $name-worker, enableServiceLinks: false, automountServiceAccountToken: false,
 initContainers: [{name: settle, image: "$name:1", command: [sleep, "20"]}], volumes: [{name: shm, emptyDir: {medium: Memory}}],
 containers: [{name: main, image: "$name-sealed:1", command: [/gb, workload, --public, --audit-json], volumeMounts: [{name: shm, mountPath: /dev/shm, readOnly: true}], securityContext: {runAsUser: 1000, readOnlyRootFilesystem: true}}]}}
Y
for _ in $(seq 120); do [ -n "$(kubectl get pod closed$i -o jsonpath='{.status.containerStatuses[0].state.terminated.exitCode}')" ] && break; sleep 1; done
kubectl logs closed$i -c main >"$out/closed.$i.json"; done
for w in "$DBPW" "$KEYID" "$AWS" "$HF"; do ! grep -rqF -- "$w" "$out" || { echo "a made-up secret was printed by glassbox"; echo "SECRET PRINTED" >>"$out/facts.txt"; }; done
kubectl auth can-i --list --as=system:serviceaccount:default:default >"$out/token-rights.txt" 2>&1 || true
echo "done $net $(grep arch= "$out/facts.txt")"
