#!/usr/bin/env bash
# Disposable hosted CI runner only. No external cluster or cloud credentials.
set -euo pipefail
[[ ${GITHUB_ACTIONS:-} == true && ${RUNNER_ENVIRONMENT:-} == github-hosted ]]
work=$(mktemp -d)
export KUBECONFIG="$work/config"
cluster="dispatch-${GITHUB_RUN_ID}-${GITHUB_RUN_ATTEMPT}"
trap 'kind delete cluster --name "$cluster"' EXIT
kind create cluster --name "$cluster" --wait 180s --config=- <<'KIND'
kind: Cluster
apiVersion: kind.x-k8s.io/v1alpha4
nodes:
- role: control-plane
- role: worker
- role: worker
KIND
[[ $(kubectl config current-context) == "kind-$cluster" ]]
kubectl wait --for=condition=Ready nodes --all --timeout=120s
docker pull python:3.12-slim
image=$(docker image inspect python:3.12-slim --format '{{index .RepoDigests 0}}')
[[ $image =~ ^(docker.io/library/)?python@sha256:[a-f0-9]{64}$ ]]
echo "Resolved runtime image $image"
kubectl create namespace dispatch
kubectl label namespace dispatch pod-security.kubernetes.io/enforce=restricted
k() { kubectl -n dispatch "$@"; }
k create configmap source --from-file=gate_core.py --from-file=governance.py --from-file=llm_controls.py --from-file=providers.py --from-file=enterprise_runtime.py --from-file=admin/dispatch_probe.py
k apply -f - <<YAML
apiVersion: apps/v1
kind: Deployment
metadata:
  name: probe
spec:
  replicas: 2
  selector:
    matchLabels: {app: probe}
  template:
    metadata:
      labels: {app: probe}
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        seccompProfile: {type: RuntimeDefault}
      affinity:
        podAntiAffinity:
          requiredDuringSchedulingIgnoredDuringExecution:
          - labelSelector:
              matchLabels: {app: probe}
            topologyKey: kubernetes.io/hostname
      containers:
      - name: probe
        image: $image
        command: ["python","-B","/app/dispatch_probe.py","serve"]
        securityContext:
          allowPrivilegeEscalation: false
          readOnlyRootFilesystem: true
          capabilities: {drop: ["ALL"]}
        readinessProbe:
          exec:
            command: ["python","-B","/app/dispatch_probe.py"]
          periodSeconds: 5
          timeoutSeconds: 3
        volumeMounts:
        - {name: source, mountPath: /app, readOnly: true}
      volumes:
      - name: source
        configMap: {name: source}
YAML
k rollout status deployment/probe --timeout=180s
pod_on() { k get pods -l app=probe --field-selector "spec.nodeName=$1" -o jsonpath='{.items[0].metadata.name}'; }
a="$cluster-worker"
b="$cluster-worker2"
one=$(pod_on "$a")
two=$(pod_on "$b")
[[ -n $one && -n $two && $one != "$two" ]]
probe() { k exec "$1" -- python -B /app/dispatch_probe.py; }
probe "$one"
probe "$two"
docker stop -t 10 "$a"
[[ $(docker inspect -f '{{.State.Running}}' "$a") == false ]]
kubectl wait --for=condition=Ready=false "node/$a" --timeout=8s || \
  kubectl wait --for=condition=Ready=Unknown "node/$a" --timeout=100s
probe "$two"
echo SECOND_WORKER_DISPATCH_VERIFIED
docker start "$a"
kubectl wait --for=condition=Ready "node/$a" --timeout=180s
k rollout status deployment/probe --timeout=180s
probe "$(pod_on "$a")"
probe "$(pod_on "$b")"
echo BOTH_WORKERS_RECOVERED
