#!/usr/bin/env bash
# A fresh, local kind cluster with disposable credentials. Never use the
# current kubectl context, including on the failure path.
set -euo pipefail
chart=${1:?chart archive or directory}
image=${2:?image repository and tag already loaded into Docker}
scratch=$(mktemp -d)
export KUBECONFIG="$scratch/kubeconfig"
cluster="hodor-upgrade-$(basename "$scratch" | tr '[:upper:].' '[:lower:]-')"
cleanup() {
  status=$?
  if [[ $status != 0 && -s "$KUBECONFIG" ]]; then
    kubectl -n hodor get pods,jobs || true
    kubectl -n hodor logs job/hodor-migration --all-containers --tail=50 || true
  fi
  kind delete cluster --name "$cluster"
  rm -r "$scratch"
}
trap cleanup EXIT
kind create cluster --name "$cluster" --image kindest/node:v1.37.0 --wait 120s
kind load docker-image "$image" --name "$cluster"
kubectl create namespace hodor
kubectl -n hodor apply -f deploy/install/helm/evaluation.yaml
kubectl -n hodor rollout status statefulset/hodor-evaluation-database --timeout=180s
settings=(--namespace hodor --wait --timeout 5m
  --set-string "image.repository=${image%:*}" --set-string "image.tag=${image##*:}"
  --set image.pullPolicy=Never --set publicUrl=https://login.example.com
  --set secret.name=hodor-evaluation --set worker.replicas=1)
helm install hodor "$chart" "${settings[@]}" --set server.replicas=1
uid=$(kubectl -n hodor get deployment hodor-server -o jsonpath='{.metadata.uid}')
helm upgrade hodor "$chart" "${settings[@]}" --set server.replicas=2 --set mcp.enabled=true
kubectl -n hodor rollout status deployment/hodor-server --timeout=180s
kubectl -n hodor rollout status deployment/hodor-worker --timeout=180s
test "$uid" = "$(kubectl -n hodor get deployment hodor-server -o jsonpath='{.metadata.uid}')"
test "$(kubectl -n hodor get deployment hodor-server -o jsonpath='{.status.readyReplicas}')" = 2
test "$(kubectl -n hodor get deployment hodor-server -o jsonpath='{.spec.template.spec.containers[0].env[?(@.name=="HODOR_MCP_ENABLED")].value}')" = true
