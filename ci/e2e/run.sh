#!/usr/bin/env bash
# Build a kind cluster the way a node's genesis does, point Argo CD at this
# commit and check that the platform syncs and comes up healthy. See ci/README.md.
# Set KEEP_CLUSTER=1 to leave the cluster behind.
set -euo pipefail

cd "$(dirname "$0")/../.."

pinned() {
  python3 -c "import sys, yaml; print(yaml.safe_load(open(sys.argv[1]))[sys.argv[2]])" "$1" "$2"
}
kind_version="$(pinned ci/e2e/versions.yaml kindVersion)"
kind_node_version="$(pinned ci/e2e/versions.yaml kindNodeVersion)"

revision="$(git rev-parse HEAD)"
k8s="$(pinned platform/platform-versions/values.yaml k8sVersion)"
case "$k8s" in "${kind_node_version%.*}".*) ;; *)
  echo "kindest/node $kind_node_version is not on the minor of k8sVersion $k8s"
  exit 1 ;;
esac

tmp="$(mktemp -d)"
# Its own kubeconfig, so no kubectl call here can reach another cluster.
export KUBECONFIG="$tmp/kubeconfig"
kind_bin="${KIND:-$tmp/kind}"
# Its own name, so create, load, export and delete reach no other kind cluster.
# A caller that runs several at once gives each run a name.
export KIND_CLUSTER_NAME="${KIND_CLUSTER_NAME:-kube-platform-e2e}"
created=
port_forward=

report_state() {
  kubectl get applications -n argocd || true
  kubectl get pods -A -o wide | awk 'NR == 1 || $4 != "Completed" && split($3, r, "/") && r[1] != r[2]' || true
  kubectl get events -A --field-selector type=Warning --sort-by=.lastTimestamp | tail -50 || true
  "$kind_bin" export logs kind-logs >/dev/null || true
}

cleanup() {
  status=$?
  [ -z "$port_forward" ] || kill "$port_forward" 2>/dev/null || true
  [ "$status" -eq 0 ] || report_state
  [ -z "$created" ] || [ "${KEEP_CLUSTER:-0}" = 1 ] || "$kind_bin" delete cluster >/dev/null 2>&1 || true
  rm -rf "$tmp"
  exit "$status"
}
trap cleanup EXIT

if [ -z "${KIND:-}" ]; then
  base="https://github.com/kubernetes-sigs/kind/releases/download/${kind_version}"
  (cd "$tmp" && curl -sSfLO "$base/kind-linux-amd64" -O "$base/kind-linux-amd64.sha256sum" \
    && sha256sum -c kind-linux-amd64.sha256sum && install kind-linux-amd64 kind)
fi
"$kind_bin" create cluster --config ci/e2e/kind-config.yaml \
  --image "kindest/node:${kind_node_version}" --wait 0s
created=1

# What a node's first boot installs before Argo CD takes over: Cilium and Argo CD
# as plain manifests. With GENESIS_REF set, at that commit's versions (Cilium
# and the Argo CD chart), so a version bump is tested as the upgrade it is on
# every cluster. The Argo CD values always come from this tree, because older
# commits keep them elsewhere. kind's own
# local-path provisioner goes, so the platform's is the only one.
genesis_versions="$tmp/genesis-versions.yaml"
if [ -n "${GENESIS_REF:-}" ]; then
  git cat-file -e "$GENESIS_REF^{commit}" 2>/dev/null || git fetch -q --depth 1 origin "$GENESIS_REF"
  git show "$GENESIS_REF:platform/platform-versions/values.yaml" > "$genesis_versions"
else
  cp platform/platform-versions/values.yaml "$genesis_versions"
fi
version() { pinned "$genesis_versions" "$1"; }
helm template cilium cilium --repo https://helm.cilium.io/ \
    --version "$(version ciliumVersion)" \
    --namespace kube-system --include-crds -f ci/e2e/genesis-cilium.yaml \
  | kubectl apply --server-side -f - >/dev/null
kubectl wait --for=condition=Ready node --all --timeout=5m
kubectl delete storageclass standard
kubectl delete clusterrole local-path-provisioner-role
kubectl delete clusterrolebinding local-path-provisioner-bind
kubectl delete namespace local-path-storage --wait=false
# Argo CD is installed as a node's first boot installs it: the render in
# bootstrap/rendered/argocd.yaml, applied server-side. The Application then takes
# it over. The runner hands the images to the node, so a rate-limited registry
# cannot fail the run. The images of this commit's version are loaded too,
# because the takeover upgrades to them. See ci/e2e/preload-images.sh.
argocd_boot=bootstrap/rendered/argocd.yaml
if [ -n "${GENESIS_REF:-}" ]; then
  make boot-renders PLATFORM_VERSIONS="$genesis_versions" BOOT_RENDER_DIR="$tmp/genesis-renders" >/dev/null
  argocd_boot="$tmp/genesis-renders/argocd.yaml"
fi
cat "$argocd_boot" bootstrap/rendered/argocd.yaml | KIND="$kind_bin" ci/e2e/preload-images.sh
kubectl apply --server-side --force-conflicts -f "$argocd_boot" >/dev/null
kubectl -n argocd rollout status deployment,statefulset --timeout=5m

# Argo CD fetches the commit from GitHub itself, which serves it from the
# PR's merge ref even when the PR comes from a fork.
python3 ci/e2e/point-at-commit.py ci/clusters/kind.yaml "$revision" | kubectl apply -f -

# The RustFS Application reads its root keys through a store that ci/e2e/ makes,
# from a Secret of random values. The store needs External Secrets' CRDs, so
# wait for them; its webhook may need a few tries.
# kubectl wait fails with an accessor error while the new CRD has no status yet, so retry it.
kubectl wait --for=create crd/clustersecretstores.external-secrets.io --timeout=10m
for _ in $(seq 60); do kubectl wait --for=condition=Established crd/clustersecretstores.external-secrets.io --timeout=5s >/dev/null 2>&1 && break; sleep 2; done
for _ in $(seq 60); do kubectl apply -f ci/e2e/rustfs-store.yaml >/dev/null 2>&1 && break; sleep 5; done
kubectl apply -f ci/e2e/rustfs-store.yaml >/dev/null
kubectl -n rustfs-e2e create secret generic rustfs-root   --from-literal=access-key="e2e$(openssl rand -hex 6)"   --from-literal=secret-key="$(openssl rand -hex 20)"

# Fails as soon as something is known to be broken; the timeout is only the
# backstop for a hang.
python3 ci/e2e/wait.py 600

# The health rule that makes a sync wave wait for the child Applications before it.
python3 ci/e2e/application_health.py

# RustFS serves the S3 API with the keys External Secrets made.
# Create a bucket, put one object and get it back, as the consumer's bucket Job does.
# No client image: curl signs the S3 requests itself, so the candidate adds no image to scan.
kubectl -n rustfs port-forward service/rustfs 19000:9000 >/dev/null &
port_forward=$!
rustfs_key="$(kubectl -n rustfs get secret rustfs-credentials -o jsonpath='{.data.RUSTFS_ACCESS_KEY}' | base64 -d)"
rustfs_secret="$(kubectl -n rustfs get secret rustfs-credentials -o jsonpath='{.data.RUSTFS_SECRET_KEY}' | base64 -d)"
s3() { curl -sSf --retry 10 --retry-all-errors --retry-connrefused --user "$rustfs_key:$rustfs_secret" --aws-sigv4 aws:amz:us-east-1:s3 "$@"; }
s3 -X PUT http://localhost:19000/e2e-smoke
s3 -X PUT --data "hello rustfs" http://localhost:19000/e2e-smoke/hello
test "$(s3 http://localhost:19000/e2e-smoke/hello)" = "hello rustfs"

# Cilium's load balancer, Traefik serving the platform's wildcard certificate
# (trusted through the platform CA, which signed it: the install is fresh, so
# the wildcard was issued from that CA), and the platform's route to Argo CD.
kubectl -n cert-manager get secret platform-ca -o jsonpath='{.data.ca\.crt}' | base64 -d > "$tmp/ca.crt"
ip="$(kubectl -n traefik get service traefik -o jsonpath='{.status.loadBalancer.ingress[0].ip}')"
curl -sSf --retry 5 --retry-all-errors --cacert "$tmp/ca.crt" \
  --resolve "argocd.kind.test:443:$ip" https://argocd.kind.test/healthz

# What the platform's own monitoring says once it's up: a scrape target that's
# down or a rule that's true from the start.
python3 ci/e2e/alerts.py 180

# The images the containers report, digest included, for the promotion record
# (ci/promotion_record.py).
if [ -n "${RUNTIME_IMAGES_OUT:-}" ]; then
  mkdir -p "$(dirname "$RUNTIME_IMAGES_OUT")"
  kubectl get pods -A -o json | jq '[.items[].status
      | ((.containerStatuses // []) + (.initContainerStatuses // []) + (.ephemeralContainerStatuses // []))[]
      | {image, imageID}] | unique' > "$RUNTIME_IMAGES_OUT"
fi
