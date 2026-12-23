#!/usr/bin/env bash
# Tests the exit status and the cluster name of ci/e2e/run.sh, with stand-ins
# for every command that would reach a cluster or the network.
set -euo pipefail

repo="$(cd "$(dirname "$0")/.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"

cat >"$work/bin/stub" <<'EOS'
#!/usr/bin/env bash
name="${0##*/}"
case "$name $*" in
  "kind create"*) [ "$FAULT" != create ] || exit 1 ;;
  "kind delete"*) echo "delete ${KIND_CLUSTER_NAME:-kind}" >>"$LOG" ;;
  "git rev-parse"*) echo 0000000 ;;
  "python3 -c"*) echo v1.0.0 ;;
  "kubectl -n rustfs port-forward"*) [ "$FAULT" != forward ] || exit 1; exec sleep 30 ;;
  "curl "*"-X PUT"*) [ "$FAULT" != upload ] || exit 22 ;;
  "curl "*e2e-smoke/hello)
    [ "$FAULT" != forward ] || exit 7
    [ "$FAULT" = body ] && echo wrong || echo "hello rustfs" ;;
esac
case "$name" in cat | python3 | helm) [ -t 0 ] || /bin/cat >/dev/null ;; esac
exit 0
EOS
chmod +x "$work/bin/stub"
for name in kind git python3 kubectl helm curl make docker jq; do
  ln -s stub "$work/bin/$name"
done

mkdir -p "$work/repo/ci/e2e"
cp "$repo/ci/e2e/run.sh" "$work/repo/ci/e2e/"
printf '#!/usr/bin/env bash\ncat >/dev/null\n' >"$work/repo/ci/e2e/preload-images.sh"
chmod +x "$work/repo/ci/e2e/preload-images.sh"
mkdir -p "$work/repo/bootstrap/rendered" "$work/repo/platform/platform-versions"
: >"$work/repo/bootstrap/rendered/argocd.yaml"
: >"$work/repo/platform/platform-versions/values.yaml"

export PATH="$work/bin:$PATH" KIND="$work/bin/kind" LOG="$work/log"
unset KIND_CLUSTER_NAME GENESIS_REF KEEP_CLUSTER RUNTIME_IMAGES_OUT

failed=0
check() { # fault, expected: zero or nonzero, the clusters it must delete
  local status=0
  : >"$LOG"
  FAULT="$1" "$work/repo/ci/e2e/run.sh" </dev/null >"$work/out" 2>&1 || status=$?
  if { [ "$2" = zero ] && [ "$status" -eq 0 ]; } || { [ "$2" = nonzero ] && [ "$status" -ne 0 ]; }; then
    echo "ok   $1: exit $status"
  else
    echo "FAIL $1: exit $status, expected $2"; tail -5 "$work/out"; failed=1
  fi
  if [ "$(sort -u "$LOG")" != "$3" ]; then
    echo "FAIL $1: '$(cat "$LOG")', expected '$3'"; failed=1
  fi
}

own='delete kube-platform-e2e'
check none zero "$own"
# A create that fails may mean that the cluster is another run's.
check create nonzero ''
check upload nonzero "$own"
check body nonzero "$own"
check forward nonzero "$own"
KIND_CLUSTER_NAME=of-the-caller check none zero 'delete of-the-caller'
exit "$failed"
