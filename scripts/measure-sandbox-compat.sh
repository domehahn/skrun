#!/bin/sh
# usage: scripts/measure-sandbox-compat.sh [out.md]
# Measures whether skrun's production Linux backend (bubblewrap) works inside a container runtime, per configuration (ADP-E05-R020).
# For every row of the matrix below it runs, in a fresh container with that runtime and those flags:
#   1. a bwrap probe with the namespaces skrun unshares (--unshare-all, --proc, --dev), and
#   2. skrun's own runtime test binary (internal/runtime: breakout, rlimit, secret-delivery, pin and evaluation tests against the real backend).
# A row is COMPATIBLE only if the probe succeeds AND no test fails AND no test skips because bwrap cannot start ("bubblewrap cannot start").
# The script only measures. It changes no default: a row that needs a relaxation is reported as such and is not a supported configuration.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
OUT=${1:-}
RUN=${ADP_TEST_RUN_ID:-$(basename "$0" .sh)-$$}
IMG=skrun-sandbox-compat
BASE=${SKRUN_COMPAT_BASE:-ubuntu:24.04}   # e.g. mirror.gcr.io/library/ubuntu:24.04 when Docker Hub rate-limits
WORK=$(mktemp -d)
chmod 755 "$WORK"   # the hardened rows run as uid 1500
trap 'rm -rf "$WORK"' EXIT
LABELS="--label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral"

cat >"$WORK/Dockerfile" <<'EOF'
ARG BASE
FROM $BASE
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends bubblewrap util-linux python3 >/dev/null && rm -rf /var/lib/apt/lists/* \
 && useradd -u 1500 -m runner && bwrap --version
EOF
docker build -q $LABELS --build-arg BASE="$BASE" -t $IMG "$WORK" >/dev/null
(cd "$ROOT" && CGO_ENABLED=0 go test -c -o "$WORK/runtime.test" ./internal/runtime)

# ADP's sandbox flags (adp/sandbox.py): non-root, no capabilities, no-new-privileges, read-only root, no network.
HARD="--user 1500:1500 --cap-drop ALL --security-opt no-new-privileges --read-only --network none"
# label | runtime | extra docker flags | relaxation compared with the hardened row
MATRIX='runc-hardened|runc||none
runc-hardened-unconfined|runc|--security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined|seccomp, AppArmor and masked /proc paths disabled
runc-linux-test|runc|SKIP_HARD --security-opt seccomp=unconfined --security-opt apparmor=unconfined --security-opt systempaths=unconfined --cap-add SYS_ADMIN --network none|root, CAP_SYS_ADMIN, seccomp, AppArmor, masked /proc paths (scripts/linux-test.sh)
runsc-hardened|runsc||none
runsc-hardened-root|runsc|SKIP_HARD --cap-drop ALL --security-opt no-new-privileges --read-only --network none|root user inside gVisor
runsc-hardened-sysadmin|runsc|--cap-add SYS_ADMIN|CAP_SYS_ADMIN (gVisor-emulated)
runsc-hardened-seccomp-unconfined|runsc|--security-opt seccomp=unconfined|in-sandbox OCI seccomp profile off (gVisor keeps its own host seccomp filter)'

row() { # label runtime flags
  label=$1 rt=$2 flags=$3
  base=$HARD
  case "$flags" in SKIP_HARD*) base=""; flags=${flags#SKIP_HARD} ;; esac
  # shellcheck disable=SC2086
  docker run --rm $LABELS --runtime="$rt" $base $flags -v "$WORK:/m:ro" --tmpfs /tmp:rw,exec,size=256m -e HOME=/tmp -w /tmp $IMG sh -c '
    echo "id: $(id)"
    bwrap --unshare-all --die-with-parent --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
      --proc /proc --dev /dev -- /bin/true 2>&1; echo "probe rc=$?"
    /m/runtime.test -test.count=1 -test.v 2>&1; echo "tests rc=$?"' >"$WORK/$label.log" 2>&1 || true
}

printf '| configuration | runtime | relaxation vs. ADP sandbox flags | bwrap probe | runtime tests (pass/fail/skip) | sandbox-unavailable skips | result |\n'
printf '|---|---|---|---|---|---|---|\n'
echo "$MATRIX" | while IFS='|' read -r label rt flags relax; do
  row "$label" "$rt" "$flags"
  log="$WORK/$label.log"
  probe=$(grep -q '^probe rc=0' "$log" && echo ok || echo refused)
  p=$(grep -c '^--- PASS' "$log" || true); f=$(grep -c '^--- FAIL' "$log" || true); s=$(grep -c '^--- SKIP' "$log" || true)
  u=$(grep -c 'bubblewrap cannot start' "$log" || true)
  res=INCOMPATIBLE
  [ "$probe" = ok ] && [ "$f" = 0 ] && [ "$u" = 0 ] && grep -q '^tests rc=0' "$log" && res=COMPATIBLE
  printf '| %s | %s | %s | %s | %s/%s/%s | %s | %s |\n' "$label" "$rt" "$relax" "$probe" "$p" "$f" "$s" "$u" "$res"
  [ -n "$OUT" ] && cp "$log" "$OUT.$label.log"
done | tee ${OUT:+"$OUT"}
echo "runsc: $(runsc --version 2>/dev/null | head -1 || echo 'not on PATH')  docker: $(docker version --format '{{.Server.Version}}')  kernel: $(uname -r)  skrun: $(git -C "$ROOT" rev-parse HEAD)"
