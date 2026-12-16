#!/bin/sh
# usage: scripts/linux-test.sh [go test args]   (default ./...)
# Runs the test suite on Linux in a container with the privileges bubblewrap needs (seccomp/apparmor unconfined, SYS_ADMIN), so the real sandbox tests
# (resource limits, evaluation mode) run instead of being skipped. Builds the skrun-linux-test image on first use.
set -e
ROOT=$(cd "$(dirname "$0")/.." && pwd)
RUN=${ADP_TEST_RUN_ID:-$(basename "$0" .sh)-$$}
[ $# -eq 0 ] && set -- ./...
if ! docker image inspect skrun-linux-test >/dev/null 2>&1; then
  docker build -q --label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral -t skrun-linux-test -f "$ROOT/scripts/Dockerfile.linux-test" "$ROOT/scripts" >/dev/null
fi
tar -C "$ROOT" --exclude .git --exclude .agents --exclude .claude --exclude .agentic --exclude .github --exclude .codex -c . | docker run --rm -i --label adp.test.project=adp --label adp.test.run-id=$RUN --label adp.test.lifecycle=ephemeral --security-opt seccomp=unconfined --security-opt apparmor=unconfined \
  --security-opt systempaths=unconfined --cap-add SYS_ADMIN --pids-limit 4096 --memory 6g \
  skrun-linux-test sh -c 'mkdir /src && tar -x -C /src 2>/dev/null && cd /src && go test -count=1 "$@"' sh "$@"
