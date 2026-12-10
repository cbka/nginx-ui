#!/bin/sh
set -eu
case "${1:-}" in --execute) ;; *) echo 'Prepared only; coordinator grants serial build slot.'; exit 0;; esac
: "${RUNTIME_BASE:?Supply immutable production runtime image digest}"
case "$RUNTIME_BASE" in *@sha256:*) ;; *) echo 'Runtime base must use a digest' >&2; exit 1;; esac
available=$(awk '/MemAvailable:/ {print $2}' /proc/meminfo)
[ "$available" -ge 12582912 ] || { echo 'Need 4GiB build capacity plus 8GiB reserve' >&2; exit 1; }
root=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
grep -Eq '^[0-9a-f]{64}  nginx-1\.30\.9\.tar\.gz$' "$root/nginx.sha256"
image=${NGINX_IMAGE:-codex/nginx-ui-security:nginx-1.30.9}
context=$(mktemp -d)
run_id="nginx1309-20261210-$$"
name="codex-$run_id"
cleanup() {
 docker rm -f "$name" >/dev/null 2>&1 || true
 for cid in $(docker ps -aq --filter "label=codex.build.run=$run_id"); do docker rm -f "$cid" >/dev/null 2>&1 || true; done
 rm -rf "$context"
}
trap cleanup EXIT HUP INT TERM
for file in build-in-container.sh compile.py nginx.sha256 sources.sha256 module-sources.lock Dockerfile divert-overlay.sh; do cp "$root/$file" "$context/$file"; done
timeout --signal=TERM --kill-after=30 2400 docker run --rm --name "$name" --memory=4g --memory-swap=4g --cpus=2 --pids-limit=256 \
 --label codex.task=security-maintenance-20261210 --label "codex.build.run=$run_id" --entrypoint sh \
 -e "BUILD_UID=$(id -u)" -e "BUILD_GID=$(id -g)" -v "$context:/out" "$RUNTIME_BASE" /out/build-in-container.sh
rm -rf "$context/sources" "$context/nginx-1.30.9.tar.gz"
DOCKER_BUILDKIT=0 timeout --signal=TERM --kill-after=30 600 docker build --rm --force-rm --memory=4g --memory-swap=4g --cpu-period=100000 --cpu-quota=200000 \
 --build-arg "RUNTIME_BASE=$RUNTIME_BASE" --build-arg "BUILD_RUN=$run_id" --label codex.task=security-maintenance-20261210 -t "$image" "$context"
