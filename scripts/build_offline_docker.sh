#!/usr/bin/env bash
# =============================================================================
# Build the HEAVEN offline Docker image and save it as a loadable tarball.
#
# Produces a self-contained, air-gapped Linux image: the lean online image plus
# the full scanner toolchain (nuclei, ffuf, sqlmap, searchsploit, semgrep), the
# Playwright browser, SecLists, the real CVSS model, and HEAVEN_OFFLINE=1 baked
# in. The result is `docker save | gzip`-ed so it can be carried to an air-gapped
# host and `docker load`-ed with no registry.
#
# By default Ollama is NOT in the image (large, host-owned): the container reaches
# the host's Ollama at host.docker.internal. Pass --with-ollama to bake the ~1.6 GB
# Linux Ollama runtime into the image for a fully self-contained offline container
# (provide a model at run time with -v ~/.ollama:/home/heaven/.ollama).
#
# Usage:  scripts/build_offline_docker.sh [--tag NAME] [--out FILE] [--load-only] [--with-ollama]
# =============================================================================
set -euo pipefail
REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

ARCH="$(uname -m)"; case "$ARCH" in x86_64|amd64) ARCH=amd64 ;; arm64|aarch64) ARCH=arm64 ;; esac
TAG="heaven-offline:${ARCH}"
OUT=""
SAVE=1
WITH_OLLAMA=0
while [ $# -gt 0 ]; do
  case "$1" in
    --tag) TAG="$2"; shift 2 ;;
    --out) OUT="$2"; shift 2 ;;
    --load-only) SAVE=0; shift ;;
    --with-ollama) WITH_OLLAMA=1; shift ;;
    -h|--help) grep -E '^#( |$)' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done
OUT="${OUT:-$REPO_ROOT/dist/heaven-offline-docker-${ARCH}.tar.gz}"

log() { printf '\033[36m[docker]\033[0m %s\n' "$*"; }
command -v docker >/dev/null 2>&1 || { echo "docker not found" >&2; exit 1; }

if [ ! -f data/models/NVD_model.pkl ]; then
  printf '\033[33m[docker] WARN:\033[0m data/models/NVD_model.pkl missing; the image will carry the base stub model. Run `heaven download-model` or `heaven train-model` first for real CVSS scoring.\n' >&2
fi

log "1/3 building the online base image (heaven:offline-base)"
docker build -t heaven:offline-base -f Dockerfile .

log "2/3 layering the offline toolchain -> $TAG"
[ "$WITH_OLLAMA" = "1" ] && log "    including the in-image Ollama runtime (--with-ollama; adds ~1.6 GB)"
docker build -t "$TAG" -f Dockerfile.offline \
  --build-arg BASE=heaven:offline-base --build-arg WITH_OLLAMA="$WITH_OLLAMA" .

if [ "$SAVE" = "1" ]; then
  log "3/3 saving -> $OUT"
  mkdir -p "$(dirname "$OUT")"
  docker save "$TAG" | gzip > "$OUT"
  log "saved $(du -h "$OUT" | cut -f1) to $OUT"
else
  log "3/3 --load-only: image $TAG is in the local daemon (not saved)"
fi

LOAD_HINT=""
[ "$SAVE" = "1" ] && LOAD_HINT="Carry $(basename "$OUT") to the air-gapped host, then:
      gunzip -c $(basename "$OUT") | docker load"
cat <<EOF

[docker] Offline image ready: $TAG
  ${LOAD_HINT:-Run it directly:}
      docker run --rm -p 8443:8443 \\
        --add-host=host.docker.internal:host-gateway \\
        -e HEAVEN_OLLAMA_HOST=http://host.docker.internal:11434 \\
        $TAG
  The web UI + API come up on http://localhost:8443 ; HEAVEN_OFFLINE=1 is baked in.
  (On Linux without Docker Desktop, --add-host maps host.docker.internal to the host
   so the container's AI layers reach your host Ollama.)
EOF
