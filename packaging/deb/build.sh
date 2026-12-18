#!/bin/bash
#
# build.sh: build the Conjure Debian packages with docker/Dockerfile.deb.
#
#   packaging/deb/build.sh
#
# Environment:
#   PACKAGE_VERSION  Package version. Default: 0.1.0+git<UTC commit time
#                    YYYYmmddHHMMSS>.<short sha>, with ".dirty" appended when
#                    tracked files have uncommitted changes.
#   DEB_MAINTAINER   Maintainer field, "Name <email>".
#   DIST             Output directory (default: <repo>/dist). Existing
#                    conjure-*.deb files in it are removed first.
#   DOCKER           Docker command (default: docker).
#   DOCKER_BUILD_ARGS Extra arguments for "docker build" (word-split).
#
# The packages are built for the architecture of the Docker daemon.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
repo=$(cd "$here/../.." && pwd)
DIST=${DIST:-$repo/dist}
DOCKER=${DOCKER:-docker}

compute_version() {
    local ts sha dirty=""
    git -C "$repo" rev-parse --git-dir >/dev/null 2>&1 || {
        echo "0.1.0+dev"
        return
    }
    ts=$(TZ=UTC git -C "$repo" log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S)
    sha=$(git -C "$repo" rev-parse --short HEAD)
    git -C "$repo" update-index -q --refresh >/dev/null 2>&1 || true
    if ! git -C "$repo" diff-index --quiet HEAD --; then
        dirty=".dirty"
    fi
    echo "0.1.0+git${ts}.${sha}${dirty}"
}

version=${PACKAGE_VERSION:-$(compute_version)}
echo "package version: $version"

build_args=(--build-arg "PACKAGE_VERSION=$version")
if [ -n "${DEB_MAINTAINER:-}" ]; then
    build_args+=(--build-arg "DEB_MAINTAINER=$DEB_MAINTAINER")
fi
# shellcheck disable=SC2206
extra_args=(${DOCKER_BUILD_ARGS:-})

mkdir -p "$DIST"
rm -f "$DIST"/conjure-*.deb

DOCKER_BUILDKIT=1 $DOCKER build \
    -f "$repo/docker/Dockerfile.deb" \
    --target debs \
    "${build_args[@]}" \
    ${extra_args[@]+"${extra_args[@]}"} \
    --output "type=local,dest=$DIST" \
    "$repo"

shopt -s nullglob
debs=("$DIST"/conjure-*_"${version}"_*.deb)
if [ ${#debs[@]} -ne 3 ]; then
    echo "build.sh: expected 3 packages for version $version in $DIST, found ${#debs[@]}" >&2
    ls -l "$DIST" >&2
    exit 1
fi
ls -l "${debs[@]}"
