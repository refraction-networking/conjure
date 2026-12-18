#!/bin/bash
#
# test.sh: build the Conjure Debian packages and test them in a clean
# debian:bookworm container.
#
#   packaging/deb/test.sh
#
# Works with a remote Docker daemon (DOCKER_HOST): nothing from the working
# tree is bind-mounted. The packages come back from the build with
# "--output type=local", and go to the daemon again as the build context of a
# small test image.
#
# Environment:
#   DEBS_DIR                 Test the conjure-*.deb files in this directory
#                            instead of building them.
#   CONJURE_TEST_PRIVILEGED  Set to 1 to also run conjure-network-setup for
#                            real in a --privileged container (it creates
#                            tun devices, rules and iptables chains inside
#                            the container's network namespace).
#   DOCKER                   Docker command (default: docker).
#   PACKAGE_VERSION, DEB_MAINTAINER, DOCKER_BUILD_ARGS: passed to build.sh.
#
# Prints one PASS/FAIL/SKIP line per check and exits non-zero if any check
# failed.

set -euo pipefail

here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DOCKER=${DOCKER:-docker}
PRIVILEGED=${CONJURE_TEST_PRIVILEGED:-0}

work=$(mktemp -d)
image=conjure-deb-test:$$
cleanup() {
    rm -rf "$work"
    $DOCKER image rm -f "$image" >/dev/null 2>&1 || true
}
trap cleanup EXIT

if [ -n "${DEBS_DIR:-}" ]; then
    echo "== using packages from $DEBS_DIR"
    mkdir -p "$work/ctx/debs"
    cp "$DEBS_DIR"/conjure-*.deb "$work/ctx/debs/"
else
    echo "== building packages"
    DIST=$work/dist "$here/build.sh"
    mkdir -p "$work/ctx/debs"
    cp "$work/dist"/conjure-*.deb "$work/ctx/debs/"
fi

n=$(find "$work/ctx/debs" -name 'conjure-*.deb' | wc -l)
if [ "$n" -ne 3 ]; then
    echo "FAIL: expected 3 packages, found $n"
    exit 1
fi

cp "$here/test/Dockerfile" "$here/test/run-tests.sh" "$work/ctx/"

echo "== building test image"
DOCKER_BUILDKIT=1 $DOCKER build -q -t "$image" "$work/ctx" >/dev/null

rc=0
echo "== package tests (unprivileged container)"
$DOCKER run --rm "$image" /run-tests.sh || rc=1

if [ "$PRIVILEGED" = 1 ]; then
    echo "== network setup tests (privileged container)"
    $DOCKER run --rm --privileged "$image" /run-tests.sh --network || rc=1
else
    echo "SKIP: network setup tests (set CONJURE_TEST_PRIVILEGED=1 to run them in a --privileged container)"
fi

if [ "$rc" -eq 0 ]; then
    echo "== RESULT: PASS"
else
    echo "== RESULT: FAIL"
fi
exit "$rc"
