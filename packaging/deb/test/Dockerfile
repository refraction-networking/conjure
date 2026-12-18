# Test image for the Conjure Debian packages; built by packaging/deb/test.sh
# from a temporary context containing debs/ and run-tests.sh.
FROM debian:bookworm

ENV DEBIAN_FRONTEND=noninteractive

# systemd: systemd-analyze verify and unit enablement.
# shellcheck: optional style check of the shell scripts.
# policy-rc.d: keep package scripts (redis-server's) from starting daemons.
RUN printf '#!/bin/sh\nexit 101\n' > /usr/sbin/policy-rc.d \
    && chmod 0755 /usr/sbin/policy-rc.d \
    && apt-get update \
    && apt-get install -y --no-install-recommends systemd \
    && (apt-get install -y --no-install-recommends shellcheck || true)

COPY debs/ /debs/
COPY run-tests.sh /run-tests.sh
RUN chmod 0755 /run-tests.sh
