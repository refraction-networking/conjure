# Debian packages

This directory builds Debian bookworm packages of the Conjure station
application, the registration server and the host network setup. They are
meant for hosts where another program embeds the Conjure detector; see
[docs/external-detector.md](../../docs/external-detector.md). The PF_RING
detector, zbalance and `on-reboot.sh` are not packaged.

## Packages

| Package | Contents | Depends on |
| --- | --- | --- |
| conjure-common | `/etc/conjure/` and `/var/lib/conjure/` directories; examples in `/usr/share/doc/conjure-common/examples/` (`conjure.conf`, `app_config.toml`, `reg_config.toml`, `phantom_subnets.toml`); `/usr/bin/conjure-genkey` and `/usr/lib/conjure/genkey`; README | libc6, coreutils (>= 8.31) |
| conjure-application | `/usr/bin/conjure-application`; `conjure-app.service`; `conjure-network.service` and `/usr/lib/conjure/conjure-network-setup`; `/etc/iproute2/rt_tables.d/conjure.conf` (conffile, names table 200 "custom") | conjure-common (same version), libzmq5, libc6, redis-server, iptables, iproute2, procps |
| conjure-registration-server | `/usr/bin/conjure-registration-server`; `conjure-reg.service` | conjure-common (same version), libzmq5, libc6 |

The library dependencies (libc6, libzmq5) and their minimum versions come
from `dpkg-shlibdeps` at build time.

redis-server is a hard dependency of conjure-application: the application
connects to redis at `localhost:6379`
(`pkg/station/lib/detector_channel.go`) and the detector to
`redis://127.0.0.1/` (`src/sessions.rs`). Neither address is configurable, so
redis must run on the station host. The registration server does not use
redis.

## Building

Builds run in Docker; the host needs only Docker with BuildKit (the default
since Docker 23) and git.

    packaging/deb/build.sh

This builds `docker/Dockerfile.deb` with `--target debs` and writes
`dist/<package>_<version>_<arch>.deb`. The packages are built for the
architecture of the Docker daemon (the Go programs use cgo and libzmq, so
there is no cross-compilation). The script removes older `conjure-*.deb`
files from `dist/` first.

The version is `0.1.0+git<YYYYmmddHHMMSS>.<short sha>`, from the UTC commit
time and hash of HEAD, with `.dirty` appended when tracked files have
uncommitted changes. Environment variables:

| Variable | Meaning |
| --- | --- |
| `PACKAGE_VERSION` | use this version instead |
| `DEB_MAINTAINER` | Maintainer field, `Name <email>` (default `Conjure packagers <root@localhost>`) |
| `DIST` | output directory (default `dist` in the repository) |
| `DOCKER` | docker command (default `docker`) |
| `DOCKER_BUILD_ARGS` | extra arguments for `docker build` |

The Dockerfile can also be used directly, from a checkout:

    docker build -f docker/Dockerfile.deb --target debs \
        --build-arg PACKAGE_VERSION=0.1.0+dev \
        --output type=local,dest=dist .

or from another repository with a git URL as the build context:

    docker build -f docker/Dockerfile.deb --target debs \
        --build-arg PACKAGE_VERSION=0.1.0+git20261218000000.abcdef0 \
        --output type=local,dest=dist \
        'https://github.com/refraction-networking/conjure.git#<ref>'

The Dockerfile uses only the build context and public images and modules
(`golang:1.23.1-bookworm`, Debian packages, Go modules); it needs no secrets.
Without `PACKAGE_VERSION` the version is `0.1.0+dev`. The build context is
limited by `docker/Dockerfile.deb.dockerignore`.

Inside the image, `packaging/deb/build-debs.sh` assembles each package tree
and runs `dpkg-deb --build --root-owner-group`. The control files and
maintainer scripts in `packaging/deb/<package>/` are written by hand; there is
no debhelper.

## Testing

    packaging/deb/test.sh

builds the packages (or uses `DEBS_DIR=<dir>`), installs them with apt in a
clean `debian:bookworm` container, and checks the package metadata, the
installed files, `systemd-analyze verify` of each unit, that the programs
start and fail cleanly without configuration, `conjure-genkey`, the network
setup script's argument and configuration checks, an upgrade, removal,
reinstallation and purge. It prints one PASS, FAIL or SKIP line per check and
exits non-zero on any failure. It works with a remote Docker daemon.

With `CONJURE_TEST_PRIVILEGED=1` it also runs `conjure-network-setup start`,
`start` again, a configuration change and `stop` in a `--privileged`
container and checks the tun devices, rules, routes, iptables chains and
sysctls inside that container's network namespace.

## Install, upgrade and remove

| Action | Effect |
| --- | --- |
| install | Units are enabled but not started. They have `ConditionPathExists=` on `/etc/conjure/conjure.conf` (and the service's TOML file), so nothing runs, now or at boot, until the host is configured. |
| upgrade | Enablement is left as the administrator set it. A running `conjure-app` or `conjure-reg` is restarted (`try-restart`). An active `conjure-network` is reloaded, which re-applies the rules and keeps the tun devices, so a running detector host is not disturbed. |
| remove | The services are stopped (`conjure-network` stop removes its rules and routes and deletes the tun devices that no process has open) and masked, so they cannot start while the package is removed. Whether they were enabled is remembered and restored on reinstallation. `/etc/conjure`, `/var/lib/conjure` and the `rt_tables.d` conffile are kept. |
| purge | Enablement state and masks are removed. Purging conjure-common deletes `/etc/conjure` and `/var/lib/conjure`, including private keys and ClientConf. Purging conjure-application deletes `/run/conjure`. |

The maintainer scripts use `deb-systemd-helper` and `deb-systemd-invoke`
(init-system-helpers) with the same logic debhelper generates, except that
nothing is started on installation. Start and stop actions are skipped when
systemd is not running (containers, chroots).
