#!/bin/bash
#
# build-debs.sh: assemble the Conjure Debian packages from built binaries.
#
# Runs inside the build image of docker/Dockerfile.deb (Debian, with dpkg-dev).
# Uses plain dpkg-deb; no debhelper.
#
#   build-debs.sh --src DIR --bindir DIR --outdir DIR --version VERSION
#                 [--maintainer "Name <email>"]
#
# --src     the repository checkout (for packaging/ and example configs)
# --bindir  directory containing conjure-application,
#           conjure-registration-server and genkey
# --outdir  where to write <package>_<version>_<arch>.deb

set -euo pipefail

PROG=build-debs.sh
die() {
    printf '%s: error: %s\n' "$PROG" "$*" >&2
    exit 1
}

SRC=""
BINDIR=""
OUTDIR=""
VERSION=""
MAINTAINER="Conjure packagers <root@localhost>"

while [ $# -gt 0 ]; do
    case "$1" in
    --src) SRC=$2; shift 2 ;;
    --bindir) BINDIR=$2; shift 2 ;;
    --outdir) OUTDIR=$2; shift 2 ;;
    --version) VERSION=$2; shift 2 ;;
    --maintainer) MAINTAINER=$2; shift 2 ;;
    *) die "unknown argument: $1" ;;
    esac
done

[ -n "$SRC" ] && [ -d "$SRC" ] || die "--src DIR is required"
[ -n "$BINDIR" ] && [ -d "$BINDIR" ] || die "--bindir DIR is required"
[ -n "$OUTDIR" ] || die "--outdir DIR is required"
[ -n "$VERSION" ] || die "--version VERSION is required"
[[ $VERSION =~ ^[0-9][A-Za-z0-9.+~]*$ ]] ||
    die "invalid version '$VERSION' (digits first, then letters, digits, '.', '+', '~'; no '-')"
maintainer_re='^[^<>]+ <[^<>[:space:]]+>$'
[[ $MAINTAINER =~ $maintainer_re ]] ||
    die "invalid maintainer '$MAINTAINER' (expected 'Name <email>')"

PKGDIR=$SRC/packaging
for f in conjure-application conjure-registration-server genkey; do
    [ -x "$BINDIR/$f" ] || die "$BINDIR/$f is missing"
done

ARCH=$(dpkg --print-architecture)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT
mkdir -p "$OUTDIR"

# shlibs_depends FILE...: print the shared library dependencies of the given
# ELF files as a Depends value, using dpkg-shlibdeps.
shlibs_depends() {
    local dir=$WORK/shlibdeps out
    mkdir -p "$dir/debian"
    # dpkg-shlibdeps wants a debian/control to exist.
    printf 'Source: conjure\n\nPackage: conjure\nArchitecture: any\n' >"$dir/debian/control"
    if out=$(cd "$dir" && dpkg-shlibdeps -O "$@" 2>"$dir/stderr"); then
        sed -n 's/^shlibs:Depends=//p' <<<"$out"
    else
        cat "$dir/stderr" >&2
        die "dpkg-shlibdeps failed for $*"
    fi
}

# sed_escape STRING: escape STRING for the replacement part of s|...|...|.
sed_escape() {
    printf '%s' "$1" | sed -e 's/[\\&|]/\\&/g'
}

# join_depends PART...: join the non-empty arguments with ", ".
join_depends() {
    local out="" part
    for part in "$@"; do
        [ -n "$part" ] || continue
        out=${out:+$out, }$part
    done
    printf '%s\n' "$out"
}

# install_doc ROOT PACKAGE: install the copyright file every package needs.
install_doc() {
    local root=$1 pkg=$2
    install -d "$root/usr/share/doc/$pkg"
    {
        echo "Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"
        echo "Upstream-Name: conjure"
        echo "Source: https://github.com/refraction-networking/conjure"
        echo
        echo "Files: *"
        echo "Copyright: Refraction Networking contributors"
        echo "License: Apache-2.0"
        echo
        echo "License: Apache-2.0"
        echo " On Debian systems the full text of the Apache License, Version 2.0 is in"
        echo " /usr/share/common-licenses/Apache-2.0."
    } >"$root/usr/share/doc/$pkg/copyright"
}

# finish_package ROOT PACKAGE DEPENDS: write DEBIAN/, then build the .deb.
finish_package() {
    local root=$1 pkg=$2 depends=$3 tmpl=$PKGDIR/deb/$2 size f

    install -d -m 0755 "$root/DEBIAN"
    for f in postinst prerm postrm; do
        if [ -f "$tmpl/$f" ]; then
            install -m 0755 "$tmpl/$f" "$root/DEBIAN/$f"
        fi
    done
    if [ -f "$tmpl/conffiles" ]; then
        install -m 0644 "$tmpl/conffiles" "$root/DEBIAN/conffiles"
        while read -r f; do
            [ -n "$f" ] || continue
            [ -f "$root$f" ] || die "$pkg: conffile $f is not in the package"
        done <"$tmpl/conffiles"
    fi

    (cd "$root" && find . -path ./DEBIAN -prune -o -type f -printf '%P\0' |
        LC_ALL=C sort -z | xargs -0 -r md5sum) >"$root/DEBIAN/md5sums"
    chmod 0644 "$root/DEBIAN/md5sums"

    size=$(du -sk --exclude=DEBIAN "$root" | cut -f1)
    sed -e "s|@VERSION@|$(sed_escape "$VERSION")|g" \
        -e "s|@ARCH@|$(sed_escape "$ARCH")|g" \
        -e "s|@MAINTAINER@|$(sed_escape "$MAINTAINER")|g" \
        -e "s|@INSTALLED_SIZE@|$size|g" \
        -e "s|@DEPENDS@|$(sed_escape "$depends")|g" \
        "$tmpl/control" >"$root/DEBIAN/control"
    chmod 0644 "$root/DEBIAN/control"
    if grep -q '@[A-Z_]*@' "$root/DEBIAN/control"; then
        die "$pkg: unsubstituted placeholder in control"
    fi

    find "$root" -type d -exec chmod 0755 {} +
    dpkg-deb --build --root-owner-group "$root" "$OUTDIR/${pkg}_${VERSION}_${ARCH}.deb" >/dev/null
    echo "built $OUTDIR/${pkg}_${VERSION}_${ARCH}.deb"
}

# install_sed SRC DEST EXPR...: copy SRC to DEST applying each sed expression,
# failing if an expression changes nothing (the source file has drifted).
install_sed() {
    local src=$1 dest=$2 expr
    shift 2
    cp "$src" "$dest"
    for expr in "$@"; do
        cp "$dest" "$WORK/sed.before"
        sed -i -e "$expr" "$dest"
        if cmp -s "$dest" "$WORK/sed.before"; then
            die "sed expression '$expr' did not change $src"
        fi
    done
    chmod 0644 "$dest"
}

# --- conjure-common ---------------------------------------------------------

pkg=conjure-common
root=$WORK/$pkg
install -d -m 0755 "$root/etc/conjure" "$root/var/lib/conjure" \
    "$root/usr/bin" "$root/usr/lib/conjure" \
    "$root/usr/share/doc/$pkg/examples"
install -m 0755 "$BINDIR/genkey" "$root/usr/lib/conjure/genkey"
install -m 0755 "$PKGDIR/scripts/conjure-genkey" "$root/usr/bin/conjure-genkey"
install -m 0644 "$PKGDIR/deb/$pkg/README.md" "$root/usr/share/doc/$pkg/README.md"
ex=$root/usr/share/doc/$pkg/examples
install -m 0644 "$PKGDIR/examples/conjure.conf" "$ex/conjure.conf"
install -m 0644 "$PKGDIR/examples/phantom_subnets.toml" "$ex/phantom_subnets.toml"
# The application example is used as it is: its key paths are empty, so the
# application falls back to CJ_PRIVKEY and ZMQ_PRIVKEY from conjure.conf.
install -m 0644 "$SRC/cmd/application/app_config.toml" "$ex/app_config.toml"
install_sed "$SRC/cmd/registration-server/reg_config.toml" "$ex/reg_config.toml" \
    's|^dns_private_key_path = .*|dns_private_key_path = "/etc/conjure/privkey"|' \
    's|^zmq_privkey_path = .*|zmq_privkey_path = "/etc/conjure/zmq_privkey"|'
grep -q '^clientconf_path = "/var/lib/conjure/ClientConf"$' "$ex/reg_config.toml" ||
    die "reg_config.toml: clientconf_path is no longer /var/lib/conjure/ClientConf; update packaging"
install_doc "$root" "$pkg"
shlibs=$(shlibs_depends "$root/usr/lib/conjure/genkey")
finish_package "$root" "$pkg" "$(join_depends "$shlibs" "coreutils (>= 8.31)")"

# --- conjure-application ----------------------------------------------------

pkg=conjure-application
root=$WORK/$pkg
install -d -m 0755 "$root/usr/bin" "$root/usr/lib/conjure" "$root/lib/systemd/system" \
    "$root/etc/iproute2/rt_tables.d"
install -m 0755 "$BINDIR/conjure-application" "$root/usr/bin/conjure-application"
install -m 0755 "$PKGDIR/scripts/conjure-network-setup" "$root/usr/lib/conjure/conjure-network-setup"
install -m 0644 "$PKGDIR/systemd/conjure-app.service" "$root/lib/systemd/system/conjure-app.service"
install -m 0644 "$PKGDIR/systemd/conjure-network.service" "$root/lib/systemd/system/conjure-network.service"
install -m 0644 "$PKGDIR/iproute2/conjure.conf" "$root/etc/iproute2/rt_tables.d/conjure.conf"
install_doc "$root" "$pkg"
shlibs=$(shlibs_depends "$root/usr/bin/conjure-application")
finish_package "$root" "$pkg" "$(join_depends "conjure-common (= $VERSION)" "$shlibs" \
    "redis-server" "iptables" "iproute2" "procps")"

# --- conjure-registration-server --------------------------------------------

pkg=conjure-registration-server
root=$WORK/$pkg
install -d -m 0755 "$root/usr/bin" "$root/lib/systemd/system"
install -m 0755 "$BINDIR/conjure-registration-server" "$root/usr/bin/conjure-registration-server"
install -m 0644 "$PKGDIR/systemd/conjure-reg.service" "$root/lib/systemd/system/conjure-reg.service"
install_doc "$root" "$pkg"
shlibs=$(shlibs_depends "$root/usr/bin/conjure-registration-server")
finish_package "$root" "$pkg" "$(join_depends "conjure-common (= $VERSION)" "$shlibs")"
