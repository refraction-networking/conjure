#!/bin/bash
#
# run-tests.sh: tests for the Conjure Debian packages. Runs as root inside
# the debian:bookworm test image built by packaging/deb/test.sh, with the
# packages in /debs.
#
#   run-tests.sh            package tests (no privileges needed)
#   run-tests.sh --network  conjure-network-setup tests (needs --privileged)
#
# Prints PASS/FAIL/SKIP per check; exits 1 if any check failed.

set -uo pipefail

export DEBIAN_FRONTEND=noninteractive
PASSED=0
FAILED=0
SKIPPED=0

pass() {
    echo "PASS: $*"
    PASSED=$((PASSED + 1))
}
fail() {
    echo "FAIL: $*"
    FAILED=$((FAILED + 1))
}
skip() {
    echo "SKIP: $*"
    SKIPPED=$((SKIPPED + 1))
}
indent() { sed 's/^/    /'; }

# check DESCRIPTION COMMAND...: PASS if COMMAND exits 0, else FAIL and show
# its output.
check() {
    local desc=$1 out
    shift
    if out=$("$@" 2>&1); then
        pass "$desc"
    else
        fail "$desc"
        printf '%s\n' "$out" | indent
    fi
}

# check_not DESCRIPTION COMMAND...: PASS if COMMAND exits non-zero.
check_not() {
    local desc=$1 out
    shift
    if out=$("$@" 2>&1); then
        fail "$desc"
        printf '%s\n' "$out" | indent
    else
        pass "$desc"
    fi
}

finish() {
    echo "summary: $PASSED passed, $FAILED failed, $SKIPPED skipped"
    if [ "$FAILED" -ne 0 ]; then
        exit 1
    fi
    exit 0
}

PKGS="conjure-common conjure-application conjure-registration-server"
UNITS="conjure-network.service conjure-app.service conjure-reg.service"
WANTS=/etc/systemd/system/multi-user.target.wants

deb_of() { ls /debs/"$1"_*.deb; }

is_enabled() { [ -L "$WANTS/$1" ]; }
is_masked() { [ "$(readlink "/etc/systemd/system/$1" 2>/dev/null)" = /dev/null ]; }
pkg_status() { dpkg-query -W -f='${Status}' "$1" 2>/dev/null || echo "not-installed"; }

# --- package metadata ------------------------------------------------------

test_metadata() {
    local pkg deb base version arch v0="" f
    for pkg in $PKGS; do
        deb=$(deb_of "$pkg") || {
            fail "$pkg: .deb present in /debs"
            continue
        }
        base=$(basename "$deb" .deb)
        version=$(dpkg-deb -f "$deb" Version)
        arch=$(dpkg-deb -f "$deb" Architecture)
        [ -n "$v0" ] || v0=$version

        check "$pkg: dpkg-deb --info reads the package" dpkg-deb --info "$deb"
        check "$pkg: dpkg-deb --contents reads the package" dpkg-deb --contents "$deb"
        check "$pkg: Package field is $pkg" test "$(dpkg-deb -f "$deb" Package)" = "$pkg"
        check "$pkg: file name is <pkg>_<version>_<arch>.deb" test "$base" = "${pkg}_${version}_${arch}"
        check "$pkg: Architecture is $(dpkg --print-architecture)" test "$arch" = "$(dpkg --print-architecture)"
        check "$pkg: version $version equals conjure-common's" test "$version" = "$v0"
        check "$pkg: Maintainer is set" test -n "$(dpkg-deb -f "$deb" Maintainer)"
        check "$pkg: Installed-Size is a number" bash -c "[[ \$(dpkg-deb -f '$deb' Installed-Size) =~ ^[0-9]+\$ ]]"
        check "$pkg: all files owned by root/root" \
            bash -c "! dpkg-deb --contents '$deb' | awk '{print \$2}' | grep -v '^root/root\$'"
        check "$pkg: no files outside FHS locations" \
            bash -c "! dpkg-deb --contents '$deb' | awk '{print \$6}' | grep -E '^\./(opt|usr/local|home|srv)/'"

        rm -rf "/tmp/ctrl-$pkg"
        dpkg-deb --control "$deb" "/tmp/ctrl-$pkg"
        for f in postinst prerm postrm; do
            if [ -e "/tmp/ctrl-$pkg/$f" ]; then
                check "$pkg: $f is executable" test -x "/tmp/ctrl-$pkg/$f"
                check "$pkg: $f passes sh -n" sh -n "/tmp/ctrl-$pkg/$f"
            fi
        done
        check "$pkg: md5sums present" test -s "/tmp/ctrl-$pkg/md5sums"
    done

    deb=$(deb_of conjure-application)
    check "conjure-application: depends on conjure-common (= $v0)" \
        bash -c "dpkg-deb -f '$deb' Depends | grep -qF 'conjure-common (= $v0)'"
    for f in redis-server iptables iproute2 libzmq5; do
        check "conjure-application: depends on $f" bash -c "dpkg-deb -f '$deb' Depends | grep -qE '(^|, )$f( |,|\$)'"
    done
    check "conjure-application: conffiles lists rt_tables.d/conjure.conf" \
        grep -qx /etc/iproute2/rt_tables.d/conjure.conf /tmp/ctrl-conjure-application/conffiles
    deb=$(deb_of conjure-registration-server)
    for f in conjure-common libzmq5; do
        check "conjure-registration-server: depends on $f" bash -c "dpkg-deb -f '$deb' Depends | grep -qE '(^|, )$f( |,|\$)'"
    done
    check_not "conjure-registration-server: does not depend on redis-server" \
        bash -c "dpkg-deb -f '$deb' Depends | grep -q redis"
}

# --- installation ------------------------------------------------------------

# conf_lines_ok FILE: every line is empty, a comment, or KEY=VALUE where VALUE
# has no quotes, '$', '`', ';' or spaces (readable by systemd and bash alike).
conf_lines_ok() {
    ! grep -vE '^(#.*|[A-Z][A-Z0-9_]*=[^"'"'"'$`; ]*)?$' "$1"
}

install_debs() {
    # apt resolves the dependencies (redis-server, libzmq5, iptables, ...).
    apt-get install -y --no-install-recommends "$@"
}

test_install() {
    local out
    apt-get update -qq >/dev/null 2>&1 || true
    if out=$(install_debs /debs/conjure-*.deb 2>&1); then
        pass "apt-get install of the three packages"
    else
        fail "apt-get install of the three packages"
        printf '%s\n' "$out" | tail -n 40 | indent
        finish
    fi

    local pkg
    for pkg in $PKGS; do
        check "$pkg: dpkg status is 'install ok installed'" test "$(pkg_status "$pkg")" = "install ok installed"
    done

    local f
    for f in /usr/bin/conjure-application /usr/bin/conjure-registration-server \
        /usr/bin/conjure-genkey /usr/lib/conjure/genkey /usr/lib/conjure/conjure-network-setup; do
        check "file present and executable: $f" test -f "$f" -a -x "$f"
    done
    for f in /lib/systemd/system/conjure-app.service /lib/systemd/system/conjure-network.service \
        /lib/systemd/system/conjure-reg.service /etc/iproute2/rt_tables.d/conjure.conf \
        /usr/share/doc/conjure-common/README.md \
        /usr/share/doc/conjure-common/examples/conjure.conf \
        /usr/share/doc/conjure-common/examples/app_config.toml \
        /usr/share/doc/conjure-common/examples/reg_config.toml \
        /usr/share/doc/conjure-common/examples/phantom_subnets.toml \
        /usr/share/doc/conjure-common/copyright /usr/share/doc/conjure-application/copyright \
        /usr/share/doc/conjure-registration-server/copyright; do
        check "file present: $f" test -f "$f"
    done
    check "directory present: /etc/conjure" test -d /etc/conjure
    check "directory present: /var/lib/conjure" test -d /var/lib/conjure
    check "/etc/conjure is empty after install (nothing configured)" \
        bash -c '[ -z "$(ls -A /etc/conjure)" ]'
    check "no file under /opt/conjure" test ! -e /opt/conjure

    local unit
    for unit in $UNITS; do
        check "$unit enabled on install" is_enabled "$unit"
    done

    check "reg_config.toml example uses /etc/conjure keys" \
        bash -c "grep -q '^dns_private_key_path = \"/etc/conjure/privkey\"' /usr/share/doc/conjure-common/examples/reg_config.toml && grep -q '^zmq_privkey_path = \"/etc/conjure/zmq_privkey\"' /usr/share/doc/conjure-common/examples/reg_config.toml"
    check "conjure.conf example: only comments and plain KEY=VALUE lines" \
        conf_lines_ok /usr/share/doc/conjure-common/examples/conjure.conf
    check "conjure.conf example: bash can source it" \
        bash -c 'set -eu; set -a; . /usr/share/doc/conjure-common/examples/conjure.conf; [ "$CJ_STATION_CONFIG" = /etc/conjure/app_config.toml ]'
    local key
    for key in CJ_STATION_CONFIG CJ_REGISTRAR_CONFIG PHANTOM_SUBNET_LOCATION CJ_PRIVKEY ZMQ_PRIVKEY \
        CJ_CORECOUNT OFFSET IP4_ADDR IP6_ADDR LOG_CLIENT_IP PARSE_GRE_OFFSET; do
        check "conjure.conf example defines $key" grep -q "^$key=" /usr/share/doc/conjure-common/examples/conjure.conf
    done
}

# --- systemd units -----------------------------------------------------------

test_units() {
    local unit out rc bad
    for unit in $UNITS; do
        out=$(systemd-analyze verify --man=no --recursive-errors=no "/lib/systemd/system/$unit" 2>&1)
        rc=$?
        # Messages about other units (redis-server.service, targets of the
        # base image) are not ours to fix; any message naming a conjure unit
        # or file is a failure.
        bad=$(printf '%s\n' "$out" | grep -E 'conjure' || true)
        if [ "$rc" -eq 0 ] && [ -z "$bad" ]; then
            pass "systemd-analyze verify $unit"
        else
            fail "systemd-analyze verify $unit (exit $rc)"
        fi
        if [ -n "$out" ]; then
            printf '%s\n' "$out" | indent
        fi
    done

    check "units: no reference to /opt/conjure, zbalance or conjure-det" \
        bash -c "! grep -E '/opt/conjure|zbalance|conjure-det|sleep' /lib/systemd/system/conjure-*.service"
    for unit in $UNITS; do
        check "$unit: EnvironmentFile=/etc/conjure/conjure.conf" \
            grep -qx 'EnvironmentFile=/etc/conjure/conjure.conf' "/lib/systemd/system/$unit"
        check "$unit: ConditionPathExists=/etc/conjure/conjure.conf" \
            grep -qx 'ConditionPathExists=/etc/conjure/conjure.conf' "/lib/systemd/system/$unit"
    done
}

# --- binaries ----------------------------------------------------------------

# run_capture VAR_OUT VAR_RC COMMAND...: run COMMAND with a timeout.
run_capture() {
    local -n _out=$1 _rc=$2
    shift 2
    _out=$(timeout 30 "$@" 2>&1)
    _rc=$?
}

test_binaries() {
    local b out rc
    for b in /usr/bin/conjure-application /usr/bin/conjure-registration-server /usr/lib/conjure/genkey; do
        check "$b: all shared libraries resolve" bash -c "! ldd '$b' | grep -q 'not found'"
    done

    run_capture out rc /usr/bin/conjure-application -h
    if { [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; } && grep -q -- '-zmq-address' <<<"$out"; then
        pass "conjure-application -h prints usage (exit $rc)"
    else
        fail "conjure-application -h prints usage (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    run_capture out rc env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/conjure-application
    if [ "$rc" -ge 1 ] && [ "$rc" -lt 124 ] && grep -q 'failed to parse app config' <<<"$out"; then
        pass "conjure-application without configuration exits with an error (exit $rc)"
    else
        fail "conjure-application without configuration exits with an error (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    run_capture out rc /usr/bin/conjure-registration-server -h
    if { [ "$rc" -eq 0 ] || [ "$rc" -eq 2 ]; } && grep -q -- '-config' <<<"$out"; then
        pass "conjure-registration-server -h prints usage (exit $rc)"
    else
        fail "conjure-registration-server -h prints usage (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    run_capture out rc env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin /usr/bin/conjure-registration-server
    if [ "$rc" -eq 2 ] && grep -q 'configuration path is a required flag' <<<"$out"; then
        pass "conjure-registration-server without configuration exits with an error (exit $rc)"
    else
        fail "conjure-registration-server without configuration exits with an error (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    run_capture out rc env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin CJ_REGISTRAR_CONFIG=/nonexistent.toml \
        /usr/bin/conjure-registration-server
    if [ "$rc" -ge 1 ] && [ "$rc" -lt 124 ]; then
        pass "conjure-registration-server with a missing config file exits with an error (exit $rc)"
    else
        fail "conjure-registration-server with a missing config file exits with an error (exit $rc)"
        printf '%s\n' "$out" | indent
    fi
}

# --- conjure-genkey ----------------------------------------------------------

test_genkey() {
    local d out z85 hex
    d=$(mktemp -d)
    check "basenc --z85 matches the Z85 test vector" \
        bash -c "[ \"\$(printf '\\x86\\x4f\\xd2\\x6f\\xb5\\x59\\xf7\\x5b' | basenc --z85 -w0)\" = HelloWorld ]"
    check "conjure-genkey --help" conjure-genkey --help

    if out=$(conjure-genkey "$d" 2>&1); then
        pass "conjure-genkey creates a key pair"
    else
        fail "conjure-genkey creates a key pair"
        printf '%s\n' "$out" | indent
        return
    fi
    check "privkey is 64 bytes" test "$(stat -c %s "$d/privkey")" -eq 64
    check "pubkey is 32 bytes" test "$(stat -c %s "$d/pubkey")" -eq 32
    check "privkey mode is 0600" test "$(stat -c %a "$d/privkey")" = 600
    check "pubkey mode is 0644" test "$(stat -c %a "$d/pubkey")" = 644
    check "privkey ends with pubkey" bash -c "cmp -s <(tail -c 32 '$d/privkey') '$d/pubkey'"
    check "private key is clamped for curve25519" \
        bash -c "b=(\$(head -c 32 '$d/privkey' | od -An -v -tu1)); (( (b[0] & 7) == 0 && (b[31] & 128) == 0 && (b[31] & 64) == 64 ))"
    z85=$(sed -n 's/^public key (Z85): //p' <<<"$out")
    hex=$(od -An -v -tx1 "$d/pubkey" | tr -d ' \n')
    check "Z85 public key is 40 characters" test "${#z85}" -eq 40
    check "printed hex matches pubkey" grep -q "public key (hex): $hex" <<<"$out"
    check "--show prints the same Z85 key" bash -c "conjure-genkey --show '$d' | grep -qxF 'public key (Z85): $z85'"
    rm -f "$d/pubkey"
    check "--show derives the key from privkey alone" bash -c "conjure-genkey --show '$d' | grep -qxF 'public key (Z85): $z85'"
    cp "$d/privkey" "$d/privkey.orig"
    check_not "conjure-genkey refuses to overwrite an existing key" conjure-genkey "$d"
    check "refused run left privkey unchanged" cmp -s "$d/privkey" "$d/privkey.orig"
    check "conjure-genkey --force replaces the key" conjure-genkey --force "$d"
    check_not "replaced privkey differs" cmp -s "$d/privkey" "$d/privkey.orig"
    rm -rf "$d"
}

# --- conjure-network-setup (static) ------------------------------------------

test_network_static() {
    local s=/usr/lib/conjure/conjure-network-setup out rc d
    check "conjure-network-setup passes bash -n" bash -n "$s"
    check "conjure-genkey passes bash -n" bash -n /usr/bin/conjure-genkey
    if command -v shellcheck >/dev/null 2>&1; then
        check "shellcheck -S warning conjure-network-setup" shellcheck -S warning "$s"
        check "shellcheck -S warning conjure-genkey" shellcheck -S warning /usr/bin/conjure-genkey
    else
        skip "shellcheck not installed"
    fi
    check "conjure-network-setup --help" "$s" --help

    d=$(mktemp -d)
    out=$(CJ_CONF=/nonexistent CJ_RUN_DIR=$d "$s" start 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ] && grep -q 'cannot read configuration file' <<<"$out" && [ ! -e "$d/network.state" ]; then
        pass "conjure-network-setup start without configuration fails before changing anything"
    else
        fail "conjure-network-setup start without configuration fails before changing anything (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    printf 'CJ_CORECOUNT=4\nOFFSET=0\nIP4_ADDR=\nIP6_ADDR=\n' >"$d/conf"
    out=$("$s" --config "$d/conf" start 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ] && grep -q 'IP4_ADDR is not set' <<<"$out"; then
        pass "conjure-network-setup start with empty IP4_ADDR fails"
    else
        fail "conjure-network-setup start with empty IP4_ADDR fails (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    out=$("$s" --config /usr/share/doc/conjure-common/examples/conjure.conf start 2>&1)
    rc=$?
    if [ "$rc" -ne 0 ] && grep -q 'IP4_ADDR is not set' <<<"$out"; then
        pass "conjure-network-setup refuses the unedited example configuration"
    else
        fail "conjure-network-setup refuses the unedited example configuration (exit $rc)"
        printf '%s\n' "$out" | indent
    fi

    printf 'CJ_CORECOUNT=abc\nIP4_ADDR=192.0.2.1\n' >"$d/conf"
    check_not "conjure-network-setup rejects a non-numeric CJ_CORECOUNT" "$s" --config "$d/conf" start
    check "conjure-network-setup stop with no state and no configuration succeeds" \
        env CJ_CONF=/nonexistent CJ_RUN_DIR="$d" "$s" stop
    rm -rf "$d"
}

# --- upgrade, remove, reinstall, purge ---------------------------------------

# repack_debs SUFFIX OUTDIR: copy the packages with SUFFIX appended to the
# version, to install them as an upgrade.
repack_debs() {
    local suffix=$1 outdir=$2 deb pkg old new tmp
    mkdir -p "$outdir"
    for pkg in $PKGS; do
        deb=$(deb_of "$pkg")
        old=$(dpkg-deb -f "$deb" Version)
        new=$old$suffix
        tmp=$(mktemp -d)
        dpkg-deb -R "$deb" "$tmp/root"
        sed -i "s/^Version: .*/Version: $new/; s/(= $old)/(= $new)/" "$tmp/root/DEBIAN/control"
        dpkg-deb --build --root-owner-group "$tmp/root" "$outdir/${pkg}_${new}_$(dpkg --print-architecture).deb" >/dev/null
        rm -rf "$tmp"
    done
}

test_lifecycle() {
    local out new

    # Administrator configuration that must survive upgrade and removal.
    cp /usr/share/doc/conjure-common/examples/conjure.conf /etc/conjure/conjure.conf
    echo sentinel >/var/lib/conjure/ClientConf
    # The administrator disables the registration server.
    deb-systemd-helper disable conjure-reg.service >/dev/null 2>&1 || systemctl disable conjure-reg.service >/dev/null 2>&1
    check "conjure-reg.service disabled by the administrator" bash -c '! [ -L /etc/systemd/system/multi-user.target.wants/conjure-reg.service ]'

    repack_debs "+upgradetest1" /tmp/upgrade
    if out=$(install_debs /tmp/upgrade/*.deb 2>&1); then
        pass "upgrade to a newer version with apt-get install"
    else
        fail "upgrade to a newer version with apt-get install"
        printf '%s\n' "$out" | tail -n 40 | indent
    fi
    new=$(dpkg-query -W -f='${Version}' conjure-application)
    check "upgraded version installed ($new)" bash -c "[[ '$new' == *+upgradetest1 ]]"
    check "upgrade kept conjure-app.service enabled" is_enabled conjure-app.service
    check "upgrade kept conjure-network.service enabled" is_enabled conjure-network.service
    check "upgrade kept conjure-reg.service disabled" bash -c '! [ -L /etc/systemd/system/multi-user.target.wants/conjure-reg.service ]'
    check "upgrade kept /etc/conjure/conjure.conf" cmp -s /etc/conjure/conjure.conf /usr/share/doc/conjure-common/examples/conjure.conf

    if out=$(apt-get remove -y $PKGS 2>&1); then
        pass "apt-get remove of the three packages"
    else
        fail "apt-get remove of the three packages"
        printf '%s\n' "$out" | tail -n 40 | indent
    fi
    local pkg unit f
    for pkg in $PKGS; do
        check "$pkg: status after remove is 'deinstall ok config-files'" \
            test "$(pkg_status "$pkg")" = "deinstall ok config-files"
    done
    for f in /usr/bin/conjure-application /usr/bin/conjure-registration-server /usr/bin/conjure-genkey \
        /usr/lib/conjure/conjure-network-setup /lib/systemd/system/conjure-app.service \
        /lib/systemd/system/conjure-network.service /lib/systemd/system/conjure-reg.service; do
        check "removed: $f" test ! -e "$f"
    done
    check "remove kept /etc/conjure/conjure.conf" test -f /etc/conjure/conjure.conf
    check "remove kept /var/lib/conjure/ClientConf" test -f /var/lib/conjure/ClientConf
    check "remove kept the conffile /etc/iproute2/rt_tables.d/conjure.conf" test -f /etc/iproute2/rt_tables.d/conjure.conf
    for unit in $UNITS; do
        check "$unit masked after remove" is_masked "$unit"
    done

    if out=$(install_debs /tmp/upgrade/*.deb 2>&1); then
        pass "reinstall after remove"
    else
        fail "reinstall after remove"
        printf '%s\n' "$out" | tail -n 40 | indent
    fi
    for unit in $UNITS; do
        check "$unit unmasked after reinstall" bash -c "! [ \"\$(readlink /etc/systemd/system/$unit)\" = /dev/null ]"
    done
    check "reinstall restored conjure-app.service enabled" is_enabled conjure-app.service
    check "reinstall kept conjure-reg.service disabled" bash -c '! [ -L /etc/systemd/system/multi-user.target.wants/conjure-reg.service ]'

    if out=$(apt-get purge -y $PKGS 2>&1); then
        pass "apt-get purge of the three packages"
    else
        fail "apt-get purge of the three packages"
        printf '%s\n' "$out" | tail -n 40 | indent
    fi
    for pkg in $PKGS; do
        check "$pkg: not installed after purge" \
            bash -c "s=\$(dpkg-query -W -f='\${Status}' $pkg 2>/dev/null); [ -z \"\$s\" ] || [ \"\$s\" = 'unknown ok not-installed' ]"
    done
    check "purge removed /etc/conjure" test ! -e /etc/conjure
    check "purge removed /var/lib/conjure" test ! -e /var/lib/conjure
    check "purge removed /etc/iproute2/rt_tables.d/conjure.conf" test ! -e /etc/iproute2/rt_tables.d/conjure.conf
    check "purge removed /usr/lib/conjure" test ! -e /usr/lib/conjure
    for unit in $UNITS; do
        check "$unit: no enablement symlink after purge" test ! -L "$WANTS/$unit"
        check "$unit: no mask after purge" test ! -L "/etc/systemd/system/$unit"
    done
    check "redis-server and other dependencies stay installed" test "$(pkg_status redis-server)" = "install ok installed"
}

# --- conjure-network-setup (privileged) ----------------------------------------

count_lines() { grep -c -E -e "$1" || true; }

test_network_live() {
    local s=/usr/lib/conjure/conjure-network-setup d out
    apt-get update -qq >/dev/null 2>&1 || true
    if ! out=$(install_debs /debs/conjure-*.deb 2>&1); then
        fail "apt-get install of the three packages"
        printf '%s\n' "$out" | tail -n 40 | indent
        finish
    fi
    if ! ip tuntap add dev cjtest0 mode tun 2>/dev/null; then
        skip "network tests need --privileged (cannot create tun devices)"
        finish
    fi
    ip tuntap del dev cjtest0 mode tun

    d=$(mktemp -d)
    # Three detector workers from tun3, so tun3..tun5 and tun6 for the
    # application. 192.0.2.1 and fd00::1 do not need to be assigned for the
    # rules to be created.
    cat >"$d/conjure.conf" <<'EOF'
CJ_CORECOUNT=3
OFFSET=3
IP4_ADDR=192.0.2.1
IP6_ADDR=[fd00::1]
CJ_ROUTE_TABLE=200
EOF
    sysctl -q -w net.ipv4.conf.all.rp_filter=2
    sysctl -q -w net.ipv4.conf.default.rp_filter=1

    local pass_no
    for pass_no in 1 2; do
        if out=$("$s" --config "$d/conjure.conf" start 2>&1); then
            pass "start (run $pass_no)"
        else
            fail "start (run $pass_no)"
            printf '%s\n' "$out" | indent
        fi
        local n
        for n in 3 4 5 6; do
            check "run $pass_no: tun$n exists and is a tun device" test -r "/sys/class/net/tun$n/tun_flags"
            check "run $pass_no: exactly one rule 'iif tun$n lookup 200|custom'" \
                test "$(ip rule show | count_lines "iif tun$n (lookup|table) (200|custom)")" -eq 1
            check "run $pass_no: rp_filter of tun$n is 0" test "$(sysctl -n "net.ipv4.conf.tun$n.rp_filter")" -eq 0
        done
        check "run $pass_no: tun2 and tun7 not created" test ! -e /sys/class/net/tun2 -a ! -e /sys/class/net/tun7
        check "run $pass_no: route 'local default dev tun3' in table 200" \
            bash -c "ip route show table 200 | grep -qE '^local (default|0\.0\.0\.0/0) dev tun3'"
        check "run $pass_no: 8 IPv4 DNAT rules to 192.0.2.1:41245" \
            test "$(iptables -t nat -S CJ_PREROUTING | count_lines 'DNAT --to-destination 192.0.2.1:41245')" -eq 8
        check "run $pass_no: 8 IPv6 DNAT rules to [fd00::1]:41245" \
            test "$(ip6tables -t nat -S CJ_PREROUTING | count_lines 'DNAT --to-destination \[fd00::1\]:41245')" -eq 8
        check "run $pass_no: 4 IPv4 INPUT accept rules" \
            test "$(iptables -S CJ_INPUT | count_lines '-A CJ_INPUT -i tun[0-9]+ -j ACCEPT')" -eq 4
        check "run $pass_no: one jump PREROUTING -> CJ_PREROUTING" \
            test "$(iptables -t nat -S PREROUTING | count_lines '-j CJ_PREROUTING')" -eq 1
        check "run $pass_no: one jump INPUT -> CJ_INPUT" \
            test "$(iptables -S INPUT | count_lines '-j CJ_INPUT')" -eq 1
        check "run $pass_no: all.rp_filter is 0" test "$(sysctl -n net.ipv4.conf.all.rp_filter)" -eq 0
    done

    check "status runs" "$s" --config "$d/conjure.conf" status

    # Lower the worker count: tun6 is no longer configured.
    sed -i 's/^CJ_CORECOUNT=.*/CJ_CORECOUNT=2/' "$d/conjure.conf"
    check "start after lowering CJ_CORECOUNT" "$s" --config "$d/conjure.conf" start
    check "tun6 (no longer configured) removed" test ! -e /sys/class/net/tun6
    check "rules for tun6 removed" test "$(ip rule show | count_lines 'iif tun6 ')" -eq 0
    check "6 IPv4 DNAT rules after lowering CJ_CORECOUNT" \
        test "$(iptables -t nat -S CJ_PREROUTING | count_lines 'DNAT')" -eq 6

    if out=$("$s" --config "$d/conjure.conf" stop 2>&1); then
        pass "stop"
    else
        fail "stop"
        printf '%s\n' "$out" | indent
    fi
    for n in 3 4 5; do
        check "after stop: tun$n deleted" test ! -e "/sys/class/net/tun$n"
        check "after stop: no rule for tun$n" test "$(ip rule show | count_lines "iif tun$n ")" -eq 0
    done
    check "after stop: CJ_PREROUTING removed (IPv4)" bash -c '! iptables -t nat -n -L CJ_PREROUTING >/dev/null 2>&1'
    check "after stop: CJ_INPUT removed (IPv4)" bash -c '! iptables -n -L CJ_INPUT >/dev/null 2>&1'
    check "after stop: CJ_PREROUTING removed (IPv6)" bash -c '! ip6tables -t nat -n -L CJ_PREROUTING >/dev/null 2>&1'
    check "after stop: no jump left in PREROUTING" test "$(iptables -t nat -S PREROUTING | count_lines CJ_)" -eq 0
    check "after stop: table 200 empty" test -z "$(ip route show table 200 2>/dev/null)"
    check "after stop: all.rp_filter restored to 2" test "$(sysctl -n net.ipv4.conf.all.rp_filter)" -eq 2
    check "after stop: default.rp_filter restored to 1" test "$(sysctl -n net.ipv4.conf.default.rp_filter)" -eq 1
    check "after stop: state file removed" test ! -e /run/conjure/network.state
    check "stop again is a no-op" "$s" --config "$d/conjure.conf" stop

    # A device a process holds open must survive stop. Attach to tun3 by
    # opening it as a persistent device and keeping it attached is not
    # possible from the shell, so check the pre-existing-device path instead:
    # a tun device created before start is used, not recreated.
    ip tuntap add dev tun3 mode tun
    local ifindex
    ifindex=$(cat /sys/class/net/tun3/ifindex)
    check "start with a pre-existing tun3" "$s" --config "$d/conjure.conf" start
    check "pre-existing tun3 kept (same ifindex)" test "$(cat /sys/class/net/tun3/ifindex)" = "$ifindex"
    ip tuntap add dev tun9 mode tap
    sed -i 's/^OFFSET=.*/OFFSET=9/' "$d/conjure.conf"
    check_not "start refuses when a configured name is a tap device" "$s" --config "$d/conjure.conf" start
    sed -i 's/^OFFSET=.*/OFFSET=3/' "$d/conjure.conf"
    check "stop" "$s" --config "$d/conjure.conf" stop
    ip tuntap del dev tun9 mode tap 2>/dev/null || true
    rm -rf "$d"
}

main() {
    if [ "${1:-}" = --network ]; then
        test_network_live
        finish
    fi
    test_metadata
    test_install
    test_units
    test_binaries
    test_genkey
    test_network_static
    test_lifecycle
    finish
}

main "$@"
