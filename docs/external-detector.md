# Running Conjure with an external detector host

In the standard deployment the Conjure detector is a separate program
(`conjure`, built from `detect.c` and the Rust crate) that reads packets from
PF_RING through `zbalance_ipc`. This document describes the other deployment:
the detector is embedded in another program, called the detector host here,
which owns the network interface and calls the detector for every frame it
receives. The ECH refraction DPDK station is such a program.

On a detector-host station, Conjure's application, registration server and
host network setup are installed from Debian packages. Building and package
details are in [packaging/deb/README.md](../packaging/deb/README.md).

## What runs

| Component | Standard deployment | With a detector host |
| --- | --- | --- |
| PF_RING, NIC driver setup, hugepages | `on-reboot.sh`, `zbalance.service` | not used; the detector host owns the NIC |
| `zbalance_ipc` | `zbalance.service` | not used |
| detector | `conjure` binary, `conjure-det.service` | inside the detector host |
| ZMQ proxy of the detectors (`ipc://@detector`, `ipc://@detector-workers`) | `conjure` binary | inside the detector host |
| tun devices, policy routing, DNAT rules | `on-reboot.sh` | `conjure-network.service` (package conjure-application) |
| application | `/opt/conjure/bin/application`, `conjure-app.service` | `/usr/bin/conjure-application`, `conjure-app.service` (package conjure-application) |
| redis | installed by hand | `redis-server` (dependency of conjure-application) |
| registration server | `/opt/conjure/bin/registration-server` | `/usr/bin/conjure-registration-server`, `conjure-reg.service` (package conjure-registration-server); usually on its own host |

## What the detector host does

The detector host links the `rust_dark_decoy` crate (this repository's
Rust library) and uses its embedding API (`src/embed.rs`). Toward the rest of
Conjure it must behave exactly like the `conjure` binary:

- It runs `CJ_CORECOUNT` detector workers. Every received frame goes to one
  worker, by flow, so that all packets of a connection reach the same worker.
- It binds the ZMQ proxy: a socket at `ipc://@detector-workers` that the
  workers publish registrations to, forwarded to a PUB socket at
  `ipc://@detector`. The application subscribes to `ipc://@detector`; the
  example `app_config.toml` lists it in `connect_sockets` with
  `type = "NULL"`. These are abstract Unix sockets, which exist per network
  namespace: the detector host and conjure-application must run in the same
  network namespace.
- Worker `i` (counting from 0) opens tun device `tun<OFFSET + i>` and
  brings it up. It writes the packets of connections to registered phantom
  addresses into that device. This needs CAP_NET_ADMIN.
- Each worker subscribes to the redis channel `dark_decoy_map` on
  `127.0.0.1:6379`, where the application publishes validated registrations.
  The address is fixed in the crate, and the detector fails to start if redis
  is not reachable, so redis must be running on the same host first.
- It reads its settings from `/etc/conjure/conjure.conf`, normally through
  `EnvironmentFile=` in its systemd unit:

| Key | Use in the detector host |
| --- | --- |
| `CJ_STATION_CONFIG` | path of `app_config.toml`; the detector reads `detector_filter_list` from it |
| `CJ_PRIVKEY` | station private key file (64 bytes) or directory of key files |
| `CJ_CORECOUNT` | number of workers; must equal the number of workers the detector host runs |
| `OFFSET` | number of the first tun device |
| `LOG_CLIENT_IP` | `true` to log client addresses |
| `PARSE_GRE_OFFSET` | bytes of outer headers before the IP header (0 for a plain tap; for example 42 for ERSPAN) |

How the detector host gets frames from the NIC, how it assigns cores, and
how it logs are its own business. Conjure only needs the behavior above.

## Tun devices

conjure-network.service runs `/usr/lib/conjure/conjure-network-setup start`,
which creates `CJ_CORECOUNT + 1` tun devices:

- `tun<OFFSET>` to `tun<OFFSET + CJ_CORECOUNT - 1>`: one per detector worker.
- `tun<OFFSET + CJ_CORECOUNT>`: used by conjure-application itself, which
  writes into it to set up DNAT state for DTLS connections
  (`pkg/dtls/dnat/dnat.go`). `on-reboot.sh` creates this extra device too.

For example, with `CJ_CORECOUNT=4` and `OFFSET=0`: tun0 to tun3 for the
workers, tun4 for the application.

The devices are created persistent (`ip tuntap add`), as `on-reboot.sh` does
today. A program that opens a tun device by name with the `TUNSETIFF` ioctl
attaches to an existing persistent device instead of creating a new one, and
the device remains when that program exits. So the setup is done once, the
detector host and the application attach to the prepared devices, and they
can restart without losing anything.

For each device, conjure-network-setup also:

- sets `net.ipv4.conf.tunN.rp_filter=0` (and `all` and `default`), so that
  reverse path filtering does not drop the injected packets. The per-device
  sysctl exists only while the device exists.
- adds the policy rule `iif tunN lookup 200` (table 200 is named `custom` by
  `/etc/iproute2/rt_tables.d/conjure.conf`). Rules match the device by name
  and do not need it to exist.
- adds iptables and ip6tables rules in the chains `CJ_PREROUTING` (nat) and
  `CJ_INPUT` (filter): TCP and UDP from `tunN` are DNATed to
  `IP4_ADDR:41245` (and `[IP6_ADDR]:41245`), where the application listens,
  and accepted on input. These also match by name.

It adds one route, `local 0.0.0.0/0 dev tun<OFFSET> table 200`, which needs
the device to exist. (`on-reboot.sh` tries to add the route for every device
but only the first succeeds; the result is the same.) It raises
`net.netfilter.nf_conntrack_tcp_timeout_last_ack` to 90 seconds as
`on-reboot.sh` does.

`start` is idempotent: existing tun devices are kept, rules are rebuilt
without duplicates. `reload` is the same as `start`. `stop` removes the rules
and the route, restores the `rp_filter` values that were in place before the
first `start`, and deletes the tun devices that no process has open. A device
that the detector host still has open cannot be deleted; it is left in place
with a warning.

### Start order

conjure-network.service must run before the detector host starts. If the
detector host starts first, its `TUNSETIFF` creates non-persistent devices.
conjure-network-setup adopts them, but they disappear when the detector host
exits, and the route in table 200 goes with `tun<OFFSET>`. The devices the
detector host creates on its next start get `rp_filter=0` from the `default`
setting and match the rules by name, but the route is missing until
conjure-network-setup runs again. The detector host's unit should therefore
contain:

    [Unit]
    Requires=conjure-network.service
    After=conjure-network.service
    Wants=redis-server.service
    After=redis-server.service

    [Service]
    EnvironmentFile=/etc/conjure/conjure.conf

With `Requires=`, stopping conjure-network.service (for example when
conjure-application is removed) stops the detector host first. A package
upgrade does not: it reloads conjure-network.service instead of restarting it.

The resulting order at boot is:

1. redis-server.service
2. conjure-network.service (tun devices, rules)
3. the detector host (attaches to `tun<OFFSET>`..., binds `ipc://@detector`)
4. conjure-app.service (attaches to `tun<OFFSET + CJ_CORECOUNT>`, connects
   to `ipc://@detector` and redis)

conjure-app.service has `Requires=` and `After=conjure-network.service` and
`After=redis-server.service`. It does not need to be ordered against the
detector host: ZMQ reconnects until `ipc://@detector` exists.

## Installation

Build the packages (see [packaging/deb/README.md](../packaging/deb/README.md))
and install them with apt so that dependencies are resolved:

    apt install ./conjure-common_*.deb ./conjure-application_*.deb

Install `conjure-registration-server` as well if the station runs its own
registration server.

Installation enables the units but starts nothing. They do not start, now or
at boot, until `/etc/conjure/conjure.conf` and the service's TOML file exist.

## Configuration

1. Copy the examples:

        cp /usr/share/doc/conjure-common/examples/conjure.conf /etc/conjure/
        cp /usr/share/doc/conjure-common/examples/app_config.toml /etc/conjure/
        cp /usr/share/doc/conjure-common/examples/phantom_subnets.toml /etc/conjure/

2. Create the station key pair, or copy an existing `privkey` (and `pubkey`)
   into `/etc/conjure` with mode 0600:

        conjure-genkey /etc/conjure

   It prints the public key in Z85; registration servers list that string in
   `station_pubkeys`.

3. Edit `/etc/conjure/conjure.conf`:
   - `CJ_CORECOUNT`: the detector host's worker count.
   - `OFFSET`: the detector host's first tun number. Leave 0 unless another
     program uses tun0 and up.
   - `IP4_ADDR`: an IPv4 address assigned to a regular interface of this host
     (not the tap interface and not 127.0.0.1). `IP6_ADDR`: likewise for
     IPv6, or empty.
   - `LOG_CLIENT_IP`, `PARSE_GRE_OFFSET` as needed.

   The file is a plain KEY=VALUE file without quotes, so systemd and bash read
   it the same way. Keys of the PF_RING deployment (`CJ_CLUSTER_ID`,
   `CJ_COREBASE`, `CJ_QUEUE_OFFSET`, `PF_DRIVER`, `ZBALANCE_*` and so on) are
   not used.

4. Edit `/etc/conjure/phantom_subnets.toml` for the deployment's phantom
   subnets, and `/etc/conjure/app_config.toml` (`connect_sockets` for the
   registration servers, `enable_v6`, blocklists, `log_level`). Keep the
   `ipc://@detector` entry in `connect_sockets`. Leave `privkey_path` and
   `zmq_privkey_path` empty to use `CJ_PRIVKEY` and `ZMQ_PRIVKEY` from
   conjure.conf.

5. Start the services:

        systemctl start conjure-network.service
        systemctl start <detector host unit>
        systemctl start conjure-app.service

Paths compared with the `/opt/conjure` deployment:

| Before | Now |
| --- | --- |
| `/opt/conjure/sysconfig/conjure.conf`, `/var/lib/conjure/conjure.conf` | `/etc/conjure/conjure.conf` |
| `/var/lib/conjure/app_config.toml` | `/etc/conjure/app_config.toml` |
| `/var/lib/conjure/reg_config.toml` | `/etc/conjure/reg_config.toml` |
| `/var/lib/conjure/phantom_subnets.toml` | `/etc/conjure/phantom_subnets.toml` |
| `/var/lib/conjure/privkey` | `/etc/conjure/privkey` |
| `/var/lib/conjure/ClientConf` | unchanged |
| `/opt/conjure/bin/application` | `/usr/bin/conjure-application` |
| `/opt/conjure/bin/registration-server` | `/usr/bin/conjure-registration-server` |
| `on-reboot.sh` (tun and iptables part) | `/usr/lib/conjure/conjure-network-setup` |

Do not run `on-reboot.sh` on the same host: it deletes and recreates the tun
devices, which fails while the detector host has them open.

## Checking that it works

Service state and logs:

    systemctl status conjure-network conjure-app redis-server
    journalctl -u conjure-network -u conjure-app -b

conjure-network logs a line such as
`conjure-network-setup: configured tun0 tun1 tun2 tun3 tun4 (route table 200, DNAT to 192.0.2.10 port 41245)`.
The application logs little at the default `log_level = "error"`. With
`log_level = "info"` in app_config.toml (reload with
`systemctl reload conjure-app`), it logs `ZMQ connected to ipc://@zmq-proxy`
at startup and periodic statistics lines, including `zmq-stats:` with the
number of registrations received over ZMQ.

Network setup:

    /usr/lib/conjure/conjure-network-setup status

lists the devices with their packet counters, the policy rules, table 200
and the iptables chains. `iptables -t nat -L CJ_PREROUTING -v -n` shows
per-rule packet counters: they grow when the detector forwards connections.

Tun devices: `ip -s link show tun0` shows the packets written into a worker's
device. Every worker device should be UP while the detector host runs. TX
counters grow when the detector injects packets of registered connections.

Redis: each detector worker subscribes to `dark_decoy_map`, so

    redis-cli -h 127.0.0.1 PUBSUB NUMSUB dark_decoy_map

should report `CJ_CORECOUNT` subscribers while the detector host runs.
`redis-cli -h 127.0.0.1 SUBSCRIBE dark_decoy_map` prints a message each time
the application publishes a registration.

ZMQ: `ss -xlp | grep detector` shows the abstract sockets `@detector` and
`@detector-workers` bound by the detector host, and `ss -xp | grep detector`
shows the application connected to `@detector`.

Application: `ss -ltnup 'sport = :41245'` shows conjure-application
listening on port 41245, the DNAT target.

## Limitations

- One station per host: the packages read one `/etc/conjure/conjure.conf`,
  and conjure-network-setup owns the `CJ_PREROUTING` and `CJ_INPUT` chains.
- As in `on-reboot.sh`, only IPv4 has a policy rule and route for the tun
  devices; IPv6 has the DNAT and input rules only.
- Redis must be local: both the application and the detector use fixed
  localhost addresses.
