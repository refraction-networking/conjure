# Conjure station packages

These packages install the parts of a Conjure station that run next to a
detector host: a program that embeds the Conjure detector (the
`rust_dark_decoy` crate) and owns the network interface. They do not contain
PF_RING, zbalance or the `conjure` detector binary.

- conjure-common: this file, the example configuration, `conjure-genkey`,
  and the directories `/etc/conjure` and `/var/lib/conjure`.
- conjure-application: `/usr/bin/conjure-application`, `conjure-app.service`,
  and `conjure-network.service` (tun devices, policy routing, DNAT rules,
  set up by `/usr/lib/conjure/conjure-network-setup`).
- conjure-registration-server: `/usr/bin/conjure-registration-server` and
  `conjure-reg.service`.

The full guide is docs/external-detector.md in the Conjure repository.

## Files

| Path | Contents |
| --- | --- |
| `/etc/conjure/conjure.conf` | KEY=VALUE settings read by every service and by the detector host |
| `/etc/conjure/app_config.toml` | application configuration (`CJ_STATION_CONFIG`) |
| `/etc/conjure/reg_config.toml` | registration server configuration (`CJ_REGISTRAR_CONFIG`) |
| `/etc/conjure/phantom_subnets.toml` | phantom subnets (`PHANTOM_SUBNET_LOCATION`) |
| `/etc/conjure/privkey`, `/etc/conjure/pubkey` | station key pair (`CJ_PRIVKEY`, `ZMQ_PRIVKEY`) |
| `/etc/conjure/zmq_privkey` | registration server ZMQ key (`zmq_privkey_path` in reg_config.toml) |
| `/var/lib/conjure/ClientConf` | latest ClientConf, read by the registration server (`clientconf_path`) |
| `/var/lib/conjure` | working directory of the services |
| `/run/conjure/network.state` | what conjure-network-setup configured, used by its stop command |

None of the files in `/etc/conjure` are installed by the packages. The
services do not start until `/etc/conjure/conjure.conf` and the service's
TOML file exist. Examples are in `/usr/share/doc/conjure-common/examples/`.

## Setting up a station

    cp /usr/share/doc/conjure-common/examples/conjure.conf /etc/conjure/
    cp /usr/share/doc/conjure-common/examples/app_config.toml /etc/conjure/
    cp /usr/share/doc/conjure-common/examples/phantom_subnets.toml /etc/conjure/
    conjure-genkey /etc/conjure

Then edit `/etc/conjure/conjure.conf`: set `IP4_ADDR` (and `IP6_ADDR` if the
station handles IPv6) to an address of this host, and set `CJ_CORECOUNT` and
`OFFSET` to the detector host's worker count and first tun number. Edit
`phantom_subnets.toml` and `app_config.toml` for the deployment.

    systemctl start conjure-network.service
    systemctl start conjure-app.service

Start the detector host after conjure-network.service. Its unit should have
`Requires=conjure-network.service`, `After=conjure-network.service` and
`After=redis-server.service`.

## Setting up a registration server

    cp /usr/share/doc/conjure-common/examples/conjure.conf /etc/conjure/
    cp /usr/share/doc/conjure-common/examples/reg_config.toml /etc/conjure/
    cp /usr/share/doc/conjure-common/examples/phantom_subnets.toml /etc/conjure/

Put the station private key (used by the DNS registrar) at
`/etc/conjure/privkey`, create the registration server's own ZMQ key with
`conjure-genkey` in a temporary directory and move its `privkey` to
`/etc/conjure/zmq_privkey`, put the current ClientConf at
`/var/lib/conjure/ClientConf`, and list the Z85 public key of every station
(`conjure-genkey --show DIR`) in `station_pubkeys`. Then:

    systemctl start conjure-reg.service

## Keys

`conjure-genkey [DIR]` writes `DIR/privkey` (64 bytes: private key, then
public key; mode 0600) and `DIR/pubkey` (32 bytes). It prints the public key
in hex and in Z85. The Z85 form is what a registration server lists in
`station_pubkeys` and what a station lists as `pubkey` for a registration
server in `app_config.toml`. `conjure-genkey --show DIR` prints the public
key of an existing key pair.

## Removal

`apt remove` stops and masks the services and keeps `/etc/conjure` and
`/var/lib/conjure`. `apt purge conjure-common` deletes `/etc/conjure` and
`/var/lib/conjure`, including the private keys and the ClientConf stored
there. Copy them elsewhere first if you need them.
