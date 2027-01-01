ffbs-mesh-vpn-parker
======================

This is the core package of [gluon-parker](https://github.com/ffbs/gluon-parker),
a Gluon fork that uses routing between the nodes 
(aka. Router devices) and the infrastructure. 
It is currently in use at Freifunk Braunschweig. 
Other communities are interested in adopting it as well.

This package installs the `nodeconfig` and `noderoute` services together
with a set of new firewall-rules.

The core services are:

* **Nodeconfig**:
  This service downloads and validates a node configuration from
  the concentrators and applies it.
* **Noderoute**:
  The service automatically chooses a default route from the available
  Wireshark concentrator connections.

They have their corresponding services in `/etc/init.d/` and write to `logread`.
This package also takes care of generating the WireGuard Keypair for the node.

Noderoute
---------

`parker/tunnels.lua` has the rules for usable tunnels:
the last handshake is less than 180 seconds old, and `parker-sites` does not report "no site up".

`noderoute` logs changes and errors only.
When the state changes, it logs one line, for example:

    state: routing active, tunnels wg_1 wg_2, route via wg_1, client 10.0.0.1/24 2001:db8::1/64, 253 leases
    state: routing inactive, no usable tunnels

To test, run `lua5.1 tests/noderoute-test.lua` in the package directory.

Router advertisements
---------------------

An active node drops all router advertisements from the mesh (chain `PARKER_RADV`).
This applies to its clients (`FORWARD`) and to the node itself (`INPUT`).

A mesh-only node must accept router advertisements from one uplink only.
Otherwise the node takes the prefixes of all uplinks, but uses only one default route.
This package does not select the uplink. Install one of these packages in your image:

* `ffmuc-ipv6-ra-filter`: selects the router of the batman-adv gateway (IPv4).
  This applies to the clients and to the node itself.
  IPv4 and IPv6 then use the same uplink.
* `gluon-radv-filterd`: selects the router with its own metric.
  This applies only to the clients.
  The node itself still takes the prefixes of all uplinks.

Do not install both packages.

Broadcasts after a restart
--------------------------

batman-adv starts the broadcast sequence number at 1.
Gluon creates `bat0` again at each boot and at each change of the gateway mode.
The other nodes keep the old number of the node for about 200 seconds.
They drop all its broadcasts (also router advertisements) until the new number is higher than the old number.
This can take a long time.

To prevent this, the node sends 70 small broadcasts directly on `bat0` (UDP to `255.255.255.255`, port 9) each time `bat0` is new.
It sends them when `bat0` has a neighbour, because batman-adv also counts broadcasts that no neighbour receives.
When `bat0` starts, bridge loop avoidance drops all broadcasts for about 30 seconds.
Thus the node first sends one test broadcast per second. It sends the 70 broadcasts when `tx_dropped` of `bat0` does not increase, or after 60 seconds.
After the burst, the hotplug script runs `ipv6-ra-filter mesh-ready` (ffmuc-ipv6-ra-filter, if installed). The filter then restarts odhcp6c, because its solicitations since bat0 started were lost.
The code is in `/etc/hotplug.d/net/50-parker-bcast-burst` and `/usr/share/lua/parker/bcast.lua`.
`lua5.1 tests/bcast-sim.lua` (in the package directory) simulates the probe and the burst with mock modules.

DHCPv4 after a gateway change
-----------------------------

The node gives leases of 2 minutes to its clients. A client renews its lease after 1 minute.

When the node stops routing for its clients, it keeps its old client address for 150 seconds (`/32` on `br-client`).
In this time, dnsmasq answers each renewal with a DHCPNAK and ignores each DHCPDISCOVER.
dnsmasq stays not authoritative in this time. An authoritative dnsmasq also NAKs a DHCPREQUEST in SELECTING state for another server (against RFC 2131 4.3.2), and the clients of an active uplink then lose their new lease.
Thus a broadcast rebinding for a lease that is not in the lease file gets no DHCPNAK. Such a client waits until its lease ends (at most 2 minutes).
The client then gets a new lease from an active uplink.
Without the DHCPNAK, the client keeps the old uplink as its router until the lease runs out.
With 464XLAT (`xlat_range6`), other uplinks can have the same client address (see "Client addresses").
Then the node does not keep the address when batman-adv has seen another node with this address in the last 60 seconds (an uplink that has become active with the same address).
It does a check at each `noderoute` cycle (at most 30 seconds apart).
Without 464XLAT, the address belongs only to this node, and the node keeps it for the full 150 seconds.

A client of an active node can still have a lease of another uplink, for example from the time when the node was a gateway client.
The client renews this lease per unicast through the mesh, and the other uplink stays its IPv4 router.
If that uplink fails, the client has no IPv4, although its own node is healthy.
Thus an active node drops the DHCPv4 requests of its clients into the mesh (chain `PARKER_DHCP`, `/lib/gluon/ebtables/402-parker-dhcp-renew`).
After 87.5 % of the lease time, the client sends its request as a broadcast.
dnsmasq is not authoritative (`/lib/gluon/upgrade/905-dhcp-not-authoritative`), so it does not answer a request for a lease that it did not give.
An authoritative dnsmasq answers with a DHCPACK for the same address, but with the router address of this node.
Some clients (Android 11) then lose their IPv4 default route until they connect again.
At the end of the lease, the client sends a DHCPDISCOVER and gets a new lease from its own node.
Thus the client changes to its own node after at most 2 minutes. Until then, it uses the other uplink.
The node does not change an address for this. Thus no two nodes use the same address at the same time.
`tests/dhcp-authoritative-test.sh` tests the answers of dnsmasq with and without authoritative.
`tests/dhcp-renew-test.sh` (in the package directory) tests the chain with the kernel bridge (see the script for the command).

The code is in `/usr/share/lua/parker/dhcpnak.lua`.
`lua5.1 tests/dhcpnak-test.lua` tests the hold with and without 464XLAT.

DNS on the client addresses
---------------------------

A routing node has its client addresses on br-client and on each `wg_c*` tunnel.
The kernel can report a tunnel as the arrival interface of a query to a client address.
Thus dnsmasq must not ignore the `wg_c*` interfaces. If it does, it drops these queries.
The firewall rejects DNS from the tunnels (zone `vpn_parker`) and from the WAN.
dnsmasq also ignores queries that arrive on br-wan (`/lib/gluon/upgrade/903-dhcp-ignore-wg`).
`tests/dns-client-addr-test.sh` tests the answers of dnsmasq on the client addresses and on the WAN.

IPv6 after a gateway change
---------------------------

When the node stops routing for its clients, it stops its router advertisement daemon.
It does not tell the clients at once that it is no longer their router.
A client without a default router sees a loss of provisioning: Android 15 with CLAT (IPv6-only) then disconnects from the Wi-Fi.

The script `/usr/sbin/parker-ra-goodbye` waits until the node has an IPv6 default route through another router on `br-client` and a preferred address of a prefix of another node (at most 180 seconds).
An uplink without tunnels also sends router advertisements, but only with deprecated prefixes. It is not a new router.
Then it waits 2 seconds more and sends router advertisements for 8 seconds with:

* router lifetime 0,
* preferred lifetime 0 and valid lifetime 600 seconds for each prefix.

The clients then use the new router and its prefix.
While the script sends, an ip6tables rule (mangle table, `INPUT`) drops the router advertisements of the node itself.

When no new router comes in 180 seconds, the script sends nothing.
The router lifetime on the clients then ends by itself.
When the uplink comes back before, the node cancels the script and the clients continue without a change.
In multi-site mode, the script also sends nothing when a site of the node is up again (`/tmp/parker-sites/ra-state` has a preferred prefix). This occurs when all uplinks come back at the same time and the other router comes first.

The clients of the other mesh nodes select a new gateway.
`ffmuc-ipv6-ra-filter` on their node removes the old router when the new router is there.
The code is in `/usr/share/lua/parker/ragoodbye.lua` and `/usr/sbin/parker-ra-goodbye`.
`tests/ra-goodbye-test.sh` tests the script with mock commands.

In multi-site operation, the node also stops routing at once when `parker-sites` finds no site up (`active=nil` in `/tmp/parker-sites/status`).
It does not wait until the WireGuard handshakes are 180 seconds old.

`parker-sites` sends a router lifetime of 180 seconds and a preferred lifetime of 180 seconds for the active prefix, with router advertisements at most 60 seconds apart.
The two lifetimes are equal, so that a client does not keep an address of an uplink after its route through this uplink has ended.
This lifetime applies when the node stops without router lifetime 0: when no new router comes, or at a power loss.
Android ignores router lifetimes below 180 seconds.

Gateway after a power loss
--------------------------

batman-adv keeps a gateway selected until it purges the neighbour (200 seconds).
Without OGMs, the metric to the gateway does not change.
Thus after a power loss of the selected uplink, the mesh nodes have no IPv4 uplink for about 200 seconds.

The firmware must add the batman-adv patch `tests/gw-stale-vm/2003-batman-adv-gw-skip-stale-gateways.patch`.
With this patch, batman-adv skips a gateway when no OGM of it arrived for 3 originator intervals (15 seconds with the Gluon interval of 5 seconds, at least 5 seconds).
Then it selects the best other gateway and sends a `gw` uevent.
batman-adv keeps a stale gateway when no other gateway has OGMs.
A gateway that comes back is selected again only by the normal rules (`gw_sel_class`). This prevents flapping.

`ffmuc-ipv6-ra-filter` reacts to the `gw` uevent: it changes the router advertisement filter, requests a new DHCPv4 lease for the node, and restarts `client6`.
The clients keep their lease from the dead uplink until they rebind (at most 105 seconds with leases of 2 minutes), because the dead uplink cannot send a DHCPNAK.

`sh tests/gw-stale-vm/run.sh` builds the module without and with the patch and tests both in a QEMU VM (one mesh node, two gateways).

Cellular uplink
---------------

Parker puts the IPv4 routes of `wan` into table 1. Traffic with mark 1
uses only table 1. This traffic includes the DNS queries of
gluon-wan-dnsmasq, which resolve the config server name.

Gluon sets `ip6table 1` on the `cellular` uplink, but not `ip4table`.
Then the IPv4 routes of `cellular_4` go into the main table. DNS queries
to the IPv4 servers of the provider are unreachable, and `nodeconfig.sh`
stops with exit code 4.

The upgrade script `251-parker-cellular-ip4table` sets `ip4table 1` on
`cellular`. The proto handler copies it to `cellular_4`. Nodes without
`cellular` do not change.

A cellular node has no `br-wan`. The WAN device is the device of the
default route in table 1 (IPv6 first), for example `wwan0`.
`nodeconfig.sh` sends the IPv6 MTU of this device as `v6mtu`. When it
cannot read the MTU, it sends 1280. `nodeconfig.lua` and `status` use the
same device.

The qmi proto handler adds the IPv6 default route only for the source
prefix of the modem (`default from ...`). The kernel chooses the source
address of the tunnel packets without a look at this prefix. As soon as
the node has its Freifunk address, it takes that one, and the packets have
no route. Thus `prefer_ipv6()` ignores such routes, and the tunnels use
IPv4. `lua5.1 tests/prefer-ipv6-test.lua` (in the package directory) tests
this.

Client limits and event mode
----------------------------

An uplink node routes for all clients of its mesh. By default it serves
up to 1024 clients. For a large event (more than 1000 clients in one
mesh, for example a festival), the node owner sets the event mode.
The node must have 128 MB RAM or more. On a smaller node, config mode
does not show the option, and `noderoute` ignores the uci setting, logs
a warning and uses the default limits.

- In config mode: "Event mode" page, "Enable event mode".
- On the command line:
  `uci set parker.event_mode.enabled=1; uci commit parker`.

When the event mode goes on, `noderoute` applies it within
approximately 30 seconds. It does not reboot the node. It restarts
dnsmasq, and the clients keep their leases. When the event mode goes
off, the node keeps the event mode until the next reboot and logs this
one time. A live switch would remove the IPv4 address of many clients
during the event.

In event mode, the node makes the client network (`range4`) larger. It
keeps the base address and uses a /20 mask, for example `10.80.96.0/22`
becomes `10.80.96.0/20` (4093 leases). The node address and the existing
leases stay valid. The client network stays on the node, because the
CLAT translates the client addresses to IPv6. After the reboot without
event mode, the node uses the announced `range4` again. A `range4` of /20
or larger, or a base that is not on a /20 boundary, does not change.

| Setting                      | Default             | Event mode                   |
|------------------------------|---------------------|------------------------------|
| Client network (`range4`)    | announced, e.g. /22 | same base, /20               |
| DHCPv4 leases (`dhcpleasemax`) | 1024              | full pool, 4093 for /20      |
| dnsmasq ping check           | on                  | off (`noping`)               |
| DNS cache (`cachesize`)      | dnsmasq default 150 | 4096 (256 MB), 2048 (128 MB) |
| `gc_thresh1/2/3` IPv4, IPv6  | 1024 / 2048 / 4096  | 2048 / 8192 / 16384 (256 MB), 1024 / 4096 / 8192 (128 MB) |
| `nf_conntrack_max`           | 16384 (128 MB and more) | 65536 (256 MB), 32768 (128 MB) |

The RAM classes come from `MemTotal`: 256 MB (more than 192 MiB) and
128 MB (more than 96 MiB). The node never sets `nf_conntrack_max` lower
than the kernel value. A node that does not route uses the dnsmasq
defaults.

Reasons, from lab tests with up to 4000 clients:

- Each IPv6 client has 2 to 3 addresses. The kernel default
  (`gc_thresh3` = 1024) is full at approximately 400 clients. Then the
  kernel drops packets ("neighbour table overflow").
- A festival traffic mix uses approximately 10 conntrack entries for
  each client. The kernel value (approximately 15000 with 256 MiB RAM)
  is full at approximately 1000 to 1200 clients.
- dnsmasq waits up to 3 s for each ping of a new address and stops all
  DHCP in that time. When many clients join, the DHCP socket overflows
  and renewals get lost. With 4000 clients, only 83 % of the renewals
  got an answer. Without the ping check, all renewals got an answer.

The file `/etc/sysctl.d/41-parker-limits.conf` holds the kernel values.
The code is in `parker/limits.lua`.

Client addresses
----------------

Without `xlat_range6`, the node always uses `address4` of the config
service. Each node routes its own `range4`, so no other node uses this
address.

With `xlat_range6` (464XLAT), the client IPv4 does not leave the node. The
config service can then give the same `range4` and `address4` to all nodes.
Nodes that mesh with each other then use the same address on the shared
client network. A node that finds another node with its address moves to
one of the first 16 addresses of `range4`. It selects the address from its
own MAC and keeps it in `parker.client.address4` until the config service
gives a different range. A node that has moved keeps these 16 addresses out
of its DHCP pool. The code is in `/usr/share/lua/clientaddr.lua`.

MTU
---

Everything our clients send leaves the node through a WireGuard tunnel,
so how big their packets may be is decided by what is left of the WAN
MTU once WireGuard, and with 464XLAT the CLAT as well, have taken their
share.

`nodeconfig.sh` reports the MTU the WAN device uses for IPv6 to the config
service, which answers with an upper bound in `mtu`. The service cannot
know whether a tunnel ends up running over IPv6 or over IPv4, which
differ by the 20 bytes between the two IP headers, so `nodeconfig.lua`
finishes the calculation once it has resolved an endpoint, and
`noderoute.lua` passes the result on to the clients:

    A         the MTU the WAN device uses for IPv6, 1436 behind DS-Lite
    wg MTU  = min(conf.mtu, A - 80)   for an endpoint reached over IPv6
            = min(conf.mtu, A - 60)   for one reached over IPv4
    RA MTU  = the smallest wg MTU of the tunnels with a live handshake
    DHCP 26 = RA MTU - 28             while the CLAT translates for us
            = RA MTU                  when it does not
    MSS     = RA MTU - 60             for TCP over IPv6
            = DHCP 26 - 40            for TCP over IPv4

With the `mtu = min(v6mtu, 1375)` the config service answers with today
that comes out as:

| WAN MTU | endpoint | wg MTU | RA option 5 | DHCP option 26 | MSS v6 | MSS v4 |
| ------: | :------- | -----: | ----------: | -------------: | -----: | -----: |
|    1436 | IPv6     |   1356 |        1356 |           1328 |   1296 |   1288 |
|    1436 | IPv4     |   1375 |        1375 |           1347 |   1315 |   1307 |
|    1500 | IPv6     |   1375 |        1375 |           1347 |   1315 |   1307 |
|    1500 | IPv4     |   1375 |        1375 |           1347 |   1315 |   1307 |

The 1375 is what keeps the last three rows from reaching the 1420, 1440
and 1376 their WAN would allow.

The 28 bytes the CLAT costs are the 20 between the IPv4 header it takes
off and the IPv6 header it puts on, plus the 8 bytes of the fragment
header RFC 7915 asks a translator to add to an IPv4 fragment. The kernel
fragments IPv4 packets without DF at the 1347 of the route, and
ebpf-clat translates each TCP or UDP fragment to an IPv6 fragment of at
most 1375 bytes. Fragmented ICMP is dropped (RFC 7915 section 1.3), so
a `ping -s 1400` over IPv4 gets no answer.

The tunnels with a live handshake are all candidates for the default
route, and noderoute may pick another one on any of its cycles without
the clients noticing, so they are told the smallest of them. A tunnel is
never sized below the 1280 bytes IPv6 needs on a link, and no MTU is
announced in the router advertisements below that either: uradvd rejects
one and exits, which would leave the client network without router
advertisements at all.

Nothing announces an MSS. fw4 clamps it, from `mtu_fix '1'` on the
`vpn_parker` zone, by way of a `tcp option maxseg size set rt mtu` rule
in `mangle_forward` and `mangle_postrouting`; the kernel subtracts 40
bytes of IPv4 or 60 bytes of IPv6 and TCP header from the MTU of the
route a packet takes. That clamp runs before the CLAT, which is attached
to the tc egress hook of the wg-interface, and it therefore sees the
untranslated IPv4 packet. The 28 bytes reach it because noderoute puts
them on the IPv4 default route rather than on the interface, which
carries the IPv6 packets that do not pay them.

Multi-site operation
--------------------

A node can connect to two or more sites (PoPs) at the same time. One site
is active. The other sites are on standby. Clients use the prefix of the
active site for new connections.

When the config service sends `sites` and `primary_site`, the
`parker-sites` service does these steps:

* It monitors the gateway (pgw) of each site with one ping each second.
* After 3 missed pings, it moves the tunnel to the next pgw of the same
  site. It then tells the config service, so that the old pgw removes its
  route to the node (see "Switch report" below).
* A ping that the node cannot send (for example during a firewall reload)
  is not counted for 60 s. Another pgw does not help then.
* Carry: while the pgw sends much traffic, a missed ping is not counted
  (see below).
* When all pgws of a site fail, the site is down. When the primary site
  is down, the next site that is up becomes active.
* It sends one router advertisement (RA) for the prefixes of all sites
  through `parker-radvd`. The prefix of the active site is preferred. The
  other prefixes are deprecated, and existing connections can continue.
  The active prefix is the last prefix option in the RA, because macOS
  and iOS put the CLAT46 address on the last prefix.
* It routes each client source address to the tunnel of its own site.
  The IPv6 default routes go through the link-local address of the
  current pgw of the site (`default via fe80::... dev wg_cX`). The
  tunnels are NOARP: a route without a gateway makes one neighbour entry
  for each destination.

Without `sites` in the config, the service does nothing, and the node
operates with one site as before. The status is in
`/tmp/parker-sites/status` and in the output of `status`. The active pgw
and the state of each site go to respondd and the status page through
`/tmp/parker-sites/respondd.json` (see ffbs-parker-respondd).

The config service selects the primary site of a node by load. The node
owner can request a site:

```sh
uci set parker.nodeconfig.preferred_site='vie'
uci commit parker
```

The value is a site name (`a-z`, `0-9`, `_`, `-`, 32 characters maximum).
The node sends it as `preferred_site` with each config request. The config
service uses it only when that site has capacity. To remove it, use
`uci delete parker.nodeconfig.preferred_site`.

Multi-site operation needs `ip-full` and a uradvd that supports
`--state-file`.

### Carry

On a lossy or bloated uplink (for example LTE during a big download), the
ping reply can come late or get lost, although the pgw works. Carry
prevents a false switch:

* The tunnel carries when the received bytes (rx) of the current pgw grew
  by 48 KB or more in the last 3 s, and by 16 KB or more in at least 2 of
  the 3 s. WireGuard counts rx only for authenticated packets. Sent bytes
  (tx) are not used.
* While a tunnel of a site that is up carries, a missed ping is not
  counted. The ping waits up to 3 s, and a late reply counts as an answer.
* A standby tunnel has no traffic. While the tunnel of the active site
  carries, the WAN works. Thus a missed ping of a standby site that is up
  is not counted too (`carry=shared`).
* After 30 s without an answer, misses count again.
* Carry never makes a pgw or site up. Without traffic, nothing changes.

`status` shows `carry=` and `carried=` (number of misses not counted) for
each site. The values are in `uci parker.sites`: `carry_bytes` (49152,
0 disables carry), `carry_window` (3), `carry_ticks` (2), `carry_max` (30),
`probe_wait_busy` (3). `lua5.1 tests/carry-test.lua` (in the package
directory) tests the rule.

Config service
--------------

`nodeconfig.sh` gets the node configuration from the config service:

    GET http://<config_server>/config?pubkey=<wg pubkey>&nonce=<nonce>
        &v6mtu=<WAN IPv6 MTU>&version=<gluon release>
        [&preferred_site=<name>][&domain=<gluon domain>]
        [&tc_ingress=<kbit/s>&tc_egress=<kbit/s>]

The answer is a JSON object. The last line is the usign signature with
`config_pubkey`. The node does not use a config with a bad signature or a
different `nonce`.

Base fields. All config services send them:

| Field           | Meaning                                                    |
| :-------------- | :--------------------------------------------------------- |
| `id`            | Config ID. Without `id`, the node applies nothing.         |
| `nonce`         | The nonce of the request.                                  |
| `time`          | Unix time. The node sets its clock when it is 60 s off.    |
| `retry`         | Seconds until the next request.                            |
| `mtu`           | Upper limit of the tunnel MTU (see MTU).                   |
| `wg_keepalive`  | WireGuard persistent keepalive in seconds.                 |
| `range4`        | IPv4 client network, for example `10.0.0.0/26`.            |
| `address4`      | IPv4 address of the node in `range4` and on the tunnels.   |
| `range6`        | IPv6 client prefix (/64).                                  |
| `address6`      | IPv6 address of the node in `range6` and on the tunnels.   |
| `concentrators` | List of tunnels: `id`, `pubkey`, `endpoint`, `address4`, `address6`. Tunnel `wg_c<id>` goes to `endpoint`. |

Optional fields. Without them, the node operates as before:

| Field          | Meaning                                                     |
| :------------- | :---------------------------------------------------------- |
| `xlat_range6`  | 464XLAT mode. The IPv6 range that the CLAT (`ffmuc-ebpf-clat`) translates the IPv4 clients into. The node allows only IPv6 on the tunnels, sends DHCPv4 option 108 and announces the NAT64 prefix `64:ff9b::/96` (PREF64). |
| `primary_site` | Multi-site operation. The name of the preferred site.        |
| `captive_portal_url` | Captive portal API URI (RFC 8908). The node sends it in DHCPv4 option 114 and in RA option 37 (RFC 8910). RA option 37 needs uradvd with `--captive-portal` and the site patch that passes `/tmp/captive_portal` to uradvd. Only `https://` URIs without a comma, space, quote or `#`, at most 255 bytes. Without the field, the node sends neither option. |
| `sites`        | Multi-site operation. One object for each site name (see below). |

Fields of each entry in `sites`:

| Field          | Meaning                                                     |
| :------------- | :---------------------------------------------------------- |
| `range6`       | IPv6 client prefix of the site.                             |
| `address6`     | IPv6 address of the node in `range6`.                       |
| `xlat_range6`  | Optional. CLAT range of the site.                           |
| `dns64`        | Optional. DNS64 server of the site.                         |
| `concentrator` | The `id` of the tunnel in `concentrators` that goes to this site. |
| `pgws`         | List of the gateways of the site: `name`, `pubkey`, `endpoint`, `address6`. |

### Switch report

The config service selects the pgw of each site. When `parker-sites` moves
a tunnel to another pgw, it reports the change after the first handshake
with the new pgw:

    GET http://<config_server>/api/v3/switch?pubkey=<wg pubkey>&site=<name>&pgw=<pgw name>

* 2xx: the config service knows the switch. When the answer contains
  `"pgw"`, it must be the reported pgw.
* 409, 5xx or no answer: the node sends the report again after 3 s, 6 s,
  12 s, ... (at most 60 s).
* Other 4xx: the node does not send the report again.

Until the config service knows the switch, a fetched config can still name
the pgw that the node left. Thus the node does not go back to that pgw:

* While the switch is not confirmed (at most 1800 s), or for 300 s after
  the switch, a config that names the left pgw gets the new pgw.
* A config that names another pgw (rebalance, drain) is applied as it is.
* The record is in `/tmp/parker-sites/switch.<site>`. After a reboot, the
  node uses the pgw that the config service gives.

Tuning (`uci parker.sites.<option>`): `switch_hold` (300),
`switch_guard_max` (1800), `report_retry` (3), `report_retry_max` (60),
`send_error_max` (60).

site.conf
---------

This package relies on the following parameters in your `site.conf`:

```json
parker = {
        config_server = "config.yourcommunity.net",
        config_pubkey = "<Your usign config signing pubkey>",

        -- optional
        client_ntp_servers4 = { "198.51.100.123" },
        disable_client_snooping = false,
},
```

`client_ntp_servers4` lists the NTP servers announced to clients via
DHCPv4 option 42. That option carries IPv4 addresses only, so hostnames
and IPv6 addresses cannot be used here — unlike in `ntp_servers`, which
configures the node's own clock.

The node itself uses only `ntp_servers`. It ignores NTP servers that it gets
via DHCP, because a wrong clock breaks the WireGuard handshakes.

When it is unset, a single IPv4 address in `ntp_servers` is passed on to
clients instead.

The UniFi and Omada controller options are in the package
`ffmuc-dhcp-ap-controllers`.

Multicast snooping
------------------

`disable_client_snooping` is optional. The default is `false`. Then the
node keeps the Gluon defaults: multicast snooping and the multicast querier
are on for `br-client`.

Set it to `true` to switch off snooping and the querier on `br-client`. The
querier needs snooping, so it has no function without it. The upgrade
script `902-parker-client-no-snooping` does this step.

Use this option when clients lose IPv6. With snooping, the bridge sends a
multicast packet only to the ports that have an entry for its group. The
neighbour solicitation (NS) for a client address goes to the
solicited-node group of that address. When a client has no entry (seen
with iPhones), it does not get the NS. Its address stays INCOMPLETE, and
the client loses IPv6.

Without snooping:

* The bridge sends each multicast packet to all ports of `br-client`.
* batman-adv marks the node as not able to snoop. Other nodes then send
  all multicast to this node.
* This adds multicast traffic only in the local mesh. A Parker node has
  no VPN mesh, so no multicast goes through the tunnels.
