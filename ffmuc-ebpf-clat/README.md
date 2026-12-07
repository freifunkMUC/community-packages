# ffmuc-ebpf-clat

An eBPF-based CLAT (Customer-side transLATor) implementation for Gluon routers, providing IPv4-to-IPv6 translation using traffic control (TC) hooks.

## Overview

This package implements RFC 6145-compliant IPv4-to-IPv6 translation using eBPF programs attached to network interfaces via TC (Traffic Control). It translates incoming IPv4 packets to IPv6 by embedding IPv4 addresses into configurable IPv6 prefixes, and translates incoming IPv6 packets back.

## Features

- **eBPF-based translation**: High-performance packet translation using kernel eBPF programs
- **tcx hooks**: Attaches to ingress and egress of the interface with tcx (Linux 6.6 or later). tcx does not use qdiscs, so the CLAT works together with the qdiscs of `simple-tc` (mesh VPN bandwidth limit), in any start order. The CLAT gives each packet to the next filter (`TCX_NEXT`), so the bandwidth limit still applies
- **RFC 6145 compliance**: Follows standard IPv4-to-IPv6 translation rules
- **Configurable prefixes**: Supports custom local and remote IPv6 prefixes
- **Fragment handling**: Translates TCP and UDP fragments in both directions (RFC 7915 IPv6 Fragment header). Drops fragmented ICMP (RFC 7915 section 1.3)
- **UDP checksum 0**: IPv4 UDP may have checksum 0 (for example IPsec NAT-T, RFC 3948). IPv6 does not allow this, so the CLAT computes the full checksum (RFC 7915 section 4.5)

## Configuration

The translator uses two IPv6 prefixes (need to be specified without `/<size>` suffix in the arguments!):
- **Local Prefix**: e.g. `2001:db8:ff00:1:0:64::/96`
- **Remote Prefix**: e.g. `64:ff9b::/96` (well-known prefix)

IPv4 addresses are embedded in the last 32 bits of these prefixes.

## Usage

```bash
# Start CLAT on interface with index 2, using local prefix 2001:db8:ed0:6::/96 and remote prefix 64:ff9b::/96
ffmuc-ebpf-clat 2 2001:db8:ff00:1:: 64:ff9b::

# Monitor translation activity
sudo cat /sys/kernel/debug/tracing/trace_pipe
```

## Statistics (respondd)

The eBPF programs count the packets and bytes that they translate, in a per-CPU map.
Every 10 s the daemon writes the totals of its interface to `/var/run/ebpf-clat/<interface>`.
The respondd module adds the values of all interfaces together and sends them in `statistics`:

```json
"clat": {
  "v4_to_v6": { "packets": 1234, "bytes": 567890 },
  "v6_to_v4": { "packets": 2345, "bytes": 1234567 }
}
```

| Field | Meaning |
|-------|---------|
| `statistics.clat.v4_to_v6.packets` | IPv4 packets from the clients, sent as IPv6 (egress) |
| `statistics.clat.v4_to_v6.bytes` | Size of these packets as IPv4 (header and payload) |
| `statistics.clat.v6_to_v4.packets` | IPv6 packets, given to the clients as IPv4 (ingress) |
| `statistics.clat.v6_to_v4.bytes` | Size of these packets as IPv4 (header and payload) |

- Only translated packets count. Packets that the CLAT passes or drops do not count.
- The counters start at 0 when the daemon starts. The values can be up to 10 s old.
- A node without a running CLAT (no 464XLAT) sends no `clat` key.

## Tests

- `tests/run.sh`: unit test of the stats files.
- `tests/e2e.sh`: builds the package and runs the CLAT on a TUN device. Needs root (privileged container).

## Dependencies

- `libbpf`: BPF library for userspace programs
- `bpftool` v7.5 or later: BPF program compilation and management
- Linux 6.6 or later (tcx), libbpf 1.3 or later

## Build Requirements

- Clang 20 or higher with BPF target support
- Linux kernel headers
- libbpf development packages

## Limitations

- Does not translate fragmented ICMP, or fragments with IPv6 extension headers.
    The ICMPv6 checksum covers the length of the full message, and only the last fragment tells that length.
    To translate fragmented ICMP, the CLAT must reassemble the packet first, and a stateless TC program cannot do that.
    Effect: a ping above the IPv4 route MTU without DF (for example `ping -s 1320` at a route MTU of 1347) gets no answer.
    TCP and UDP are not affected.
- Drops fragmented IPv4 UDP with checksum 0 (and zero-checksum UDP longer than 2048 bytes).
    The checksum covers all fragments, and a stateless TC program sees only one.
    Linux IPsec NAT-T sends no such packets: it fragments the inner packet before the encapsulation.
- The route MTU for IPv4 must be at least 28 bytes below the interface MTU (20 for the larger header, 8 for the fragment header)
- Downstream (IPv4-to-IPv6) translation only
- Requires root privileges to attach the tcx hooks
- No handling of packets with local source/destination yet
