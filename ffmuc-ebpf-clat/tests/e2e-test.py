#!/usr/bin/env python3
"""End-to-end test of the CLAT counters.

Starts ebpf-clat on a TUN device (no L2 header, like WireGuard), sends one
packet in each direction, and checks the stats file, the respondd output,
the cleanup at SIGTERM, IPv4 UDP with checksum 0, and ICMPv6 errors. The device has the
qdiscs of simple-tc (mesh VPN bandwidth limit) before the CLAT starts: both
must work together. Needs root, a kernel with tcx (6.6 or later), tc, the
built clat and respondd.so (see e2e.sh).
"""
import ctypes
import fcntl
import json
import os
import re
import select
import socket
import struct
import subprocess
import sys
import time

SRC = sys.argv[1] if len(sys.argv) > 1 else "."
IFNAME = "clat0"
CLAT_PREFIX = "2001:db8:64::"
PLAT_PREFIX = "64:ff9b::"
LOCAL4 = "192.0.0.1"
REMOTE4 = "198.51.100.7"
STATS = "/var/run/ebpf-clat/" + IFNAME
PAYLOAD = b"hello clat"
SO_NO_CHECK = 11


def csum(data):
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return ~s & 0xFFFF


def v6(prefix, addr4):
    raw = bytearray(socket.inet_pton(socket.AF_INET6, prefix))
    raw[12:16] = socket.inet_aton(addr4)
    return bytes(raw)


def udp6(src, dst, sport, dport, payload):
    length = 8 + len(payload)
    pseudo = src + dst + struct.pack("!I3xB", length, 17)
    udp = struct.pack("!HHHH", sport, dport, length, 0) + payload
    udp = udp[:6] + struct.pack("!H", csum(pseudo + udp)) + udp[8:]
    hdr = struct.pack("!IHBB", 6 << 28, length, 17, 64) + src + dst
    return hdr + udp


def icmp6_error(inner):
    """ICMPv6 port unreachable from the remote host about the packet inner."""
    src, dst = v6(PLAT_PREFIX, REMOTE4), v6(CLAT_PREFIX, LOCAL4)
    icmp = struct.pack("!BBHI", 1, 4, 0, 0) + inner
    pseudo = src + dst + struct.pack("!I3xB", len(icmp), 58)
    icmp = icmp[:2] + struct.pack("!H", csum(pseudo + icmp)) + icmp[4:]
    return struct.pack("!IHBB", 6 << 28, len(icmp), 58, 64) + src + dst + icmp


def open_tun(name):
    fd = os.open("/dev/net/tun", os.O_RDWR)
    # TUNSETIFF, IFF_TUN | IFF_NO_PI
    fcntl.ioctl(fd, 0x400454CA, struct.pack("16sH", name.encode(), 0x0001 | 0x1000))
    return fd


def respondd_statistics():
    json_c = ctypes.CDLL("libjson-c.so.5")
    json_c.json_object_to_json_string.restype = ctypes.c_char_p
    json_c.json_object_to_json_string.argtypes = [ctypes.c_void_p]
    mod = ctypes.CDLL(os.path.join(SRC, "respondd.so"))

    class Provider(ctypes.Structure):
        _fields_ = [("request", ctypes.c_char_p),
                    ("provider", ctypes.CFUNCTYPE(ctypes.c_void_p))]

    providers = ctypes.cast(mod.respondd_providers, ctypes.POINTER(Provider))
    assert providers[0].request == b"statistics"
    return json.loads(json_c.json_object_to_json_string(providers[0].provider()))


def tc_sent_packets(*args):
    out = subprocess.run(["tc", "-s"] + list(args), capture_output=True, text=True).stdout
    m = re.search(r"Sent \d+ bytes (\d+) pkt", out)
    return int(m.group(1)) if m else None


def check(cond, msg):
    if not cond:
        print("FAIL:", msg)
        sys.exit(1)


def read_udp6(fd, timeout):
    """Return the IPv6 UDP packets and IPv6 fragments that leave the tunnel."""
    pkts = []
    end = time.time() + timeout
    while time.time() < end:
        if select.select([fd], [], [], 0.1)[0]:
            pkt = os.read(fd, 65535)
            if pkt[0] >> 4 == 6 and pkt[6] in (17, 44):
                pkts.append(pkt)
    return pkts


def check_zero_udp_checksum(fd):
    """IPv4 UDP with checksum 0 (RFC 768, for example IPsec NAT-T) must leave
    with a valid IPv6 UDP checksum, because IPv6 does not allow checksum 0."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, SO_NO_CHECK, 1)
    sock.bind((LOCAL4, 4500))
    for size in (0, 1, 255, 256, 257, 1000, 1400):
        sock.sendto(os.urandom(size), (REMOTE4, 4500))
        pkts = read_udp6(fd, 0.5)
        check(len(pkts) == 1 and pkts[0][6] == 17, "zero checksum, %d B: no IPv6 UDP packet" % size)
        pkt = pkts[0]
        udp = pkt[40:]
        pseudo = pkt[8:40] + struct.pack("!I3xB", len(udp), 17)
        ok = udp[6:8] != b"\0\0" and csum(pseudo + udp) == 0
        check(ok, "zero checksum, %d B: wrong IPv6 UDP checksum" % size)
    # A fragmented datagram with checksum 0 cannot be fixed per fragment. The
    # CLAT drops it (RFC 7915 4.5), no fragment leaves with a wrong checksum.
    sock.sendto(os.urandom(3000), (REMOTE4, 4500))
    check(read_udp6(fd, 0.5) == [], "zero checksum, fragmented: packets leave the tunnel")
    sock.close()


def check_icmp_errors(fd):
    """An ICMPv6 error arrives as ICMPv4 only if its inner packet is one that
    the CLAT sent. Otherwise the inner header stays untranslated."""
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    raw.bind((IFNAME, 0x0800))

    def received():
        pkts = []
        while select.select([raw], [], [], 0.5)[0]:
            pkt, addr = raw.recvfrom(65535)
            if addr[2] != socket.PACKET_OUTGOING and pkt[9] == 1:
                pkts.append(pkt)
        return pkts

    ours, remote = v6(CLAT_PREFIX, LOCAL4), v6(PLAT_PREFIX, REMOTE4)
    good = udp6(ours, remote, 4000, 5000, PAYLOAD)
    os.write(fd, icmp6_error(good))
    pkts = received()
    check(len(pkts) == 1, "ICMPv6 error: not translated")
    pkt = pkts[0]
    check(struct.unpack("!H", pkt[2:4])[0] == len(pkt) and csum(pkt[20:]) == 0, "ICMPv6 error: wrong length or checksum")
    inner = pkt[28:]
    addrs = socket.inet_aton(LOCAL4) + socket.inet_aton(REMOTE4)
    check(inner[0] >> 4 == 4 and inner[12:20] == addrs, "ICMPv6 error: wrong inner header")

    other = v6("2001:db8:99::", LOCAL4)
    for name, inner in (("no IPv6 header", b"\x45" + good[1:]),
                        ("wrong source prefix", udp6(other, remote, 4000, 5000, PAYLOAD)),
                        ("wrong destination prefix", udp6(ours, other, 4000, 5000, PAYLOAD))):
        os.write(fd, icmp6_error(inner))
        check(received() == [], "ICMPv6 error, inner packet with %s: not dropped" % name)
    raw.close()


def main():
    fd = open_tun(IFNAME)
    subprocess.run(["ip", "link", "set", IFNAME, "up"], check=True)
    subprocess.run(["ip", "addr", "add", LOCAL4 + "/32", "dev", IFNAME], check=True)
    subprocess.run(["ip", "route", "add", REMOTE4 + "/32", "dev", IFNAME], check=True)
    ifindex = socket.if_nametoindex(IFNAME)
    # The same qdiscs and filter as `simple-tc clat0 12000 1500`.
    for cmd in ("qdisc add dev %s ingress" % IFNAME,
                "filter add dev %s parent ffff: basic action police rate 12mbit burst 64k drop" % IFNAME,
                "qdisc add dev %s root tbf rate 1500kbit burst 2k latency 50ms" % IFNAME):
        subprocess.run(["tc"] + cmd.split(), check=True)

    check(respondd_statistics() == {}, "clat data without a running CLAT")

    clat = subprocess.Popen([os.path.join(SRC, "clat"), str(ifindex), CLAT_PREFIX, PLAT_PREFIX],
                            stdout=subprocess.DEVNULL)
    try:
        for _ in range(50):
            if os.path.exists(STATS):
                break
            time.sleep(0.1)
        check(os.path.exists(STATS), "no stats file after start")

        # 4to6: an IPv4 packet goes out of the tunnel as IPv6.
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind((LOCAL4, 4000))
        sock.sendto(PAYLOAD, (REMOTE4, 5000))
        out = None
        while select.select([fd], [], [], 2)[0]:
            pkt = os.read(fd, 2048)
            if pkt[0] >> 4 == 6 and pkt[6] == 17:
                out = pkt
                break
        check(out is not None, "no translated IPv6 packet on the tunnel")
        check(out[24:40] == v6(PLAT_PREFIX, REMOTE4), "wrong IPv6 destination")

        # 6to4: an IPv6 packet comes in from the tunnel and arrives as IPv4.
        os.write(fd, udp6(v6(PLAT_PREFIX, REMOTE4), v6(CLAT_PREFIX, LOCAL4), 5000, 4000, PAYLOAD))
        sock.settimeout(2)
        data, peer = sock.recvfrom(2048)
        check(data == PAYLOAD and peer == (REMOTE4, 5000), "wrong translated IPv4 packet")

        # A packet that the CLAT does not translate (wrong prefix) does not count.
        os.write(fd, udp6(v6("2001:db8:99::", REMOTE4), v6(CLAT_PREFIX, LOCAL4), 5000, 4000, PAYLOAD))

        # The daemon writes the file every 10 s.
        v4len = 20 + 8 + len(PAYLOAD)
        counter = {"packets": 1, "bytes": v4len}
        want = {"clat": {"v4_to_v6": counter, "v6_to_v4": counter}}
        got = None
        for _ in range(150):
            got = respondd_statistics()
            if got == want:
                break
            time.sleep(0.1)
        check(got == want, "respondd: got %s, want %s" % (got, want))
        print("respondd statistics:", json.dumps(got))

        # The CLAT passes the packets on to the qdiscs and filters.
        police = tc_sent_packets("filter", "show", "dev", IFNAME, "ingress") or 0
        check(police >= 2, "ingress police did not see the packets")
        tbf = tc_sent_packets("qdisc", "show", "dev", IFNAME, "root") or 0
        check(tbf >= 1, "egress tbf did not see the packet")

        check_zero_udp_checksum(fd)
        check_icmp_errors(fd)
    finally:
        clat.terminate()
        clat.wait(timeout=5)

    check(not os.path.exists(STATS), "stats file stays after SIGTERM")
    check(respondd_statistics() == {}, "clat data after stop")
    police = tc_sent_packets("filter", "show", "dev", IFNAME, "ingress")
    check(police is not None, "ingress police filter removed by the CLAT")
    print("e2e-test: OK")


main()
