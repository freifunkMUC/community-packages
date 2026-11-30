#!/bin/sh
# Test of /lib/gluon/upgrade/903-dhcp-ignore-wg with a real dnsmasq.
# Needs root (network namespaces), dnsmasq, iproute2 and bind-tools. Example:
#   docker run --rm --privileged -v "$PWD":/w alpine:3.20 sh -c \
#     'apk add -q dnsmasq iproute2 bind-tools && sh /w/tests/dns-client-addr-test.sh'
# A routing node has its client addresses on br-client and on wg_c1. The
# tunnel gets the addresses first. The kernel then reports wg_c1 as the
# arrival interface of a local query to a client address. dnsmasq must
# answer it (site-ffm#1059), and it must ignore queries that arrive on br-wan.
set -ef
DIR=$(cd "$(dirname "$0")/.." && pwd)
FAIL=0
PID=""
A4=10.80.96.1
A6=2001:db8:4212::1
WAN4=192.0.2.10

# shellcheck disable=SC2317,SC2329
cleanup() {
	[ -n "$PID" ] && kill "$PID" 2>/dev/null
	for n in node cli inet; do ip netns del "$n" 2>/dev/null || true; done
	rm -rf /tmp/dns-addr-bin /tmp/uci.log /tmp/notinterface
}
trap cleanup EXIT

check() {
	if [ "$2" = "$3" ]; then
		echo "  ok:   $1"
	else
		echo "  FAIL: $1 (expected $3, got $2)"
		FAIL=1
	fi
}

# The upgrade script with a uci mock. The mock keeps the notinterface list
# in /tmp/notinterface. The old list holds wg_c*.
mkdir -p /tmp/dns-addr-bin
cat > /tmp/dns-addr-bin/uci <<'MOCK'
#!/bin/sh
echo "$*" >> /tmp/uci.log
case $1 in
del_list) grep -vxF "${2#*=}" /tmp/notinterface > /tmp/notinterface.new || true
	mv /tmp/notinterface.new /tmp/notinterface ;;
add_list) echo "${2#*=}" >> /tmp/notinterface ;;
esac
MOCK
chmod +x /tmp/dns-addr-bin/uci
echo 'wg_c*' > /tmp/notinterface
PATH="/tmp/dns-addr-bin:$PATH" sh "$DIR/files/lib/gluon/upgrade/903-dhcp-ignore-wg"
check "the upgrade script keeps only br-wan in notinterface" "$(tr '\n' ' ' < /tmp/notinterface)" "br-wan "
check "the upgrade script commits dhcp" "$(tail -n 1 /tmp/uci.log)" "commit dhcp"
EXCEPT=$(sed 's/^/--except-interface=/' /tmp/notinterface | tr '\n' ' ')

N="ip netns exec node"
for n in node cli inet; do ip netns add "$n"; ip -n "$n" link set lo up; done
ip link add br-client netns node type veth peer name eth0 netns cli
ip link add br-wan netns node type veth peer name eth0 netns inet
ip -n node link add wg_c1 type dummy
for n in node cli inet; do ip netns exec "$n" sysctl -qw net.ipv6.conf.default.accept_dad=0; done
for d in wg_c1 br-client br-wan; do
	$N sysctl -qw "net.ipv6.conf.$d.accept_dad=0"
	ip -n node link set "$d" up
done
ip -n cli link set eth0 up
ip -n inet link set eth0 up

# The tunnel gets the client addresses first.
ip -n node addr add $A4/32 dev wg_c1
ip -n node addr add $A6/128 dev wg_c1
ip -n node addr add $A4/22 dev br-client
ip -n node addr add $A6/64 dev br-client
ip -n node addr add $WAN4/24 dev br-wan
ip -n cli addr add 10.80.96.50/22 dev eth0
ip -n cli addr add 2001:db8:4212::50/64 nodad dev eth0
ip -n inet addr add 192.0.2.20/24 dev eth0

# shellcheck disable=SC2086
$N dnsmasq -k --bind-dynamic --no-resolv --no-hosts --pid-file= \
	--address=/test.lan/198.51.100.7 $EXCEPT 2>/dev/null &
PID=$!
sleep 2

query() {
	if ip netns exec "$1" nslookup -timeout=2 -retry=1 test.lan "$2" 2>/dev/null \
		| grep -q 198.51.100.7; then
		echo answer
	else
		echo none
	fi
}
check "a client gets an answer from $A4" "$(query cli $A4)" answer
check "a client gets an answer from $A6" "$(query cli $A6)" answer
check "the node gets an answer from $A4" "$(query node $A4)" answer
check "the node gets an answer from $A6" "$(query node $A6)" answer
check "the node gets an answer from 127.0.0.1" "$(query node 127.0.0.1)" answer
check "the WAN gets no answer from $WAN4" "$(query inet $WAN4)" none

exit $FAIL
