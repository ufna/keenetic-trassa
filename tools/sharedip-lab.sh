#!/bin/sh
# Linux only. Requires iproute2, iptables, ipset, util-linux and kernel modules
# for network namespaces, veth, conntrack, ipset, NFQUEUE and DNAT.
# Two isolated servers with the same IPv4 address identify the actual exit.
# A veth stands in for the WireGuard tunnel (nwg0). No traffic leaves the lab.
set -eu

cd "$(dirname "$0")/.."
for util in ip iptables iptables-restore iptables-save ipset unshare; do
	command -v "$util" >/dev/null || { echo "Missing tool: $util" >&2; exit 1; }
done
work=$(mktemp -d)
trap 'rm -f "$work/lab" "$work/trassa"; rmdir "$work"' EXIT
CGO_ENABLED=0 go test -c -o "$work/lab" ./internal/nfq

CGO_ENABLED=0 go build -o "$work/trassa" ./cmd/trassa

# A private mount namespace keeps /run/netns and the iptables lock local.
# Ending PID 1 also ends all background processes in this PID namespace.
set -- --map-root-user
if [ "$(id -u)" -eq 0 ]; then
	set --
fi
unshare "$@" --net --mount --pid --fork --mount-proc sh -eu -s "$work/lab" "$(command -v ip)" <<'LAB'
binary=$1
trassa=$(dirname "$binary")/trassa
ipcmd=$2
mount -t tmpfs tmpfs /run
mkdir /run/trassa-shared-ip-lab
dir=/run/trassa-shared-ip-lab
ready=$dir/ready
export TRASSA_SOCK=$dir/trassa.sock
"$ipcmd" link set lo up
echo 1 >/proc/sys/net/ipv4/ip_forward

for side in client isp vpn; do
	case "$side" in
		client) num=1; dev=br0 ;;
		isp)    num=2; dev=wan0 ;;
		vpn)    num=3; dev=nwg0 ;;
	esac
	"$ipcmd" netns add "$side"
	"$ipcmd" link add "$dev" type veth peer name "p$dev"
	"$ipcmd" link set "p$dev" netns "$side"
	"$ipcmd" addr add "10.77.$num.1/24" dev "$dev"
	"$ipcmd" link set "$dev" up
	"$ipcmd" -n "$side" link set lo up
	"$ipcmd" -n "$side" link set "p$dev" up
	"$ipcmd" -n "$side" addr add "10.77.$num.2/24" dev "p$dev"
	"$ipcmd" -n "$side" route add default via "10.77.$num.1"
	if [ "$side" != client ]; then
		"$ipcmd" -n "$side" addr add 203.0.113.7/32 dev lo
	fi
done
"$ipcmd" route add default via 10.77.2.2 dev wan0
# trassa installs a device route as for a point-to-point tunnel.
mac=$("$ipcmd" netns exec vpn cat /sys/class/net/pnwg0/address)
"$ipcmd" neigh add 203.0.113.7 lladdr "$mac" nud permanent dev nwg0

run() {
	TRASSA_SHARED_IP_LAB="$1" "$ipcmd" netns exec "$2" "$binary" -test.run '^TestSharedIPLab$' -test.v
}
run vpn vpn &
run direct isp &
wait_ready(){
	n=0
	while [ ! -f "$1" ]; do
		kill -0 "$2"
		n=$((n + 1))
		[ "$n" -lt 200 ] || exit 1
		sleep 0.1
	done
}
TRASSA_SHARED_IP_LAB=firmware "$binary" -test.run '^TestSharedIPLab$' -test.v &
wait_ready "$dir/firmware" "$!"
start(){
	rm -f "$ready"
	set -- -route -rules "$dir/rules" -state "$dir/state" -pid "$ready" -rci http://127.0.0.1:8079
	if [ "$LAB_MODE" = legacy ]; then set -- "$@" -virtualip=false; fi
	if [ "$LAB_ORDER" = reverse ]; then set -- "$@" -source 10.77.1.2; fi
	"$trassa" run "$@" &
	pid=$!
	wait_ready "$ready" "$pid"
}
stop(){
	kill "$pid"
	wait "$pid"
	if iptables-save -t nat | grep -q TRASSA_VIRTUALIP; then
		echo "Stale DNAT chain after shutdown" >&2
		exit 1
	fi
}
for LAB_RULES in implicit explicit; do
	export LAB_RULES
	echo "Testing $LAB_RULES direct rule"
	{
		echo 'exit vpn = Wireguard0'
		echo 'default direct'
		if [ "$LAB_RULES" = explicit ]; then echo '*.ru -> direct'; fi
		echo '!*.ru -> vpn'
	} > "$dir/rules"
	for LAB_MODE in legacy alias; do
		for LAB_ORDER in forward reverse; do
			export LAB_MODE LAB_ORDER
			rm -f "$dir/state" "$dir/state.virtualip"
			load=no
			if [ "$LAB_RULES-$LAB_MODE-$LAB_ORDER" = explicit-alias-reverse ]; then
				load=yes
				TRASSA_SHARED_IP_LAB=populate "$binary" -test.run '^TestSharedIPLab$' -test.v
			fi
			start
			run client client
			run client client
			if [ "$LAB_MODE" = alias ]; then
				TRASSA_SHARED_IP_LAB=disable "$binary" -test.run '^TestSharedIPLab$' -test.v
				if iptables-save -t nat | grep -q TRASSA_VIRTUALIP; then exit 1; fi
				TRASSA_SHARED_IP_LAB=enable "$binary" -test.run '^TestSharedIPLab$' -test.v
				export LAB_CACHED=yes
				run client client
				unset LAB_CACHED
			fi
			stop
			if [ "$LAB_MODE" = alias ]; then
				start
				export LAB_CACHED=yes
				if [ "$load" = yes ]; then
					"$trassa" status | grep 'VirtualIp: 1024 active'
					[ "$(iptables-save -t nat | grep -c -- '-j DNAT')" -eq 1024 ]
					# Simulate a firmware reset and exercise the real signal handler.
					iptables -w -t nat -F PREROUTING
					iptables -w -t nat -F TRASSA_VIRTUALIP
					kill -USR1 "$pid"
					n=0
					until iptables -w -t nat -C PREROUTING -s 10.77.1.2 -i br+ -d 198.18.0.0/15 -m mark --mark 0x54520000/0xffff0000 -j TRASSA_VIRTUALIP 2>/dev/null; do
						n=$((n + 1))
						[ "$n" -lt 200 ] || exit 1
						sleep 0.1
					done
					[ "$(iptables-save -t nat | grep -c -- '-j DNAT')" -eq 1024 ]
				fi
				if [ "$LAB_ORDER" = reverse ]; then
					# Wait until the rebuild has released the engine lock.
					"$trassa" status >/dev/null
					LAB_BENCH=1
					if [ "$load" = yes ]; then LAB_BENCH=1024; fi
					export LAB_BENCH
				fi
				run client client
				if [ "$load" = yes ]; then
					# A flush can also leave the jump in place.
					iptables -w -t nat -F TRASSA_VIRTUALIP_31
					kill -USR1 "$pid"
					n=0
					while [ "$(iptables-save -t nat | grep -c -- '-j DNAT')" -ne 1024 ]; do
						n=$((n + 1))
						[ "$n" -lt 200 ] || exit 1
						sleep 0.1
					done
					unset LAB_BENCH
					run client client
					# Change the policy on a cached address for just this device.
					{
						echo 'exit vpn = Wireguard0'
						echo 'default direct'
						echo 'device tv = 10.77.1.2'
						echo 'www.example.ru -> vpn strict for tv'
					} > "$dir/rules"
					"$trassa" reload
					export LAB_POLICY=strict
					run client client
					"$ipcmd" link set nwg0 down
					export LAB_POLICY=offline
					run client client
					"$ipcmd" link set nwg0 up
					sed -i 's/vpn strict for tv/none for tv/' "$dir/rules"
					"$trassa" reload
					export LAB_POLICY=none
					run client client
					unset LAB_POLICY
				fi
				unset LAB_CACHED LAB_BENCH
				stop
			fi
		done
	done
done
echo "Shared IP experiment passed"
LAB
