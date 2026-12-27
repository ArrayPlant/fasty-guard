#!/bin/bash
# Optional IPv4 forwarding test in three disposable network namespaces.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || exit 1
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
bash fasty-guard.sh render-max ens3 >"$d/test.nft"
timeout 90 unshare -n bash -s -- "$(readlink /proc/self/ns/net)" "$d" <<'LAB'
set -eu
outer=$(readlink /proc/self/ns/net)
[[ $outer != "$1" && -z $(ip route) && -z $(nft list tables) ]] || exit 1
unshare -n sleep 95 &
src=$!
unshare -n sleep 95 &
dst=$!
trap 'kill "$src" "$dst" 2>/dev/null || true' EXIT
for child in "$src" "$dst"; do
  for i in {1..100}; do
    if [[ $(readlink "/proc/$child/ns/net") != "$outer" ]]; then break; fi
    sleep 0.02
  done
  [[ $(readlink "/proc/$child/ns/net") != "$outer" ]] || exit 1
done
ip link add docker0 type veth peer name source0
ip link add ens3 type veth peer name target0
ip link set source0 netns "$src"
ip link set target0 netns "$dst"
ip addr add 192.0.2.1/24 dev docker0
ip addr add 198.51.100.1/24 dev ens3
ip link set docker0 up
ip link set ens3 up
nsenter -t "$src" -n ip addr add 192.0.2.2/24 dev source0
nsenter -t "$src" -n ip link set source0 up
nsenter -t "$src" -n ip route add default via 192.0.2.1
nsenter -t "$dst" -n ip addr add 198.51.100.2/24 dev target0
nsenter -t "$dst" -n ip link set target0 up
nsenter -t "$dst" -n ip route add default via 198.51.100.1
echo 1 >/proc/sys/net/ipv4/ip_forward
nft -f "$2/test.nft"
nft -f - <<'END'
table inet lab {
  chain after_guard { type filter hook forward priority 100; policy accept;
    oifname "ens3" udp dport 43210 counter
  }
}
END
previous=docker0
for bridge in docker0 br-test plain0; do
  if [[ $bridge != "$previous" ]]; then
    ip link set "$previous" down
    ip link set "$previous" name "$bridge"
    ip link set "$bridge" up
  fi
  previous=$bridge
  nsenter -t "$src" -n bash -c '
    echo ordinary >/dev/udp/198.51.100.2/43210
    echo d1:q9:get_peers1:t2:ab1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:y1:qe >/dev/udp/198.51.100.2/43210'
  sleep 0.2
done
nft list counter inet fasty_guard_v2 dht_order | grep -q 'packets 2 '
nft list chain inet lab after_guard | grep -q 'packets 4 '
echo 'PASS forward 2 blocked, 4 passed'
LAB
