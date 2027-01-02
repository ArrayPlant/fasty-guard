#!/bin/bash
# Optional interoperability fixture only, no dependency in the controller.
# sudo env XRAY_BIN=/absolute/path/to/xray bash tests/relay.sh
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd "$(dirname "$0")/.."
[[ $EUID == 0 && -x ${XRAY_BIN:-} && $XRAY_BIN == /* ]] || exit 1
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
gcc -std=c11 -O2 -Wall -Wextra -Werror tests/relay.c -o "$d/relay"
bash fasty-guard.sh render-max ens3 --tls >"$d/t.nft"
timeout 120 unshare -n bash -s -- "$(readlink /proc/self/ns/net)" "$d" "$XRAY_BIN" <<'LAB'
set -eu
[[ $(readlink /proc/self/ns/net) != "$1" && -z $(ip route) && -z $(nft list tables) ]] || exit 1
ip link set lo down
ip link set lo name ens3
ip link set ens3 up
ip addr add 192.0.2.18/32 dev ens3
nft -f "$2/t.nft"
# Inspect the exit leg only. The client and VLESS hop share loopback in this lab.
nft insert rule inet fasty_guard_v2 fasty_output_v2 ip daddr 127.0.0.1 return
id=$(cat /proc/sys/kernel/random/uuid)
cat >"$2/client.json" <<JSON
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":18180,"protocol":"dokodemo-door","settings":{"address":"192.0.2.18","port":18181,"network":"tcp,udp"}}],"outbounds":[{"protocol":"vless","settings":{"vnext":[{"address":"127.0.0.1","port":19999,"users":[{"id":"$id","encryption":"none"}]}]}}]}
JSON
cat >"$2/server.json" <<JSON
{"log":{"loglevel":"warning"},"inbounds":[{"listen":"127.0.0.1","port":19999,"protocol":"vless","settings":{"clients":[{"id":"$id"}],"decryption":"none"}}],"outbounds":[{"protocol":"freedom","settings":{"finalRules":[{"action":"allow","ip":["192.0.2.18/32"],"port":"18181"}],"firewall":[{"action":"allow","ip":["192.0.2.18/32"],"port":"18181"}]}}]}
JSON
"$3" run -c "$2/server.json" &
srv=$!
"$3" run -c "$2/client.json" &
cli=$!
trap 'kill "$cli" "$srv" 2>/dev/null || true' EXIT
for i in {1..100}; do
  if ss -Hltna | grep -q ':18180 ' && ss -Hltna | grep -q ':19999 '; then break; fi
  sleep 0.1
done
"$2/relay"
nft list counter inet fasty_guard_v2 http_tracker | grep -Eq 'packets [1-9]'
nft list counter inet fasty_guard_v2 dht_order | grep -Eq 'packets [1-9]'
for counter in utp_syn_profile peer_extension http_private bt_metadata peer_exchange http_seed; do
  nft list counter inet fasty_guard_v2 "$counter" | grep -Eq 'packets [1-9]'
done
echo 'PASS relay'
LAB
