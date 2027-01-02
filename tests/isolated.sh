#!/bin/bash
# Linux, as root inside a disposable test VM. Requires gcc, iproute2,
# nftables, coreutils, Python 3, OpenSSL 3 and util-linux. No host firewall operations.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || { echo 'Run in a disposable VM as root.' >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
for t in packets flows controls tls; do
  gcc -std=c11 -O2 -Wall -Wextra -Werror "tests/$t.c" -o "$d/$t"
done
python3 tests/hello.py "$d"
bash fasty-guard.sh selftest
bash fasty-guard.sh render-max ens3 --tls >"$d/t.nft"
bash fasty-guard.sh render-max ens3 >"$d/test.nft"
timeout 300 unshare -n bash -s -- "$(readlink /proc/self/ns/net)" "$d" <<'LAB'
set -eu
[[ $(readlink /proc/self/ns/net) != "$1" && -z $(ip route) && -z $(nft list tables) ]] || exit 1
ip link set lo down
ip link set lo name ens3
ip link set ens3 up
nft -c -f "$2/test.nft"
nft -f "$2/test.nft"
"$2/packets" 1 1
"$2/flows" 2
"$2/controls"
"$2/tls" "$2" 0
for counter in smtp25 utp_syn_profile peer_extension http_private bt_metadata peer_exchange http_seed tcp_split udp_anon; do
  nft list counter inet fasty_guard_v2 "$counter" | grep -Eq 'packets [1-9]'
done
nft delete table inet fasty_guard_v2
nft -c -f "$2/t.nft"
nft -f "$2/t.nft"
"$2/tls" "$2" 1
nft list counter inet fasty_guard_v2 tls_tracker
# Repeat the HTTP boundary cases without conntrack. The lab has no uplink.
nft -f - <<'EOF'
table inet test_untracked {
  chain rawout { type filter hook output priority -300; policy accept;
    meta l4proto tcp notrack
  }
}
EOF
"$2/packets" 1 1 http-only
echo 'PASS isolated'
LAB
