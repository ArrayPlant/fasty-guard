#!/bin/bash
# Linux, as root inside a disposable test VM. Requires gcc, iproute2,
# nftables, coreutils and util-linux. No host firewall operations.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || { echo 'Run in a disposable VM as root.' >&2; exit 1; }
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
for t in packets flows controls; do
  gcc -std=c11 -O2 -Wall -Wextra -Werror "tests/$t.c" -o "$d/$t"
done
bash fasty-guard.sh selftest
bash fasty-guard.sh render-max ens3 >"$d/test.nft"
timeout 120 unshare -n bash -s -- "$(readlink /proc/self/ns/net)" "$d" <<'LAB'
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
echo 'PASS isolated'
LAB
