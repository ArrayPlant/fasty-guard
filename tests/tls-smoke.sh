#!/bin/bash
# Real HTTPS on 127.0.0.1 only, inside an isolated network namespace.
# Run as root inside a disposable VM with iproute2, nftables and OpenSSL 3.
set -euo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin OPENSSL_CONF=/dev/null
cd "$(dirname "$0")/.."
[[ $EUID == 0 ]] || { echo 'Run in a disposable VM as root.' >&2; exit 1; }
umask 077
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
bash fasty-guard.sh render-max ens3 --tls > "$d/test.nft"
# A fresh network stack for each version prevents SYN or ClientHello
# retransmissions from the previous test incrementing the new counters.
for version in tls1_2 tls1_3; do
mkdir "$d/$version"
timeout 120 unshare -n bash -s -- "$(readlink /proc/self/ns/net)" "$d" "$version" <<'LAB'
set -euo pipefail
[[ $(readlink /proc/self/ns/net) != "$1" && -z $(ip route) && -z $(ip -6 route) && -z $(nft list tables) ]] || exit 1
version=$3
cd "$2/$version"
ip link set lo down
ip link set lo name ens3
ip link set ens3 up
nft -c -f "$2/test.nft"
nft -f "$2/test.nft"
hits(){
  nft list counter inet fasty_guard_v2 tls_tracker | awk '$1=="packets" {print $2}'
}
[[ $(hits) == 0 ]]
openssl version
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=example.test' \
  -addext 'subjectAltName=DNS:example.test,DNS:tracker.aburaya.live.example.test,DNS:tracker.aburaya.livf,DNS:tracker.aburaya.live' \
  -keyout key.pem -out cert.pem 2>key.log || { cat key.log >&2; exit 1; }
for ((i=0;i<1024;i++)); do printf 'Fasty Guard local HTTPS check %04d\n' "$i"; done > payload.txt
openssl s_server -accept 127.0.0.1:443 -quiet -WWW -cert cert.pem -key key.pem >server.log 2>&1 &
server=$!
trap 'kill "$server" 2>/dev/null || true; wait "$server" 2>/dev/null || true' EXIT
for i in {1..100}; do
  kill -0 "$server" 2>/dev/null || { cat server.log >&2; exit 1; }
  if [[ -n $(ss -H -ltn 'sport = :443') ]]; then break; fi
  sleep 0.05
done
[[ -n $(ss -H -ltn 'sport = :443') ]]
request(){
  local version=$1 name=$2 deadline=$3
  local -a suites=()
  if [[ $version == tls1_2 ]]; then
    suites=(-cipher ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305)
  fi
  printf 'GET /payload.txt HTTP/1.0\r\nHost: %s\r\n\r\n' "$name" |
    timeout "$deadline" openssl s_client -connect 127.0.0.1:443 -servername "$name" \
      -verify_hostname "$name" -verify_return_error -CAfile cert.pem -quiet -ign_eof \
      "-$version" "${suites[@]}" >response 2>client.log
}
for name in example.test tracker.aburaya.live.example.test tracker.aburaya.livf; do
  request "$version" "$name" 10 || { cat client.log server.log >&2; exit 1; }
  grep -Eq '^HTTP/1\.[01] 200 ' response
  sed '1,/^\r*$/d' response >received
  cmp payload.txt received
  [[ $(hits) == 0 ]]
  echo "PASS $version $name certificate verified and payload matched"
done
# Only SNI differs. The exact name is also on the local certificate.
# Retransmissions make the number of dropped packets variable.
if request "$version" tracker.aburaya.live 3; then echo 'FAIL listed SNI connected' >&2; exit 1; fi
after=$(hits)
[[ ! -s response && $after -gt 0 ]]
echo "PASS $version listed SNI blocked, tls_tracker delta=$after"
LAB
done
