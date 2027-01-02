#!/bin/bash
set -euo pipefail
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
ssh() {
  [[ $1 == -nT && $3 == BatchMode=yes && $5 == StrictHostKeyChecking=yes ]] || return 5
  dst=${12}
  case "$dst" in
    current) echo "OK  test  MAX  persistent=max  trial=0  counters=32  filter=standalone  tls=off  version=2.8.1" ;;
    alpha|root@beta) echo "OK  server-2  MAX  persistent=max  trial=0  counters=16  core=rw-core  version=2.3.0" ;;
    auto) [[ ${13} == "sudo -n /usr/local/sbin/fasty-guard verify auto" ]] || return 5
          echo "TLS  auto on"
          echo "OK  test  MAX  persistent=max  trial=0  counters=33  filter=standalone  tls=on  version=2.8.1" ;;
    tls) echo "OK  test  MAX  persistent=max  trial=0  counters=33  filter=standalone  tls=on  version=2.8.1" ;;
    previous) echo "OK  test  MAX  persistent=max  trial=0  counters=25  filter=standalone  tls=on  version=2.6.0" ;;
    v270) echo "OK  test  MAX  persistent=max  trial=0  counters=30  filter=standalone  tls=on  version=2.7.0" ;;
    v280) echo "OK  test  MAX  persistent=max  trial=0  counters=33  filter=standalone  tls=on  version=2.8.0" ;;
    wrong) echo "OK  test  MAX  persistent=max  trial=0  counters=25  filter=standalone  tls=on  version=2.8.1" ;;
    extra) echo "OK  test  MAX  persistent=max  trial=0  counters=33  filter=standalone  tls=on  version=2.8.1"; echo 'FAIL' ;;
    fail) echo 'not installed'; return 1 ;;
    *) echo "unexpected" ;;
  esac
}
export -f ssh
bash ./fasty-guard.sh fleet max alpha root@beta | grep -Fx 'Checked 2   OK 2   Failed 0'
if bash ./fasty-guard.sh fleet any alpha fail >"$tmp" 2>&1; then exit 6; fi
grep -Fx 'Checked 2   OK 1   Failed 1' "$tmp"
if bash ./fasty-guard.sh fleet max '-bad'; then exit 7; fi
if bash ./fasty-guard.sh fleet; then exit 8; fi
if bash ./fasty-guard.sh fleet max good 'foo;bad'; then exit 9; fi
bash ./fasty-guard.sh fleet current current |grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet current alpha; then exit 10; fi
bash ./fasty-guard.sh fleet current tls current |grep -Fx "Checked 2   OK 2   Failed 0"
bash ./fasty-guard.sh fleet tls tls |grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet current extra; then exit 11; fi
if bash ./fasty-guard.sh fleet tls current; then exit 12; fi
if bash ./fasty-guard.sh fleet plus tls; then exit 13; fi
bash ./fasty-guard.sh fleet auto auto |grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet auto current; then exit 14; fi
bash ./fasty-guard.sh fleet max previous | grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet current previous; then exit 15; fi
if bash ./fasty-guard.sh fleet current wrong; then exit 16; fi
bash ./fasty-guard.sh fleet max v270 | grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet current v270; then exit 17; fi
bash ./fasty-guard.sh fleet max v280 | grep -Fx "Checked 1   OK 1   Failed 0"
if bash ./fasty-guard.sh fleet current v280; then exit 18; fi
echo PASS-FLEET
