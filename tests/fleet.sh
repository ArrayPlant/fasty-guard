#!/bin/bash
set -euo pipefail
tmp=$(mktemp)
trap 'rm -f -- "$tmp"' EXIT
ssh() {
  [[ $1 == -nT && $3 == BatchMode=yes && $5 == StrictHostKeyChecking=yes ]] || return 5
  dst=${12}
  case "$dst" in
    current) echo "OK  test  MAX  persistent=max  trial=0  counters=20  core=rw-core  version=2.4.0" ;;
    alpha|root@beta) echo "OK  $dst  MAX  persistent=max  trial=0  counters=16  core=rw-core  version=2.3.0" ;;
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
echo PASS-FLEET
