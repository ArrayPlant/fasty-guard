#!/bin/bash
# Fasty Guard 2.3.0 | Dedicated Remnawave exit VPS, Docker network=host.
# Run: sudo bash fasty-guard.sh setup   (new install starts in observe)
# Explicit permanent activation: sudo bash fasty-guard.sh setup-plus (no trial, includes outbound TCP/25).
# Opt-in MAX: sudo bash fasty-guard.sh setup-max (also docker0 and br-* to selected uplinks).
# Offline installation. Network access only for explicit update. New table only. All host apps using the selected uplinks.
set -Eeuo pipefail
export LC_ALL=C PATH=/usr/sbin:/usr/bin:/sbin:/bin
umask 077
die(){ printf 'ERROR: %s\n' "$*" >&2; exit 1; }
ctl=/usr/local/sbin/fasty-guard
root=/etc/fasty-guard
unit=fasty-guard.service
unitfile=/etc/systemd/system/$unit
tab=fasty_guard_v2
tokenfile=/run/fasty-guard-v2.trial
action=${1:-status}
# Optional read-only check from a trusted SSH client. No discovery, no enrollment.
# Place before Linux-specific initialization so macOS /bin/bash can use it too.
if [[ $action == fleet ]]; then
  shift
  [[ $# -ge 2 && ( $1 == max || $1 == plus || $1 == any ) ]] || die 'Usage: fleet max|plus|any user@host [alias ...]'
  profile=$1
  shift
  for dest in "$@"; do
    [[ $dest =~ ^([a-zA-Z0-9._][a-zA-Z0-9._-]*@)?[a-zA-Z0-9:][a-zA-Z0-9_.:-]*$ ]] || die 'Use SSH aliases or user@host.'
  done
  remote='sudo -n /usr/local/sbin/fasty-guard verify'
  if [[ $profile != any ]]; then remote="$remote $profile"; fi
  failed=0
  for dest in "$@"; do
    if report=$(ssh -nT -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 \
      -o ServerAliveInterval=10 -o ServerAliveCountMax=2 "$dest" "$remote" 2>&1) &&
      [[ $report == *'OK  '* && $report == *'  trial=0  counters='* && $report == *'  core='* ]]; then
      printf '%-22s  %s\n' "$dest" "${report##*$'\n'}" | tr -cd '[:print:]\n'
    else
      printf '%-22s  FAIL  %s\n' "$dest" "${report:0:300}" | tr -cd '[:print:]\n' >&2
      failed=$((failed+1))
    fi
  done
  printf 'Checked %d   OK %d   Failed %d\n' "$#" "$(( $# - failed ))" "$failed"
  ((failed==0)) || exit 1
  exit 0
fi
tmp=
cleanup(){ if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi; }
trap cleanup EXIT
discover(){
  local routes dev
  routes=$(ip -o -4 route show default && ip -o -6 route show default) || return 1
  dev=$(awk '$1=="default" {for(i=1;i<NF;i++) if($i=="dev")print $(i+1)}' <<<"$routes" | sort -u) || return 1
  [[ -n $dev ]] || return 1
  printf '%s\n' "$dev"
}
safe_device(){
  [[ $1 =~ ^[a-zA-Z0-9][a-zA-Z0-9._-]{0,14}$ ]] || return 1
  case "$1" in lo|docker*|br-*|veth*|wg*|tun*|tap*|tailscale*|zt*) return 1;; esac
}
verify_node(){
  local net
  net=$(docker inspect -f '{{.HostConfig.NetworkMode}} {{.State.Running}}' remnanode 2>/dev/null) || die 'Cannot inspect remnanode.'
  [[ $net == 'host true' ]] || die 'Requires running remnanode with Docker host networking.'
}
inventory(){
  local tables
  tables=$(nft list tables) || die 'Cannot read nftables.'
  have=0
  if grep -Fqx "table inet $tab" <<<"$tables"; then
    nft list chain inet "$tab" fasty_output_v2 >/dev/null || die 'Unrecognized existing table. Stopping.'
    have=1
  fi
}
# Interactive control and read-only reports. No terminal libraries required.
VERSION=2.3.0
v221=7898ef8b0e19672fc13fd11a156ce11f2689745941d57905c3ee99c30c9aa06e
stamp=/run/fasty-guard-v2.max.sha256
v220=a8b2e77588a2bc163a6ce6e48327da9f3aa8b2b770d96368e81264f304f4a8a6
REPO=ArrayPlant/fasty-guard
stable=6614ec95a083a8c3c402703b707632e8d21451a078302d2844a852909834a7eb
baseline=5f9d7925392c206bba5825e3ccf2979ae5fb77cc8cf3747ffa6c909325c0404a
self=$(readlink -f -- "$0")
base_names=(tcp_handshake utp_data dht_query udp_tracker http_tracker smtp25 utp_syn_candidate)
extra_names=(udp_announce utp_sack http_extra utp_flow)
max_names=(smtp25_forward utp_syn_strict dht_alt bt_search http_path)
names=("${base_names[@]}")
is_drop(){
  case "$active:$1" in
    observe:*|audit:udp_announce|audit:utp_sack|audit:http_extra|audit:utp_flow) return 1 ;;
    strong:*) return 0 ;;
    *:utp_syn_candidate) return 1 ;;
    *) return 0 ;;
  esac
}
titles=('TCP handshake' 'µTP data' 'DHT' 'UDP tracker' 'HTTP tracker' 'SMTP / 25' 'µTP SYN ?' 'UDP announce' 'uTP SACK+' 'HTTP extra' 'uTP flow' 'SMTP / FWD' 'uTP SYN strict' 'DHT extra' 'BT search' 'HTTP path')
C= G= R= D= W= Y= Z=
if [[ -t 1 && ${TERM:-dumb} != dumb && ! -v NO_COLOR ]]; then
  C=$'\e[1;36m'; G=$'\e[1;32m'; R=$'\e[1;31m'; D=$'\e[90m'
  W=$'\e[1m'; Y=$'\e[1;33m'; Z=$'\e[0m'
fi
tty_ok(){ [[ -t 0 && -t 1 && ${TERM:-dumb} != dumb ]]; }
size(){
  cols=80; rows=30
  if tty_ok; then
    read -r rows cols < <(stty size </dev/tty 2>/dev/null || echo '30 80') || :
    if ((cols<1)); then cols=80; fi
    if ((rows<1)); then rows=30; fi
  fi
  width=$((cols>78 ? 76 : cols-2))
  ((width>=16)) || width=16
}
line(){
  local bar
  printf -v bar '%*s' "$width" ''
  printf ' %s%s%s\n' "$D" "${bar// /─}" "$Z"
}
headbar(){
  printf ' %s◆ FASTY%s %sGUARD%s  %sv%s%s' "$C" "$Z" "$W" "$Z" "$D" "$VERSION" "$Z"
  if ((width>=55)); then printf '    %s%s%s' "$C" "$1" "$Z"; fi
  printf '\n'; line
}
howto(){
  size; headbar 'СПРАВКА'
  cat <<'HELP'
 sudo fasty-guard                 меню в интерактивном терминале
 sudo fasty-guard setup-max       MAX сразу, включая TCP/25 и выход docker0, br-*
 fasty-guard fleet max HOST ...   проверка списка по SSH с рабочего компьютера
 sudo fasty-guard verify [max|plus] проверка активной защиты и процесса Xray
 sudo fasty-guard setup-plus      постоянный PLUS без пробы, весь VPS и TCP/25
 sudo fasty-guard status          режим и накопленные счётчики
 sudo fasty-guard monitor [1-60]  мониторинг, интервал в секундах
 sudo fasty-guard rollback        вернуть программу 2.1 после обновления в BLOCK
 sudo fasty-guard risks           сводка ожидающих TCP-подключений без адресов
 sudo fasty-guard doctor          проверка ноды и активных правил
 sudo fasty-guard json            снимок для обработки скриптами
 sudo fasty-guard logs            журнал службы
 sudo fasty-guard check           проверка правил без применения
 sudo fasty-guard trial audit     из block, 10 мин подсчёта новых правил
 sudo fasty-guard trial plus      из block, 10 мин фильтрации новых правил
 sudo fasty-guard plus            BLOCK + расширения, без эвристики SYN
 sudo fasty-guard trial [strong]  пробный режим на 10 минут
 sudo fasty-guard observe         только наблюдение
 sudo fasty-guard block           сигнатуры и исходящий TCP/25
 sudo fasty-guard strong          дополнительно эвристика µTP SYN
 sudo fasty-guard remove          удалить только Fasty Guard 2
 sudo fasty-guard update SHA256   проверенное обновление с GitHub
 fasty-guard version              версия
 Установить из файла: sudo bash fasty-guard.sh setup
HELP
}
get_value(){ cat "$1" 2>/dev/null || printf '%s' '?'; }
declare -A pkts=() octets=() prev=()
prior_time=0
readstate(){
  local snap name p b dev dir count val
  snap=$(nft -t list table inet "$tab" 2>/dev/null) || return 1
  [[ $snap == *"chain fasty_output_v2 {"* ]] || return 1
  now=$(date +%s)
  active=missing; rx=0; tx=0; total=0; dropped=0; sizebytes=0; seconds_left=0
  pkts=(); octets=()
  while read -r name p b; do
    case "$name" in
      mode) active=$p ;;
      tcp_handshake|utp_data|dht_query|udp_tracker|http_tracker|smtp25|utp_syn_candidate|udp_announce|utp_sack|http_extra|utp_flow|smtp25_forward|utp_syn_strict|dht_alt|bt_search|http_path)
        [[ $p =~ ^[0-9]+$ && $b =~ ^[0-9]+$ ]] || return 1
        pkts[$name]=$p; octets[$name]=$b ;;
    esac
  done < <(awk '
    $1=="counter" && $3=="{" {name=$2;next}
    $1=="packets" && name!="" {print name,$2,$4;name=""}
    /goto mode_/ {for(i=1;i<=NF;i++) if($i=="goto"){sub(/^mode_/,"",$(i+1));print "mode",$(i+1)}}' <<<"$snap")
  [[ $active =~ ^(observe|block|strong|audit|plus|max)$ ]] || return 1
  names=("${base_names[@]}")
  if [[ $active == audit || $active == plus || $active == max ]]; then names+=("${extra_names[@]}"); fi
  if [[ $active == max ]]; then names+=("${max_names[@]}"); fi
  [[ ${#pkts[@]} == ${#names[@]} ]] || return 1
  for name in "${names[@]}"; do [[ -n ${pkts[$name]+x} ]] || return 1; done
  saved=$(get_value "$root/mode")
  [[ $saved =~ ^(observe|block|strong|plus|max)$ ]] || return 1
  ports=()
  mapfile -t ports <"$root/devices" || return 1
  ((${#ports[@]})) || return 1
  for dev in "${ports[@]}"; do
    safe_device "$dev" || return 1
    for dir in rx tx; do
      val=$(get_value "/sys/class/net/$dev/statistics/${dir}_bytes")
      if [[ $val =~ ^[0-9]+$ ]]; then
        if [[ $dir == rx ]]; then rx=$((rx+val)); else tx=$((tx+val)); fi
      fi
    done
  done
  for name in "${names[@]}"; do
    count=${pkts[$name]}
    total=$((total+count)); sizebytes=$((sizebytes+octets[$name]))
    if is_drop "$name"; then
      dropped=$((dropped+count))
    fi
  done
  trial_now=0
  if [[ -s $tokenfile ]]; then
    trial_now=1
    val=$(stat -c %Y "$tokenfile" 2>/dev/null || echo 0)
    seconds_left=$((val+600-now))
    if ((seconds_left<0)); then seconds_left=0; fi
  fi
  elapsed=$((now-prior_time))
  if [[ ${prev_mode:-} != "$active" ]] || ((prior_time==0 || elapsed<1 || total<${prior_total:-0})); then elapsed=0; fi
}
remember(){
  local n
  for n in "${names[@]}"; do prev[$n]=${pkts[$n]}; done
  prior_time=$now; prev_mode=$active; prior_total=$total; prior_rx=$rx; prior_tx=$tx
}
# Read the old, independent filter. Its time window and scope can differ.
# Never add legacy numbers to the Guard totals. Only parse the known four rules.
legacy(){
  local raw totals tables
  old_state=absent
  old_out4=0; old_out6=0; old_fwd4=0; old_fwd6=0
  if ! raw=$(nft -t list table inet fasty_antispam 2>/dev/null); then
    if ! tables=$(nft list tables) || grep -Fxq 'table inet fasty_antispam' <<<"$tables"; then old_state=unknown; fi
    return 0
  fi
  old_state=unknown
  totals=$(awk '
    $1=="chain" {chain=$2}
    $1=="type" && $2=="filter" && $3=="hook" && $4==chain && $5=="priority" && ($6=="-20;" || ($6=="filter" && $7=="-" && $8=="20;")) {hook[chain]++}
    $1=="meta" && $2=="nfproto" && ($3=="ipv4" || $3=="ipv6") && (chain=="output" || chain=="forward") {
      p=4
      if (chain=="output") {
        if ($4!="oifname" || $5!="!=" || $6!="\"lo\"") next
        p=7
      }
      if ($p!="tcp" || $(p+1)!="dport" || $(p+2)!="25" || $(p+3)!="counter" ||
          $(p+4)!="packets" || $(p+5)!~/^[0-9]+$/ || $(p+6)!="bytes" || $(p+8)!="reject" ||
          $(p+9)!="with" || $(p+10)!="tcp" || $(p+11)!="reset" || NF!=p+11) next
      k=chain $3; seen[k]++; val[k]=$(p+5)
    }
    END{
      if(hook["output"]!=1 || hook["forward"]!=1 || seen["outputipv4"]!=1 || seen["outputipv6"]!=1 ||
         seen["forwardipv4"]!=1 || seen["forwardipv6"]!=1)exit 1
      print val["outputipv4"],val["outputipv6"],val["forwardipv4"],val["forwardipv6"]
    }' <<<"$raw") || return 0
  read -r old_out4 old_out6 old_fwd4 old_fwd6 <<<"$totals"
  old_state=recognized
}
legacy_line(){
  legacy
  case $old_state in
    recognized) printf ' %sSMTP отдельно · fasty_antispam · OUT v4/v6 %s/%s · FWD %s/%s%s\n' "$D" "$old_out4" "$old_out6" "$old_fwd4" "$old_fwd6" "$Z" ;;
    unknown) echo ' fasty_antispam · не удалось проверить внешние правила' ;;
  esac
}
asjson(){
  local n comma=
  printf '{"version":"%s","time":%d,"mode":"%s","persistent":"%s","trial":%d,"remaining":%d,"matches":%d,"dropped":%d,"interfaces":[' "$VERSION" "$now" "$active" "$saved" "$trial_now" "$seconds_left" "$total" "$dropped"
  for n in "${ports[@]}"; do printf '%s"%s"' "$comma" "$n"; comma=,; done
  printf '],"counters":{'
  comma=
  for n in "${names[@]}"; do printf '%s"%s":{"packets":%s,"bytes":%s}' "$comma" "$n" "${pkts[$n]}" "${octets[$n]}"; comma=,; done
  legacy
  printf '},"legacy_antispam":{"state":"%s"' "$old_state"
  if [[ $old_state == recognized ]]; then
    printf ',"output_ipv4":%s,"output_ipv6":%s,"forward_ipv4":%s,"forward_ipv6":%s' "$old_out4" "$old_out6" "$old_fwd4" "$old_fwd6"
  fi
  printf '}}\n'
}
fmt_bytes(){
  local v=$1 i=0
  local units=(B KiB MiB GiB TiB PiB)
  while ((v>=1024 && i<5)); do v=$((v/1024)); i=$((i+1)); done
  pretty="$v ${units[$i]}"
}
mbit(){
  local n=$((($1-$2)*8/elapsed/100000))
  if ((n<0)); then n=0; fi
  pretty="$((n/10)).$((n%10))"
}
dashboard(){
  local layout=$1 i n label colour modecolour rate delta disp timeleft pretty host ips up down op compact=0 hidden=0
  size; headbar "$layout"
  modecolour=$G
  [[ $active != observe ]] || modecolour=$Y
  [[ $active != strong ]] || modecolour=$R
  host=$(uname -n); host=${host//[^a-zA-Z0-9._-]/}
  printf ' %s%s%s  %s  %s%s%s\n' "$modecolour" "${active^^}" "$Z" "${host:0:20}" "$D" "${ports[*]}" "$Z"
  if ((trial_now)); then
    printf ' %sПроба • ~%02d:%02d → %s%s\n' "$Y" "$((seconds_left/60))" "$((seconds_left%60))" "$saved" "$Z"
  elif [[ $active != "$saved" ]]; then
    printf ' %sПосле перезапуска: %s%s\n' "$Y" "$saved" "$Z"
  fi
  if ((width>=54)); then
    printf ' Совпадений %s%d%s   Отброшено %s%d%s   %s%s%s\n' "$W" "$total" "$Z" "$W" "$dropped" "$Z" "$D" "$(date -u +%T) UTC" "$Z"
  else
    printf ' Всего %d  ·  Сброс %d\n' "$total" "$dropped"
  fi
  if [[ $layout == LIVE ]]; then
    down='–'; up='–'
    if ((elapsed>0)); then
      mbit "$rx" "$prior_rx"; down=$pretty
      mbit "$tx" "$prior_tx"; up=$pretty
    fi
    printf ' %s↓ %s   ↑ %s Мбит/с%s\n' "$C" "$down" "$up" "$Z"
  fi
  line
  if [[ $layout == MENU ]] && ((rows<${#names[@]}+16)); then compact=1; fi
  if ((width>=58)); then
    printf ' %sСигнатура           Пакеты      Объём      пак/с   Действие%s\n' "$D" "$Z"
  else
    printf ' %sСигнатура      Пакеты  Режим%s\n' "$D" "$Z"
  fi
  for i in "${!names[@]}"; do
    n=${names[i]}; label=${titles[i]}
    if ((compact && pkts[$n]==0)); then hidden=$((hidden+1)); continue; fi
    if ! is_drop "$n"; then
      colour=$C; op=COUNT
    else
      colour=$Y; op=DROP
    fi
    fmt_bytes "${octets[$n]}"; rate='-'
    if ((elapsed>0)); then
      delta=$((pkts[$n]-${prev[$n]:-0}))
      if ((delta>=0)); then rate="$((delta/elapsed)).$((delta*10/elapsed%10))"; fi
    fi
    if [[ $i == 1 || $i == 6 ]]; then label=${label/µ/u}; fi
    if ((width>=58)); then
      printf ' %-15s%10s%11s%11s    %s%s%s\n' "$label" "${pkts[$n]}" "$pretty" "$rate" "$colour" "$op" "$Z"
    else
      printf ' %-13s%8s  %s%s%s\n' "$label" "${pkts[$n]}" "$colour" "$op" "$Z"
    fi
  done
  if ((hidden)); then printf ' %sСкрыто нулевых счётчиков: %d · 1 — все%s\n' "$D" "$hidden" "$Z"; fi
  line
  legacy_line
  if [[ $layout == LIVE ]]; then
    printf ' %sQ%s  Выход    %s%s UTC%s\n' "$C" "$Z" "$D" "$(date -u +%T)" "$Z"
  elif [[ $layout != MENU ]]; then
    printf ' %sПакеты с момента загрузки правил.%s\n' "$D" "$Z"
  fi
}
screen_in(){
  printf '\e[?1049h\e[?25l\e[2J\e[H'
  trap 'printf "\\e[0m\\e[?25h\\e[?1049l"' EXIT
  trap 'exit 130' INT TERM HUP
}
frame(){
  local s=$1
  s=${s//$'\n'/$'\e[K\n'}
  printf '\e[H%s\e[K\e[J' "$s"
}
monitor(){
  local delay=${1:-2} key result
  [[ $delay =~ ^([1-9]|[1-5][0-9]|60)$ ]] || die 'Interval 1..60 seconds.'
  tty_ok || die 'Use status or json outside an interactive terminal.'
  screen_in
  while :; do
    if readstate; then
      frame "$(dashboard LIVE)"
      remember
    else
      frame " Нет данных nftables. Проверьте doctor. Q — выход."
      prior_time=0
    fi
    if read -rsn1 -t "$delay" key; then
      case "$key" in q|Q|'') break;; esac
    else
      result=$?
      if ((result==1)); then break; fi
    fi
  done
}
risks(){
  local counts
  command -v ss >/dev/null || die 'Missing ss (iproute2).'
  counts=$(ss -Hnt state syn-sent | awk '
    {p=$NF; sub(/^.*:/,"",p); if(p!~/^[0-9]+$/)next
     all++; if(p==25) mail++; if(p==445 || p==139) smb++
     if(p==23 || p==22 || p==3389) admin++
     if(p==465 || p==587) submit++
     ports[p]=1}
    END{for(p in ports)cnt++
      printf " TCP SYN-SENT    %d    Разных портов    %d\n",all,cnt
      printf " SMTP 25         %d    Почта 465/587    %d\n",mail,submit
      printf " SMB 139/445     %d    SSH/Telnet/RDP   %d\n",smb,admin}') || die 'Cannot read TCP statistics.'
  size; headbar 'TCP'
  printf '%s\n' "$counts"
  echo ' Снимок ожидающих соединений всего хоста.'
  echo ' Повторы и недоступные узлы тоже дают значения.'
  echo ' Цифры не доказывают спам или сканирование.'
}
doctor(){
  size; headbar 'ПРОВЕРКА'
  local bad=0 real old
  printf ' Linux %s · %s\n' "$(uname -r)" "$(nft --version)"
  if [[ $(docker inspect -f '{{.HostConfig.NetworkMode}} {{.State.Running}}' remnanode 2>/dev/null || :) == 'host true' ]]; then
    echo " ${G}OK${Z}  remnanode · host"
  else echo " ${R}!!${Z}  Проверьте remnanode и NetworkMode"; bad=1; fi
  if systemctl is-active --quiet "$unit" && systemctl is-enabled --quiet "$unit"; then
    echo " ${G}OK${Z}  systemd · активен, автозапуск включён"
  else echo " ${R}!!${Z}  Проверьте $unit"; bad=1; fi
  if readstate; then
    echo " ${G}OK${Z}  nftables · $active · ${#names[@]} счётчиков"
    if ((trial_now)); then
      if systemctl is-active --quiet "fasty-guard-$(cat "$tokenfile").timer"; then
        echo " ${G}OK${Z}  Таймер отката · ~$seconds_left с"
      else echo " ${R}!!${Z}  Таймер отката недоступен"; bad=1; fi
    elif [[ $active != "$saved" ]]; then echo " ${R}!!${Z}  Активный и сохранённый режимы отличаются"; bad=1; fi
  else echo " ${R}!!${Z}  Нет активной таблицы или счётчиков"; bad=1; fi
  real=$(discover || :)
  if [[ -n $real && $real == "$(get_value "$root/devices")" ]]; then
    printf ' %sOK%s  Интерфейсы · %s\n' "$G" "$Z" "${real//$'\n'/ }"
  else echo " ${R}!!${Z}  Проверьте маршруты по умолчанию"; bad=1; fi
  if "$ctl" check; then echo " ${G}OK${Z}  Проверка правил"; else bad=1; fi
  if [[ ${active:-} == max ]]; then
    if max_rules; then echo " ${G}OK${Z}  MAX · OUTPUT + FORWARD · правила сверены"
    else echo " ${R}!!${Z}  MAX · проверьте целостность активных правил"; bad=1; fi
  fi
  legacy_line
  old=$(nft list tables | grep -E '^table (ip6?|inet) fasty' | grep -v " $tab$" | grep -vFx 'table inet fasty_antispam' || :)
  if [[ -n $old ]]; then
    printf ' %sДругие таблицы Fasty продолжают работать%s\n%s\n' "$Y" "$Z" "$old"
  fi
  return "$bad"
}
prompt(){
  local answer=
  printf '\n %s%s%s\n Подтвердите словом %s%s%s: ' "$Y" "$1" "$Z" "$W" "$2" "$Z"
  read -r answer || return 1
  [[ $answer == "$2" ]]
}
menu(){
  local k cmd msg label
  tty_ok || die 'Use sudo fasty-guard status'
  screen_in
  while :; do
    printf '\e[H\e[2J'
    if readstate; then dashboard MENU; else size; headbar 'НЕТ ДАННЫХ'; echo ' Проверьте службу и правила через D.'; fi
    if ((width>=56)); then
      printf ' %s1%s Мониторинг   %s2%s Проба 10 мин    %s3%s Блокировка\n' "$C" "$Z" "$C" "$Z" "$C" "$Z"
      printf ' %s4%s Наблюдение   %s5%s Проба strong    %s6%s Strong\n' "$C" "$Z" "$C" "$Z" "$C" "$Z"
      printf ' %sD%s Диагностика  %sL%s Журнал          %sH%s Справка\n' "$C" "$Z" "$C" "$Z" "$C" "$Z"
      printf ' %sX%s Удалить      %sQ%s Выход\n' "$R" "$Z" "$C" "$Z"
    else
      printf ' 1 Мониторинг   2 Проба 10 мин\n 3 Блокировка   4 Наблюдение\n 5 Тест strong  6 Strong\n D Проверка     L Журнал\n H Помощь       X Удаление\n Q Выход\n'
    fi
    if ((width>=56)); then
      printf ' %sA%s Аудит 10 мин  %sP%s Тест PLUS 10 мин  %s7%s Сохранить PLUS   R TCP\n' "$C" "$Z" "$C" "$Z" "$C" "$Z"
    else
      printf ' A Аудит 10 мин P Тест PLUS\n 7 Сохранить PLUS   R TCP\n'
    fi
    printf ' %s8%s MAX   %sV%s Проверка защиты\n' "$C" "$Z" "$C" "$Z"
    printf ' %s›%s ' "$C" "$Z"
    read -rsn1 k || return 0
    printf '\n\e[?25h'
    case "$k" in
      q|Q) return 0 ;;
      1) (monitor 2) || :; printf '\e[?1049h\e[?25l'; continue ;;
      r|R) "$ctl" risks || : ;;
      d|D) "$ctl" doctor || : ;;
      v|V) "$ctl" verify || : ;;
      l|L) "$ctl" logs || : ;;
      h|H) "$ctl" help ;;
      2|3|4|5|6|7|8|a|A|p|P|x|X)
        case "$k" in
          a|A) cmd=(trial audit); msg='Из BLOCK на 10 мин. Новые совпадения только считаем.'; label=trial ;;
          p|P) cmd=(trial plus); msg='Из BLOCK на 10 мин. Новые совпадения блокируем.'; label=trial ;;
          8) cmd=(setup-max); msg='Постоянный MAX без таймера. Фильтровать выход с хоста и docker0/br-*, включая TCP/25?'; label=max ;;
          7) cmd=(plus); msg='Сохранить PLUS с блокировкой TCP/25 и новых совпадений?'; label=plus ;;
          2) cmd=(trial); msg='Проба на 10 мин. Сигнатуры и TCP/25 для всего VPS.'; label=trial ;;
          3) cmd=(block); msg='Постоянно блокировать сигнатуры и TCP/25 на всём VPS?'; label=block ;;
          4) cmd=(observe); msg='Отключить блокировку Guard 2 и оставить подсчёт?'; label=observe ;;
          5) cmd=(trial strong); msg='Проба на 10 мин. Добавится эвристика µTP с риском ошибок.'; label=trial ;;
          6) cmd=(strong); msg='Постоянный block + µTP SYN. Возможны ложные срабатывания.'; label=strong ;;
          x|X) cmd=(remove); msg='Удалить Fasty Guard 2 вместе с его правилами?'; label=remove ;;
        esac
        echo ' При смене режима счётчики обнуляются.'
        if prompt "$msg" "$label"; then
          if "$ctl" "${cmd[@]}"; then
            if [[ $label == remove ]]; then return 0; fi
            echo " ${G}Готово.${Z}"
          else echo " ${R}Команда завершилась с ошибкой. Проверьте D.${Z}"; fi
        else echo ' Отменено.'; fi ;;
      *) continue ;;
    esac
    printf '\n Enter — вернуться в меню '
    read -r _ || return 0
    printf '\e[?25l'
  done
}
# One verified file. The 2.0 migration changes only the controller; no live rule reload.
digest(){ local hash; hash=$(sha256sum -- "$1") || return 1; printf '%s' "${hash%% *}"; }
# Inspect both the saved setting and kernel rules. Avoid resetting working PLUS nodes.
plus_ready(){
  local rules dev
  readstate || return 1
  [[ $active == plus && $saved == plus && ! -e $tokenfile ]] || return 1
  rules=$(nft -t list table inet "$tab") || return 1
  [[ $rules == *"hook output"* ]] || return 1
  for dev in "${ports[@]}"; do
    [[ $rules == *"oifname \"$dev\" ct direction original goto mode_plus"* ]] || return 1
  done
  awk '
    $NF=="drop" && $(NF-2)=="name" {
      name=$(NF-1); gsub(/"/,"",name); hits[name]++
    }
    END {
      ok=(hits["dht_query"]==3 && hits["http_extra"]==33 && hits["http_tracker"]==22 &&
          hits["smtp25"]==1 && hits["tcp_handshake"]==11 && hits["udp_announce"]==7 &&
          hits["udp_tracker"]==1 && hits["utp_data"]==3 && hits["utp_flow"]==4 &&
          hits["utp_sack"]==6 && !hits["utp_syn_candidate"])
      exit !ok
    }' <<<"$rules"
}
# Stateful counters and dynamic set members are excluded from the runtime fingerprint.
# This detects drift in our own rules, not tampering by a privileged administrator.
max_hash(){
  local sum
  sum=$(nft -snt list table inet "$tab" | sha256sum) || return 1
  printf '%s' "${sum%% *}"
}
max_rules(){
  local kernel dev actual
  [[ -s $stamp ]] || return 1
  actual=$(max_hash) || return 1
  [[ $actual =~ ^[0-9a-f]{64}$ && $actual == "$(get_value "$stamp")" ]] || return 1
  kernel=$(nft -t list table inet "$tab") || return 1
  [[ $kernel == *"hook output"* && $kernel == *"hook forward"* ]] || return 1
  for dev in "${ports[@]}"; do
    [[ $kernel == *"oifname \"$dev\" ct direction original goto mode_max"* &&
       $kernel == *"oifname \"$dev\" ct direction original goto docker_egress"* ]] || return 1
  done
  [[ $kernel == *'iifname "docker0" goto routed_max'* && $kernel == *'iifname "br-*" goto routed_max'* ]] || return 1
  awk '
    $NF=="drop" && $(NF-2)=="name" {name=$(NF-1);gsub(/"/,"",name); hits[name]++}
    END {
      ok=(hits["dht_query"]==3 && hits["http_extra"]==33 && hits["http_tracker"]==22 &&
          hits["smtp25"]==1 && hits["tcp_handshake"]==11 && hits["udp_announce"]==19 &&
          hits["udp_tracker"]==1 && hits["utp_data"]==3 && hits["utp_flow"]==4 &&
          hits["utp_sack"]==30 && !hits["utp_syn_candidate"] && hits["smtp25_forward"]==1 &&
          hits["utp_syn_strict"]==1 && hits["dht_alt"]==12 && hits["bt_search"]==1 && hits["http_path"]==22)
      exit !ok
    }' <<<"$kernel"
}
ready(){
  if [[ $1 == plus ]]; then plus_ready; return; fi
  [[ $1 == max ]] && readstate && [[ $active == max && $saved == max && ! -e $tokenfile ]] && max_rules
}
verify(){
  local want=${1:-} core routes
  [[ -z $want || $want == plus || $want == max ]] || die 'Usage: verify [max|plus]'
  verify_node
  systemctl is-active --quiet "$unit" && systemctl is-enabled --quiet "$unit" || die 'Service inactive or autostart disabled.'
  readstate || die 'No readable Guard rules. Run doctor.'
  [[ -n $want ]] || want=$active
  [[ $want == max || $want == plus ]] || die "Expected permanent PLUS or MAX. Found $active."
  [[ $active == "$want" && $saved == "$want" && ! -e $tokenfile ]] || die "Need permanent $want. Active=$active saved=$saved trial=$trial_now."
  routes=$(discover) || die 'Cannot read default routes.'
  [[ $routes == "$(get_value "$root/devices")" ]] || die 'Default route changed.'
  ready "$want" || die "Cannot verify $want rules. Run doctor."
  core=$(docker top remnanode -eo pid,comm | awk '$1~/^[0-9]+$/ && ($2=="rw-core" || $2=="xray"){print $2; found=1} END{exit !found}') || die 'Cannot confirm rw-core/xray in remnanode.'
  printf 'OK  %s  %s  persistent=%s  trial=0  counters=%s  core=%s  version=%s\n' "$(uname -n)" "${active^^}" "$saved" "${#names[@]}" "${core%%$'\n'*}" "$VERSION"
}
deploy(){
  local current new requested=${action#setup-}
  local -a install_flags=()
  if [[ $action == setup-plus || $action == setup-max ]]; then
    verify_node
    install_flags=("--$requested")
  fi
  [[ -f $self && $self != /dev/* ]] || die 'Download to a regular file first.'
  if [[ ! -e $ctl ]]; then
    "$BASH" "$self" install "${install_flags[@]}"
  else
    [[ -f $ctl && ! -L $ctl ]] || die 'Unexpected controller.'
    exec 8>/run/fasty-guard-v2.install.lock
    flock -n 8 || die 'Busy.'
    current=$(digest "$ctl")
    new=$(digest "$self")
    if [[ $current == "$new" ]]; then
      echo "Уже установлена версия $VERSION. Правила не изменены."
    elif [[ $current == "$baseline" || $current == "$stable" || $current == "$v220" || $current == "$v221" ]]; then
      [[ ! -e $tokenfile || $action == setup-plus || $action == setup-max ]] || die 'Wait for trial to finish.'
      [[ -f $unitfile ]] && grep -Fqx "ExecStart=$ctl load" "$unitfile" || die 'Unexpected service file.'
      "$BASH" "$self" check
      "$BASH" "$self" doctor
      exec 9>/run/fasty-guard-v2.lock
      flock -w 10 9 || die 'Busy.'
      [[ ( ! -e $tokenfile || $action == setup-plus || $action == setup-max ) && $(digest "$ctl") == "$current" ]] || die 'State changed. Retry later.'
      tmp=$(mktemp /usr/local/sbin/.fasty-guard.XXXXXXXX)
      install -m 0750 "$self" "$tmp"
      [[ $(digest "$tmp") == "$new" ]] || die 'Copy failed.'
      if [[ $current == "$stable" ]]; then
        [[ ! -e $root/previous && ! -L $root/previous ]] || die 'Backup exists.'
        install -m 0700 "$ctl" "$root/previous"
        [[ $(digest "$root/previous") == "$stable" ]] || die 'Backup failed.'
      fi
      mv -fT "$tmp" "$ctl"
      tmp=
      exec 9>&-
      echo "Обновление → $VERSION. Режим и счётчики сохранены."
    else
      die 'Unknown or modified version. No changes.'
    fi
    exec 8>&-
  fi
  if [[ $action == setup-plus || $action == setup-max ]]; then
    "$ctl" "$requested" --direct
    "$ctl" doctor
    if [[ $requested == max ]]; then verify max; return; fi
    ready "$requested" || die "Failed to verify $requested. Run sudo fasty-guard doctor."
    printf 'OK  %s  %s  persistent=%s  trial=0  counters=%s\n' "$(uname -n)" "${requested^^}" "$requested" "${#names[@]}"
  elif tty_ok; then exec "$ctl" menu; else "$ctl" status; fi
}
revert_controller(){
  exec 8>/run/fasty-guard-v2.install.lock
  flock -n 8 || die 'Busy.'
  exec 9>/run/fasty-guard-v2.lock
  flock -w 10 9 || die 'Busy.'
  [[ $self == "$ctl" && -f $root/previous && ! -L $root/previous && $(digest "$root/previous") == "$stable" ]] || die 'Verified 2.1.0 backup not found.'
  [[ ! -e $tokenfile ]] && readstate && [[ $active == block && $saved == block ]] || die 'First run sudo fasty-guard block.'
  tmp=$(mktemp /usr/local/sbin/.fasty-guard.XXXXXXXX)
  install -m 0750 "$root/previous" "$tmp"
  [[ $(digest "$tmp") == "$stable" ]] || die 'Copy failed.'
  "$BASH" -n "$tmp"
  mv -fT "$tmp" "$ctl"
  tmp=
  rm -f "$root/previous"
  "$ctl" version
}
upgrade(){
  local hash=${1:-}
  [[ $hash =~ ^[0-9a-f]{64}$ ]] || die "sudo fasty-guard update SHA256   •   https://github.com/$REPO"
  tmp=$(mktemp /run/fasty-guard.update.XXXXXXXX)
  curl -q --proto '=https' -fsS --connect-timeout 10 --max-time 60 --max-filesize 524288 "https://raw.githubusercontent.com/$REPO/main/fasty-guard.sh" -o "$tmp"
  [[ $(digest "$tmp") == "$hash" ]] || die 'SHA-256 mismatch. No changes.'
  "$BASH" -n "$tmp"
  "$BASH" "$tmp" setup
}

if [[ $# -eq 0 ]] && tty_ok; then action=menu; fi
case "$action" in
  help|-h|--help) howto; exit 0 ;;
  version|-V|--version) echo "Fasty Guard $VERSION"; exit 0 ;;
esac
[[ $EUID -eq 0 ]] || die 'Run with sudo.'
case "$action" in
  setup|setup-plus|setup-max)
    [[ $# == 1 ]] || die 'Usage: setup, setup-plus or setup-max'
    deploy; exit 0 ;;
  install|remove)
    exec 8>/run/fasty-guard-v2.install.lock
    flock -n 8 || die 'Another install/remove is running.' ;;
  menu) menu; exit 0 ;;
  monitor|watch) monitor "${2:-2}"; exit 0 ;;
  status|json)
    readstate || die 'Cannot read active Fasty Guard rules. Run sudo fasty-guard doctor.'
    if [[ $action == json ]]; then asjson; else dashboard STATUS; fi
    exit 0 ;;
  risks) risks; exit 0 ;;
  rollback) revert_controller; exit 0 ;;
  logs) exec journalctl -u "$unit" -n 25 --no-pager -o short-iso ;;
  doctor) doctor; exit $? ;;
  verify) verify "${2:-}"; exit 0 ;;
  update) upgrade "${2:-}"; exit 0 ;;
esac
if [[ $action == install ]]; then
  for x in nft ip awk grep sort flock mktemp install systemctl systemd-run docker; do
    command -v "$x" >/dev/null || die "Missing $x"
  done
  [[ -f $0 ]] && [[ $0 != /dev/* ]] || die 'Save this script as a regular file before installation.'
  for f in "$ctl" "$root" "$unitfile" "$tokenfile"; do
    [[ ! -e $f && ! -L $f ]] || die "Exists: $f. Check sudo fasty-guard status"
  done
  inventory
  ((have==0)) || die 'Existing table. No changes.'
  [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] || die 'Existing unit or no systemd.'
  verify_node
  devices=$(discover) || die 'No main default route.'
  while IFS= read -r dev; do
    safe_device "$dev" || die "Unsupported interface: $dev"
    ip link show dev "$dev" >/dev/null || die "Unknown device: $dev"
    echo "Uplink: $dev"
  done <<<"$devices"
  initial=observe
  case ${2:-} in --plus) initial=plus ;; --max) initial=max ;; '') ;; *) die 'Unknown installation mode.' ;; esac
  echo "Initial mode: $initial. Existing filters remain in effect."
  mkdir -m 700 "$root"
  rollback_install(){
    trap - EXIT INT TERM
    set +e
    echo 'Rolling back this installation only.' >&2
    systemctl disable --now "$unit" >/dev/null 2>&1
    if [[ -x $ctl ]] && ! "$ctl" unload; then
      echo "Check sudo nft list table inet $tab. Files retained." >&2
    else
      rm -f "$unitfile" "$ctl" "$root"/{mode,devices,mode.new}
      rmdir "$root"
      systemctl daemon-reload
    fi
    exit 1
  }
  trap rollback_install EXIT
  trap 'exit 1' INT TERM
  printf '%s\n' "$devices" > "$root/devices"
  echo "$initial" > "$root/mode"
  install -m 0750 "$0" "$ctl"
  "$ctl" check
  cat >"$unitfile" <<'UNIT'
[Unit]
Description=Fasty Guard 2 dedicated exit egress checks
After=nftables.service ufw.service
Before=docker.service

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/usr/local/sbin/fasty-guard load
ExecStop=/usr/local/sbin/fasty-guard unload

[Install]
WantedBy=multi-user.target
UNIT
  chmod 0644 "$unitfile"
  systemctl daemon-reload
  systemctl enable --now "$unit"
  "$ctl" status
  if [[ $initial == plus || $initial == max ]]; then
    ready "$initial" || die "Failed to verify $initial during installation."
  fi
  trap - EXIT INT TERM
  if [[ $initial == observe ]]; then
    echo 'Ready. Trial: sudo fasty-guard trial   Remove: sudo fasty-guard remove'
  fi
  exit 0
fi
[[ -d $root && -f $root/mode && -f $root/devices && -f $ctl ]] || die 'Not installed. Run sudo bash fasty-guard.sh install'
if [[ $action == remove ]]; then
  [[ -f $unitfile ]] && grep -Fqx "ExecStart=$ctl load" "$unitfile" || die 'Unexpected service file.'
  systemctl disable --now "$unit"
  "$ctl" unload
  if [[ -f $root/previous && ! -L $root/previous && $(digest "$root/previous") == "$stable" ]]; then rm -f "$root/previous"; fi
  rm -f "$root"/{mode,devices,mode.new} "$unitfile" "$ctl"
  rmdir "$root"
  systemctl daemon-reload
  echo 'Removed fasty-guard only.'
  exit 0
fi
exec 9>/run/fasty-guard-v2.lock
flock -w 15 9 || die 'Busy.'
inventory
clear_trial(){
  local prior=
  if [[ -s $tokenfile ]]; then
    prior=$(cat "$tokenfile")
    rm -f "$tokenfile"
    if [[ $action != restore && $prior =~ ^[0-9a-f-]{36}$ ]]; then
      systemctl stop --no-block "fasty-guard-$prior.timer" >/dev/null 2>&1 || :
    fi
  fi
}
if [[ $action == unload ]]; then
  if ((have)); then nft delete table inet "$tab"; fi
  clear_trial
  rm -f -- "$stamp"
  exit 0
fi
devices=$(cat "$root/devices")
[[ -n $devices ]] || die 'Missing interfaces.'
mapfile -t uplinks <<<"$devices"
for dev in "${uplinks[@]}"; do safe_device "$dev" || die 'Invalid saved interface.'; done
persistent=$(cat "$root/mode")
case "$persistent" in observe|block|strong|plus|max) ;; *) die 'Invalid saved mode.';; esac
check_uplinks(){
  local current
  current=$(discover) || { echo 'No main default route.' >&2; return 1; }
  [[ $devices == "$current" ]] || { echo "WARNING: default routes changed. Current: $current. Recheck installation." >&2; return 1; }
}
case "$action" in
  load) mode=$persistent ;;
  check)
    mode=$persistent
    if [[ -s $tokenfile ]]; then
      readstate || die 'Cannot verify active trial.'
      mode=$active
    fi ;;
  restore)
    [[ -s $tokenfile && $(cat "$tokenfile") == "${2:-}" ]] || exit 0
    mode=$persistent ;;
  observe|block|strong|plus|max|trial)
    systemctl is-active --quiet "$unit" || die 'Service inactive.'
    mode=$action
    if [[ $action == trial ]]; then
      mode=${2:-block}
      [[ $mode =~ ^(block|strong|audit|plus)$ ]] || die 'trial [block|strong|audit|plus]'
      [[ ! -e $tokenfile ]] || die 'Trial already active.'
      [[ $mode != "$persistent" ]] || die 'Already active.'
    fi
    if [[ $mode != observe ]]; then
      verify_node
      check_uplinks || die 'Check interfaces.'
    fi
    if [[ $action == max && ${2:-} != --direct ]]; then die 'Use sudo fasty-guard setup-max'; fi
    if [[ ( $action == plus || $action == max ) && ${2:-} == --direct ]]; then
      systemctl is-enabled --quiet "$unit" || die 'Autostart disabled.'
      if ready "$action"; then
        echo "${action^^} already active. Counters preserved."
        exit 0
      fi
    elif [[ $mode == audit || $mode == plus ]]; then
      [[ $persistent == block || ( $persistent == plus && $action == plus ) ]] || die 'Set permanent BLOCK first.'
      if [[ $action == plus && $persistent != plus ]]; then
        readstate && [[ $active == plus && $trial_now == 1 && $seconds_left -gt 0 ]] || die 'First run sudo fasty-guard trial plus.'
      fi
      if [[ $action == trial ]]; then
        readstate && [[ $active == block ]] || die 'Need active BLOCK.'
      fi
    fi
    ;;
  *) howto; exit 2 ;;
esac
# nft transaction. Counters start over on every successful activation/mode change.
verdict=drop
[[ $mode != observe ]] || verdict=return
synverdict=return
[[ $mode != strong ]] || synverdict=drop
tmp=$(mktemp /run/fasty-guard.XXXXXXXX)
rule(){ printf 'add rule inet %s %s %s\n' "$tab" "$1" "$2"; }
chain(){ printf 'add chain inet %s %s\n' "$tab" "$1"; }
# Compare exact plaintext strings in individual packets, using transport-relative offsets.
handshake(){
  local at=$1
  printf '@th,%d,128 0x13426974546f7272656e742070726f74 @th,%d,32 0x6f636f6c' "$at" "$((at+128))"
}
build(){
  local dev w pos rest pre slot next extra=
  case "$mode" in audit) extra=return ;; plus|max) extra=drop ;; esac
  if ((have)); then echo "delete table inet $tab"; fi
  echo "create table inet $tab"
  for n in smtp25 dht_query udp_tracker utp_data utp_syn_candidate tcp_handshake http_tracker; do
    echo "add counter inet $tab $n"
  done
  if [[ -n $extra ]]; then
    # Four small in-kernel sets. Only transient conntrack IDs, no endpoint lists or packet logs.
    for slot in 0 1 2 3; do
      echo "add set inet $tab syn_$slot { typeof ct id; flags dynamic,timeout; timeout 2m; size 4096; }"
    done
    for n in "${extra_names[@]}"; do echo "add counter inet $tab $n"; done
  fi
  if [[ $mode == max ]]; then
    for n in "${max_names[@]}"; do echo "add counter inet $tab $n"; done
    echo "add chain inet $tab fasty_forward_v2 { type filter hook forward priority 9; policy accept; }"
    chain docker_egress
    chain routed_max
  fi
  echo "add chain inet $tab fasty_output_v2 { type filter hook output priority 9; policy accept; }"
  chain "mode_$mode"
  chain tcp_scan
  chain udp_scan
  for dev in "${uplinks[@]}"; do
    rule fasty_output_v2 "oifname \"$dev\" ct direction original goto mode_$mode"
  done
  if [[ $mode == max ]]; then
    # Outbound from conventional Docker bridge interfaces only. Exclude DNAT and replies.
    for dev in "${uplinks[@]}"; do
      rule fasty_forward_v2 "oifname \"$dev\" ct direction original goto docker_egress"
    done
    rule docker_egress 'ct status dnat return'
    rule docker_egress 'iifname "docker0" goto routed_max'
    rule docker_egress 'iifname "br-*" goto routed_max'
    rule routed_max 'tcp dport 25 counter name smtp25_forward drop'
    rule routed_max 'goto mode_max'
  fi
  rule "mode_$mode" "meta l4proto tcp goto tcp_scan"
  rule "mode_$mode" "meta l4proto udp goto udp_scan"
  # TCP/25 is an egress policy, NOT proof of spam. No rules for 465 or 587.
  rule tcp_scan "tcp dport 25 counter name smtp25 $verdict"
  # BEP 5: common KRPC argument encodings. BEP 15: tracker connect magic + action.
  rule udp_scan "udp length >= 60 @th,64,96 0x64313a6164323a696432303a counter name dht_query $verdict"
  rule udp_scan "udp length >= 60 @th,64,128 0x64313a6164393a696e666f5f68617368 @th,192,24 0x32303a counter name dht_query $verdict"
  rule udp_scan "udp length >= 60 @th,64,128 0x64313a6164363a74617267657432303a counter name dht_query $verdict"
  rule udp_scan "udp length >= 24 @th,64,96 0x000004172710198000000000 counter name udp_tracker $verdict"
  if [[ $mode == max ]]; then
    # BEP 14 peer discovery and alternate KRPC key order (BEP 5).
    # No rule based solely on a UDP port or a short, generic bencode marker.
    rule udp_scan "udp length >= 60 @th,64,128 0x42542d534541524348202a2048545450 @th,192,96 0x2f312e310d0a486f73743a20 counter name bt_search drop"
    chain krpc
    rule udp_scan "udp length >= 80 @th,64,24 0x64313a jump krpc"
    # get_peers, announce_peer and find_node with q, y, t2 or t4 first.
    rule krpc "@th,64,128 0x64313a71393a6765745f706565727331 @th,192,24 0x3a6164 counter name dht_alt drop"
    rule krpc "@th,64,128 0x64313a79313a71313a71393a6765745f @th,192,72 0x7065657273313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74323a @th,128,128 0x313a79313a71313a71393a6765745f70 @th,256,64 0x65657273313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74343a @th,144,128 0x313a79313a71313a71393a6765745f70 @th,272,64 0x65657273313a6164 counter name dht_alt drop"
    rule krpc "@th,64,128 0x64313a7131333a616e6e6f756e63655f @th,192,64 0x70656572313a6164 counter name dht_alt drop"
    rule krpc "@th,64,128 0x64313a79313a71313a7131333a616e6e @th,192,112 0x6f756e63655f70656572313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74323a @th,128,128 0x313a79313a71313a7131333a616e6e6f @th,256,104 0x756e63655f70656572313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74343a @th,144,128 0x313a79313a71313a7131333a616e6e6f @th,272,104 0x756e63655f70656572313a6164 counter name dht_alt drop"
    rule krpc "@th,64,128 0x64313a71393a66696e645f6e6f646531 @th,192,24 0x3a6164 counter name dht_alt drop"
    rule krpc "@th,64,128 0x64313a79313a71313a71393a66696e64 @th,192,72 0x5f6e6f6465313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74323a @th,128,128 0x313a79313a71313a71393a66696e645f @th,256,64 0x6e6f6465313a6164 counter name dht_alt drop"
    rule krpc "@th,64,48 0x64313a74343a @th,144,128 0x313a79313a71313a71393a66696e645f @th,272,64 0x6e6f6465313a6164 counter name dht_alt drop"
    # Narrow BEP 29 v1 SYN. Other SYN candidates remain observation-only.
    rule udp_scan "udp length 28 udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,96,32 != 0 @th,128,32 0 @th,160,32 != 0 @th,192,32 0x00010000 counter name utp_syn_strict drop"
  fi
  # BEP 29: DATA v1, no extension or a single 4/8 byte SACK. Require full BEP 3 prefix.
  rule udp_scan "udp length >= 48 @th,64,16 0x0100 $(handshake 224) counter name utp_data $verdict"
  for w in 4 8; do
    rule udp_scan "udp length >= $((50+w)) @th,64,16 0x0101 @th,224,16 $w $(handshake $((240+w*8))) counter name utp_data $verdict"
  done
  if [[ -n $extra ]]; then
    # BEP 15 UDP announce: action 1, event 0..3, port, BEP 20 client prefix and delimiter.
    # Check only the fixed fields. Do not retain client, IP, peer ID or hash.
    chain follow_data
    chain udp_announce_check
    rule udp_scan "udp length >= 106 @th,128,32 1 @th,704,32 <= 3 @th,832,16 != 0 @th,408,8 0x2d jump udp_announce_check"
    for pre in 2d7142 2d5452 2d5554 2d4c54 2d6c74 2d4445 2d415a; do
      rule udp_announce_check "@th,352,24 0x$pre counter name udp_announce $extra"
    done
    # Single SACK, last extension. Still require the complete 20-byte protocol marker.
    if [[ $mode == max ]]; then
      # Additional client markers (-KT, -UW, -WD, -WW, -XL, -BC, -MO,
      # -FW, -ST, -BT, -TX, -BI) after validating the announce structure.
      for pre in 2d4b54 2d5557 2d5744 2d5757 2d584c 2d4243 2d4d4f 2d4657 2d5354 2d4254 2d5458 2d4249; do
        rule udp_announce_check "@th,352,24 0x$pre counter name udp_announce drop"
      done
    fi
    chain sack_check
    rule udp_scan "udp length >= 62 @th,64,16 0x0101 @th,224,8 0 goto sack_check"
    for w in 12 16 20 24 28 32; do
      rule sack_check "udp length >= $((50+w)) @th,232,8 $w $(handshake $((240+w*8))) counter name utp_sack $extra"
    done
  fi
  if [[ $mode == max ]]; then
    # Longer SACK masks with a complete protocol header. Inspect only SACK packets.
    for ((w=36;w<=128;w+=4)); do
      rule sack_check "@th,232,8 $w udp length >= $((50+w)) $(handshake $((240+w*8))) counter name utp_sack drop"
    done
    # A nonmatching SACK can still carry opaque data in an observed uTP flow.
    rule sack_check "udp length >= 62 ct status seen-reply @th,128,32 != 0 @th,208,16 != 0 goto follow_data"
  fi
  if [[ -n $extra ]]; then
    # BEP 29 heuristic. The first DATA must use the next connection ID (low 2 bits).
    # Require a reply, nonzero timing and ACK, same conntrack entry and a previous SYN.
    chain remember_syn
    rule udp_scan "udp length 28 udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,128,32 0 @th,208,16 0 jump remember_syn"
    rule udp_scan "udp length >= 48 @th,64,16 0x0100 ct status seen-reply @th,128,32 != 0 @th,208,16 != 0 goto follow_data"
    for slot in 0 1 2 3; do
      next=$(((slot+1)%4))
      rule remember_syn "@th,80,16 & 3 == $slot add @syn_$slot { ct id } return"
      rule follow_data "@th,80,16 & 3 == $next ct id @syn_$slot update @syn_$slot { ct id } counter name utp_flow $extra"
    done
  fi
  # Candidate SYN is weaker evidence: observation only unless strong is explicitly selected.
  rule udp_scan "udp length 28 udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,128,32 0 @th,208,16 0 counter name utp_syn_candidate $synverdict"
  # Direct header-length dispatch (5.15 compatible); exact prefix only, never reassemble streams.
  for w in 8 5 6 7 9 10 11 12 13 14 15; do
    pos=$((w*32)); rest=$((pos+128))
    chain "tcp_$w"
    rule tcp_scan "tcp doff $w goto tcp_$w"
    rule "tcp_$w" "$(handshake "$pos") counter name tcp_handshake $verdict"
    if [[ -n $extra ]]; then
      # In the extended modes only GET requests need the tracker path checks.
      rule "tcp_$w" "@th,$pos,32 != 0x47455420 return"
    fi
    pre="@th,$pos,128 0x474554202f616e6e6f756e63653f696e"
    rule "tcp_$w" "$pre @th,$rest,64 0x666f5f686173683d counter name http_tracker $verdict"
    rule "tcp_$w" "@th,$pos,128 0x474554202f7363726170653f696e666f @th,$rest,48 0x5f686173683d counter name http_tracker $verdict"
    if [[ -n $extra ]]; then
      rule "tcp_$w" "@th,$pos,128 0x474554202f616e6e6f756e63652e7068 @th,$rest,96 0x703f696e666f5f686173683d counter name http_extra $extra"
      rule "tcp_$w" "@th,$pos,128 0x474554202f7363726170652e7068703f @th,$rest,80 0x696e666f5f686173683d counter name http_extra $extra"
      rule "tcp_$w" "@th,$pos,128 0x474554202f747261636b65722f616e6e @th,$rest,128 0x6f756e63653f696e666f5f686173683d counter name http_extra $extra"
    fi
    if [[ $mode == max ]]; then
      # GET /<32 bytes>/announce or scrape. Do not retain the path or its token.
      rule "tcp_$w" "@th,$((pos+32)),8 0x2f @th,$((pos+296)),128 0x2f616e6e6f756e63653f696e666f5f68 @th,$((pos+424)),32 0x6173683d counter name http_path drop"
      rule "tcp_$w" "@th,$((pos+32)),8 0x2f @th,$((pos+296)),128 0x2f7363726170653f696e666f5f686173 @th,$((pos+424)),16 0x683d counter name http_path drop"
    fi
  done
}
build > "$tmp"
nft -c -f "$tmp"
if [[ $action == check ]]; then echo "nft check OK ($mode); no traffic changes."; exit 0; fi
if [[ $action == trial ]]; then
  token=$(cat /proc/sys/kernel/random/uuid)
  # Scheduling must succeed BEFORE changing live rules. Reboots load the persistent mode.
  systemd-run --quiet --property=Type=oneshot --unit="fasty-guard-$token" --on-active=600s --timer-property=AccuracySec=1s \
    "$ctl" restore "$token"
  printf '%s\n' "$token" > "$tokenfile"
fi
if [[ $action == block || $action == observe || $action == strong || $action == plus || $action == max ]]; then
  printf '%s\n' "$mode" > "$root/mode.new"
fi
if ! nft -f "$tmp"; then
  if [[ $action == trial ]]; then clear_trial; fi
  die 'Transaction failed. Check status.'
fi
if [[ $mode == max ]]; then
  sum=$(max_hash) || die 'MAX rules loaded, fingerprint unavailable. Run doctor.'
  printf '%s\n' "$sum" >"$stamp"
else
  rm -f -- "$stamp"
fi
if [[ $action == trial ]]; then
  if [[ $mode == audit ]]; then
    echo "Audit 600s. BLOCK remains active. Save status before the timer resets counters."
  else
    echo "Trial: $mode for 600 seconds. To keep it: sudo fasty-guard $mode"
  fi
else
  if [[ $action == block || $action == observe || $action == strong || $action == plus || $action == max ]]; then
    mv -f "$root/mode.new" "$root/mode"
  fi
  clear_trial
  echo "Active: $mode. New counters."
fi
