#!/bin/bash
# Fasty Guard 2.8.1 | Standalone Linux egress firewall for dedicated exit hosts.
# Run: sudo bash fasty-guard.sh setup   (new install starts in observe)
# Explicit permanent activation: sudo bash fasty-guard.sh setup-plus (no trial, includes outbound TCP/25).
# Opt-in MAX: sudo bash fasty-guard.sh setup-max (also docker0 and br-* to selected uplinks).
# Offline installation. Optional scheduled HTTPS checks for tracker names. New table only. All host apps using the selected uplinks.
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
VERSION=2.8.1
action=${1:-status}
# Optional read-only check from a trusted SSH client. No discovery, no enrollment.
# Place before Linux-specific initialization so macOS /bin/bash can use it too.
if [[ $action == fleet ]]; then
  shift
  [[ $# -ge 2 && ( $1 == max || $1 == plus || $1 == any || $1 == tls || $1 == auto || $1 == current ) ]] || die 'Usage: fleet current|tls|auto|max|plus|any user@host [alias ...]'
  profile=$1
  shift
  for dest in "$@"; do
    [[ $dest =~ ^([a-zA-Z0-9._][a-zA-Z0-9._-]*@)?[a-zA-Z0-9:][a-zA-Z0-9_.:-]*$ ]] || die 'Use SSH aliases or user@host.'
  done
  remote='sudo -n /usr/local/sbin/fasty-guard verify'
  if [[ $profile == current || $profile == tls ]]; then
    remote="$remote max"
  elif [[ $profile != any ]]; then remote="$remote $profile"; fi
  fleet_ok(){
    local r=$1 level saved_mode count tls_state version
    local modern='^OK  [A-Za-z0-9._-]+  (MAX|PLUS)  persistent=(max|plus)  trial=0  counters=([0-9]+)  filter=standalone  tls=(on|off)  version=([0-9.]+)$'
    local old='^OK  [A-Za-z0-9._-]+  (MAX|PLUS)  persistent=(max|plus)  trial=0  counters=([0-9]+)  core=(rw-core|xray)  version=([0-9.]+)$'
    if [[ $r =~ $modern ]]; then
      tls_state=${BASH_REMATCH[4]}
    elif [[ $r =~ $old ]]; then
      tls_state=legacy
    else return 1; fi
    level=${BASH_REMATCH[1]}; saved_mode=${BASH_REMATCH[2]}
    count=${BASH_REMATCH[3]}; version=${BASH_REMATCH[5]}
    case "$level/$saved_mode/$count/$tls_state" in
      MAX/max/32/off|MAX/max/33/on|MAX/max/29/off|MAX/max/30/on|MAX/max/24/off|MAX/max/25/on|PLUS/plus/11/off|PLUS/plus/11/legacy|MAX/max/20/legacy|MAX/max/16/legacy) ;;
      *) return 1 ;;
    esac
    case "$profile" in
      current|tls|auto) [[ $version == "$VERSION" && $level == MAX && ( $count/$tls_state == 32/off || $count/$tls_state == 33/on ) &&
                       ( $profile == current || $tls_state == on ) ]] ;;
      max) [[ $level == MAX ]] ;;
      plus) [[ $level == PLUS ]] ;;
      any) return 0 ;;
    esac
  }
  failed=0
  for dest in "$@"; do
    if report=$(ssh -nT -o BatchMode=yes -o StrictHostKeyChecking=yes -o ConnectTimeout=8 \
      -o ServerAliveInterval=10 -o ServerAliveCountMax=2 "$dest" "$remote" 2>&1) &&
      fleet_ok "${report##*$'\n'}"; then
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
cleanup(){
  if [[ -n $tmp ]]; then rm -f -- "$tmp"; fi
  if [[ -n ${feed_tmp:-} && $feed_tmp == /run/fasty-names.???????? ]]; then rm -rf -- "$feed_tmp"; fi
}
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
v280=4a1f30b25f1581490f95c008972c779bb57d14af4f0ec75672fe3b07787f5ec1
v270=2db0eee270cff9f7993f866a2d1d14ea5ea8daba2f97a381e80f9404ce30bdc7
v260=d2dc6af254672eec109db48d1e9aac5c9b51efd2eeff7da0ea43a584cd487d06
v250=6c84014843ca83b75a632b9affdf9b5f52ad0701e5670ce21124db599a820938
v240=a8f12545f2cc389844cd58f60eb5321a99e18a9d107935e28ef161c5e86e36c3
v230=aaadb189edcc8a1438bee73d133d765132b07bf1b09e8413a1df10acdc97c3b3
v221=7898ef8b0e19672fc13fd11a156ce11f2689745941d57905c3ee99c30c9aa06e
stamp=/run/fasty-guard-v2.max.sha256
v220=a8b2e77588a2bc163a6ce6e48327da9f3aa8b2b770d96368e81264f304f4a8a6
REPO=ArrayPlant/fasty-guard
stable=6614ec95a083a8c3c402703b707632e8d21451a078302d2844a852909834a7eb
baseline=5f9d7925392c206bba5825e3ccf2979ae5fb77cc8cf3747ffa6c909325c0404a
self=$(readlink -f -- "$0")
base_names=(tcp_handshake utp_data dht_query udp_tracker http_tracker smtp25 utp_syn_candidate)
extra_names=(udp_announce utp_sack http_extra utp_flow)
max_names=(smtp25_forward utp_syn_strict dht_alt bt_search http_path untracked_bt announce_id http_alias http_key dht_order utp_ext announce_alt http_query utp_syn_profile peer_extension tcp_split http_private udp_anon bt_metadata peer_exchange http_seed)
names=("${base_names[@]}")
is_drop(){
  case "$active:$1" in
    observe:*|audit:udp_announce|audit:utp_sack|audit:http_extra|audit:utp_flow) return 1 ;;
    strong:*) return 0 ;;
    *:utp_syn_candidate) return 1 ;;
    *) return 0 ;;
  esac
}
titles=('TCP handshake' 'µTP data' 'DHT' 'UDP tracker' 'HTTP tracker' 'SMTP / 25' 'µTP SYN ?' 'UDP announce' 'uTP SACK+' 'HTTP extra' 'uTP flow' 'SMTP / FWD' 'uTP SYN strict' 'DHT extra' 'BT search' 'HTTP path' 'BT untracked' 'Announce ID' 'HTTP alias' 'HTTP key' 'DHT order' 'uTP extended' 'Announce alt' 'HTTP query' 'uTP SYN client' 'BT extension' 'TCP split' 'HTTP private' 'UDP anonymous' 'BT metadata' 'Peer exchange' 'HTTP seed' 'Tracker TLS')
C='' G='' R='' D='' W='' Y='' Z=''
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
 fasty-guard fleet current HOST ... MAX этой версии по SSH без изменения узлов
 fasty-guard fleet auto HOST ...  проверка обновления списка на нодах
 fasty-guard fleet tls HOST ...   MAX текущей версии с включённым фильтром TLS
 fasty-guard fleet max HOST ...   проверка списка по SSH с рабочего компьютера
 sudo fasty-guard verify [max|tls|auto|plus] проверка фильтра и автозапуска
 sudo fasty-guard setup-plus      постоянный PLUS без пробы, весь VPS и TCP/25
 sudo fasty-guard status          режим и накопленные счётчики
 sudo fasty-guard watchdog on [--repair]   контроль MAX каждые две минуты
 sudo fasty-guard watchdog check|status|off проверка, состояние, выключение
 sudo fasty-guard watchdog repair           вернуть пропавшую таблицу MAX
 sudo fasty-guard history on|off|status   локальные счётчики за 72 часа
 sudo fasty-guard history show YYYY-MM-DDTHH:MM:SSZ   сверка за ±15 минут UTC
 sudo fasty-guard history purge   удалить сохранённые снимки при выключенном таймере
 sudo fasty-guard monitor [1-60]  мониторинг, интервал в секундах
 sudo fasty-guard selftest        локальный тест MAX в отдельной сети без выхода в интернет
 sudo fasty-guard rollback-max    вернуть предыдущий MAX 2.3.0–2.8.0
 fasty-guard xray-rules TAG [BLOCK]  вывести JSON для одного входа, без применения
 fasty-guard render-max DEVICE    только вывести проект таблицы для одного интерфейса
 sudo fasty-guard rollback        вернуть программу 2.1 после обновления в BLOCK
 sudo fasty-guard trackers list    имена списка TLS, даты, состояние
 sudo fasty-guard trackers auto on|off  ежедневное обновление в MAX с TLS
 sudo fasty-guard trackers preview  показать изменения без применения
 sudo fasty-guard trackers sync     проверить список сейчас
 sudo fasty-guard trackers allow HOST    исключить точное имя из TLS
 sudo fasty-guard trackers unallow HOST  отменить исключение
 sudo fasty-guard trackers rollback вернуть предыдущий список и выключить таймер
 sudo fasty-guard verify auto       MAX, TLS, таймер и проверка за 48 ч
 sudo fasty-guard trackers on|off  MAX, фильтр TLS для этих имён на TCP/443
 sudo fasty-guard risks           сводка ожидающих TCP-подключений без адресов
 sudo fasty-guard doctor          проверка службы и активных правил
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
  # The live dashboard does not need to walk every rule on every refresh.
  snap=$(nft list chain inet "$tab" fasty_output_v2 2>/dev/null &&
         nft list counters table inet "$tab" 2>/dev/null) || return 1
  [[ $snap == *"chain fasty_output_v2 {"* ]] || return 1
  now=$(date +%s)
  active=missing; rx=0; tx=0; total=0; dropped=0; sizebytes=0; seconds_left=0
  pkts=(); octets=()
  while read -r name p b; do
    case "$name" in
      mode) active=$p ;;
      tcp_handshake|utp_data|dht_query|udp_tracker|http_tracker|smtp25|utp_syn_candidate|udp_announce|utp_sack|http_extra|utp_flow|smtp25_forward|utp_syn_strict|dht_alt|bt_search|http_path|untracked_bt|announce_id|http_alias|http_key|dht_order|utp_ext|announce_alt|http_query|utp_syn_profile|peer_extension|tcp_split|http_private|udp_anon|bt_metadata|peer_exchange|http_seed|tls_tracker)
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
  live_tls=off
  if [[ $active == max ]]; then
    names+=("${max_names[@]}")
    if [[ -v pkts[tls_tracker] ]]; then names+=(tls_tracker); live_tls=on; fi
  fi
  [[ ${#pkts[@]} == "${#names[@]}" ]] || return 1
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
  tracker_stats
  printf '],"tls":"%s","trackers":{"domains":%d,"auto":"%s","checked":%d,"changed":%d,"pending_since":%d},"counters":{' "$live_tls" "$domain_count" "$auto_state" "$checked" "$changed" "$pending"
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
  local layout=$1 i n label colour modecolour rate delta pretty host up down op compact=0 hidden=0
  size; headbar "$layout"
  modecolour=$G
  [[ $active != observe ]] || modecolour=$Y
  [[ $active != strong ]] || modecolour=$R
  host=$(uname -n); host=${host//[^a-zA-Z0-9._-]/}
  printf ' %s%s%s  %s  %s%s%s\n' "$modecolour" "${active^^}" "$Z" "${host:0:20}" "$D" "${ports[*]}" "$Z"
  if [[ $active == max ]]; then
    if [[ $live_tls == on ]]; then tracker_summary; else echo ' Автономный режим · TLS трекеров off'; fi
  fi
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
  echo " Автономный фильтр · проверяются правила и служба Fasty Guard"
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
    echo " Точные имена TLS · $live_tls"
    if [[ $live_tls == on ]]; then
      tracker_summary
      if [[ -f $root/auto ]] && ! auto_ready; then echo ' !! Проверьте таймер и журнал обновлений.'; bad=1; fi
    fi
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
    printf ' %s8%s MAX   %sV%s Проверка защиты   %sT%s Самотест MAX\n' "$C" "$Z" "$C" "$Z" "$C" "$Z"
    printf ' S Домены TLS   U Автообновление   I Проверить список\n'
    printf ' J История UTC  B Вкл/выкл историю\n'
    printf ' %s›%s ' "$C" "$Z"
    read -rsn1 k || return 0
    printf '\n\e[?25h'
    case "$k" in
      q|Q) return 0 ;;
      1) (monitor 2) || :; printf '\e[?1049h\e[?25l'; continue ;;
      r|R) "$ctl" risks || : ;;
      d|D) "$ctl" doctor || : ;;
      j|J) "$ctl" history status || : ;;
      b|B)
        label=on
        if history_owned "$hist_timer"; then label=off; fi
        if prompt "Локальные снимки счётчиков раз в минуту за 72 ч → $label?" "$label"; then
          "$ctl" history "$label" || echo 'Проверьте журнал.'
        fi ;;
      t|T) "$ctl" selftest || echo "!! Ошибка самотеста MAX" ;;
      v|V) "$ctl" verify || : ;;
      i|I) "$ctl" trackers preview || : ;;
      u|U)
        label=on
        if [[ -f $root/auto ]]; then label=off; fi
        if prompt "Ежедневное обновление доменов TLS из GitHub → $label?" "$label"; then
          "$ctl" trackers auto "$label" || echo 'Проверьте журнал.'
        fi ;;
      s|S)
        "$ctl" trackers list
        if readstate && [[ $active == max && $trial_now == 0 ]]; then
          label=on
          if [[ $live_tls == on ]]; then label=off; fi
          if prompt "Фильтр TLS → $label. Счётчики будут сброшены. Применить?" "$label"; then
            "$ctl" trackers "$label" || echo 'Проверьте диагностику.'
          fi
        fi ;;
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
  local marker='' actual tls_hits=0
  if [[ -e $root/tls || -L $root/tls ]]; then
    [[ -f $root/tls && ! -L $root/tls && $(get_value "$root/tls") == on && $live_tls == on ]] || return 1
    load_names || return 1
    tls_hits=$((${#tracker_names[@]} * ${#sni_positions[@]}))
  else
    [[ $live_tls == off ]] || return 1
  fi
  [[ -s $stamp ]] || return 1
  actual=$(max_hash) || return 1
  [[ $actual =~ ^[0-9a-f]{64}$ && $actual == "$(get_value "$stamp")" ]] || return 1
  if [[ $live_tls == on ]]; then marker=$(list_id "${tracker_names[@]}") || return 1; fi
  nft -t list table inet "$tab" | awk -v tls_hits="$tls_hits" -v marker="$marker" -v ports="${ports[*]}" '
    /hook output/ {out=1}
    /hook forward/ {fwd=1}
    /goto explicit_wire/ {wire=1}
    /goto bridge_wire/ {bridge=1}
    /iifname "docker0" goto routed_max/ {docker=1}
    /iifname "br-\*" goto routed_max/ {br=1}
    $1=="chain" && $2==marker {found=1}
    $1=="oifname" && $3=="ct" && $4=="direction" && $5=="original" && $6=="goto" {
      dev=$2;gsub(/"/,"",dev); route[dev,$7]=1
    }
    $NF=="drop" && $(NF-2)=="name" {name=$(NF-1);gsub(/"/,"",name); hits[name]++}
    END {
      ok=(hits["dht_query"]==3 && hits["http_extra"]==33 && hits["http_tracker"]==22 &&
          hits["smtp25"]==2 && hits["tcp_handshake"]==11 && hits["udp_announce"]==19 &&
          hits["udp_tracker"]==1 && hits["utp_data"]==3 && hits["utp_flow"]==1 &&
          hits["utp_sack"]==30 && !hits["utp_syn_candidate"] && hits["smtp25_forward"]==2 &&
          hits["utp_syn_strict"]==1 && hits["dht_alt"]==90 && hits["bt_search"]==1 && hits["http_path"]==11 &&
          hits["untracked_bt"]==16 && hits["announce_id"]==1 && hits["http_alias"]==99 && hits["http_key"]==24 &&
          hits["dht_order"]==149 && hits["utp_ext"]==37 && hits["announce_alt"]==4 &&
          hits["http_query"]==26 && hits["tls_tracker"]==tls_hits &&
          hits["utp_syn_profile"]==2 && hits["peer_extension"]==120 &&
          hits["tcp_split"]==19 && hits["http_private"]==198 && hits["udp_anon"]==6 &&
          hits["bt_metadata"]==144 && hits["peer_exchange"]==348 && hits["http_seed"]==462)
      ok=ok && out && fwd && wire && bridge && docker && br && (marker=="" || found)
      n=split(ports,devs," ")
      for (i=1;i<=n;i++) if (!route[devs[i],"mode_max"] || !route[devs[i],"docker_egress"]) ok=0
      exit !ok
    }'
}
ready(){
  if [[ $1 == plus ]]; then plus_ready; return; fi
  [[ $1 == max ]] && readstate && [[ $active == max && $saved == max && ! -e $tokenfile ]] && max_rules
}
verify(){
  local want=${1:-} routes require_tls=0
  local require_auto=0
  if [[ $want == auto ]]; then require_auto=1; want=tls; fi
  if [[ $want == tls ]]; then require_tls=1; want=max; fi
  [[ -z $want || $want == plus || $want == max ]] || die 'Usage: verify [max|tls|auto|plus]'
  if ! systemctl is-active --quiet "$unit" || ! systemctl is-enabled --quiet "$unit"; then
    die 'Service inactive or autostart disabled.'
  fi
  readstate || die 'No readable Guard rules. Run doctor.'
  [[ -n $want ]] || want=$active
  [[ $want == max || $want == plus ]] || die "Expected permanent PLUS or MAX. Found $active."
  [[ $active == "$want" && $saved == "$want" && ! -e $tokenfile ]] || die "Need permanent $want. Active=$active saved=$saved trial=$trial_now."
  routes=$(discover) || die 'Cannot read default routes.'
  [[ $routes == "$(get_value "$root/devices")" ]] || die 'Default route changed.'
  if ((require_tls)) && [[ $live_tls != on ]]; then die 'TLS tracker filter is off.'; fi
  if ((require_auto)) && ! auto_ready; then die 'Check timer or last successful tracker refresh (48h).'; fi
  ready "$want" || die "Cannot verify $want rules. Run doctor."
  if ((require_auto)); then tracker_summary; fi
  printf 'OK  %s  %s  persistent=%s  trial=0  counters=%s  filter=standalone  tls=%s  version=%s\n' "$(uname -n)" "${active^^}" "$saved" "${#names[@]}" "$live_tls" "$VERSION"
}
# No invocation of the legacy doctor/verify commands, which require an
# unrelated container. Both pinned releases have a stateless rule fingerprint.
legacy_max_ok(){
  local sha=$1 counts routes sum body expected=16 dev
  [[ $sha == "$v230" || $sha == "$v240" ]] || return 1
  if [[ $sha == "$v240" ]]; then expected=20; fi
  [[ $(get_value "$root/mode") == max && ! -e $tokenfile && ! -e $root/tls ]] || return 1
  systemctl is-active --quiet "$unit" && systemctl is-enabled --quiet "$unit" || return 1
  routes=$(discover) || return 1
  [[ $routes == "$(get_value "$root/devices")" ]] || return 1
  sum=$(max_hash) || return 1
  [[ $sum =~ ^[0-9a-f]{64}$ && $sum == "$(get_value "$stamp")" ]] || return 1
  body=$(nft -t list table inet "$tab") || return 1
  counts=$(grep -c '^[[:space:]]*counter [a-z0-9_]* {' <<<"$body") || return 1
  [[ $counts == "$expected" && $body == *"hook output"* && $body == *"hook forward"* ]] || return 1
  while read -r dev; do
    safe_device "$dev" || return 1
    [[ $body == *"oifname \"$dev\" ct direction original goto mode_max"* &&
       $body == *"oifname \"$dev\" ct direction original goto docker_egress"* ]] || return 1
  done <<<"$routes"
}
confirm_controller(){
  [[ $(digest "$ctl") == "$1" ]] || return 1
  if [[ $1 == "$v230" || $1 == "$v240" ]]; then
    legacy_max_ok "$1" || return 1
    "$ctl" version
  else
    "$ctl" verify max
  fi
}
switch_max(){
  local from=$1 to=$2 expected=$3 replacement=$4
  exec 9>/run/fasty-guard-v2.lock
  flock -w 15 9 || die 'Busy.'
  [[ -f $from && ! -L $from && -f $to && ! -L $to && $(digest "$from") == "$expected" &&
     $(digest "$to") == "$replacement" && $(digest "$ctl") == "$expected" &&
     $(get_value "$root/mode") == max && ! -e $tokenfile ]] || die 'MAX changed or backup incorrect.'
  # These snapshots must outlive the function frame on EXIT.
  restore_digest=$expected
  restore_hash=$(max_hash) || die 'Cannot snapshot installed MAX rules.'
  [[ $restore_hash =~ ^[0-9a-f]{64}$ && $restore_hash == "$(get_value "$stamp")" ]] || die 'MAX changed. Run doctor.'
  old=$(mktemp /usr/local/sbin/.fasty-restore.XXXXXXXX)
  install -m 0750 "$from" "$old"
  [[ $(digest "$old") == "$expected" ]] || die 'Cannot stage verified backup.'
  tmp=$(mktemp /usr/local/sbin/.fasty-guard.XXXXXXXX)
  install -m 0750 "$to" "$tmp"
  [[ $(digest "$tmp") == "$replacement" ]] || die 'Cannot stage release.'
  "$BASH" -n "$tmp"
  # shellcheck disable=SC2317  # invoked via EXIT trap on failed migration
  restore_max(){
    trap - EXIT INT TERM HUP
    set +e
    exec 9>&-
    echo 'MAX switch interrupted. Restoring previous controller.' >&2
    if ! mv -fT "$old" "$ctl"; then
      echo "RESTORE FAILED. Previous file: $old" >&2
    elif [[ $(digest "$ctl") != "$restore_digest" ]]; then
      echo 'RESTORE FAILED. Controller checksum mismatch.' >&2
    else
      if [[ $(max_hash) != "$restore_hash" || $(get_value "$stamp") != "$restore_hash" ]]; then
        "$ctl" load || echo 'Reload returned an error. Rechecking kernel state.' >&2
      fi
      if [[ $(max_hash) == "$restore_hash" && $(get_value "$stamp") == "$restore_hash" ]]; then
        echo 'RESTORED previous controller and MAX rules. Upgrade aborted.' >&2
      else
        echo 'RESTORE FAILED. Rule fingerprint mismatch. Check fasty-guard doctor immediately.' >&2
      fi
    fi
    cleanup
    exit 1
  }
  trap restore_max EXIT
  trap 'exit 1' INT TERM HUP
  mv -fT "$tmp" "$ctl"
  tmp=
  exec 9>&-
  if ! "$ctl" load || ! confirm_controller "$replacement"; then restore_max; fi
  trap cleanup EXIT
  trap - INT TERM HUP
  rm -f -- "$old"
}
migrate_max(){
  local bk=$root/max-230
  if [[ $current == "$v240" ]]; then bk=$root/max-240; fi
  if [[ $current == "$v250" || $current == "$v260" || $current == "$v270" || $current == "$v280" ]]; then
    if [[ $current == "$v280" ]]; then bk=$root/max-280; elif [[ $current == "$v270" ]]; then bk=$root/max-270; elif [[ $current == "$v260" ]]; then bk=$root/max-260; else bk=$root/max-250; fi
    "$ctl" verify max
  else
    legacy_max_ok "$current" || die 'Previous MAX is not healthy. Check service, uplinks and rules before upgrading.'
  fi
  if [[ ! -e $bk && ! -L $bk ]]; then
    tmp=$(mktemp "$root/.backup.XXXXXXXX")
    install -m 0700 "$ctl" "$tmp"
    [[ $(digest "$tmp") == "$current" ]] || die 'Backup failed.'
    mv -fT "$tmp" "$bk"
    tmp=
  fi
  switch_max "$bk" "$self" "$current" "$new"
}
rollback_max(){
  exec 8>/run/fasty-guard-v2.install.lock
  flock -n 8 || die 'Busy.'
  local bk=$root/max-230 target=$v230
  if [[ -e $root/max-240 ]]; then bk=$root/max-240; target=$v240; fi
  if [[ -e $root/max-250 ]]; then bk=$root/max-250; target=$v250; fi
  if [[ -e $root/max-260 ]]; then bk=$root/max-260; target=$v260; fi
  if [[ -e $root/max-270 ]]; then bk=$root/max-270; target=$v270; fi
  if [[ -e $root/max-280 ]]; then bk=$root/max-280; target=$v280; fi
  [[ $self == "$ctl" && -f $bk && ! -L $bk && $(digest "$bk") == "$target" ]] || die 'No verified MAX backup.'
  if [[ $target != "$v260" && $target != "$v270" && $target != "$v280" ]]; then
    [[ ! -e $root/tls ]] || die 'Run fasty-guard trackers off before legacy rollback.'
    [[ ! -e $root/auto ]] || die 'Disable tracker auto refresh before rollback.'
  fi
  "$BASH" "$bk" check
  # Validate ownership first. Rejected and reverted switches keep the timers.
  if [[ $target != "$v280" ]]; then watchdog_stop check; fi
  if [[ $target != "$v270" && $target != "$v280" ]]; then history_stop check; fi
  switch_max "$ctl" "$bk" "$(digest "$ctl")" "$target"
  if [[ $target != "$v280" ]]; then watchdog_stop; fi
  if [[ $target != "$v270" && $target != "$v280" ]]; then history_stop; fi
  rm -f "$bk"
  if [[ $target != "$v260" && $target != "$v270" && $target != "$v280" ]]; then remove_lists; fi
}


deploy(){
  local current='' new requested=${action#setup-}
  local -a install_flags=()
  if [[ $action == setup-plus || $action == setup-max ]]; then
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
    elif [[ $current == "$baseline" || $current == "$stable" || $current == "$v220" || $current == "$v221" || $current == "$v230" || $current == "$v240" || $current == "$v250" || $current == "$v260" || $current == "$v270" || $current == "$v280" ]]; then
      [[ ! -e $tokenfile || $action == setup-plus || $action == setup-max ]] || die 'Wait for trial to finish.'
      if [[ ! -f $unitfile ]] || ! grep -Fqx "ExecStart=$ctl load" "$unitfile"; then die 'Unexpected service file.'; fi
      if [[ ( $current == "$v230" || $current == "$v240" || $current == "$v250" || $current == "$v260" || $current == "$v270" || $current == "$v280" ) && $(get_value "$root/mode") == max ]]; then
        [[ $action == setup-max ]] || die 'For an installed legacy MAX run the new file with setup-max.'
        "$BASH" "$self" selftest
        "$BASH" "$self" check
        migrate_max
        return
      fi
      "$BASH" "$self" check
      "$BASH" "$self" doctor
      exec 9>/run/fasty-guard-v2.lock
      flock -w 10 9 || die 'Busy.'
      if [[ ( $current == "$v230" || $current == "$v240" || $current == "$v250" || $current == "$v260" || $current == "$v270" || $current == "$v280" ) && $(get_value "$root/mode") == max ]]; then die 'State changed. Retry.'; fi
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
  [[ ! -e $root/max-230 && ! -e $root/max-240 && ! -e $root/max-250 && ! -e $root/max-270 && ! -e $root/max-280 && ! -e $root/max-260 && ! -e $root/tls && ! -e $root/auto ]] || die "Use rollback-max for a MAX backup."
  [[ $self == "$ctl" && -f $root/previous && ! -L $root/previous && $(digest "$root/previous") == "$stable" ]] || die 'Verified 2.1.0 backup not found.'
  if [[ ! -e $tokenfile ]] && readstate && [[ $active == block && $saved == block ]]; then :; else die 'First run sudo fasty-guard block.'; fi
  watchdog_stop
  history_stop
  tmp=$(mktemp /usr/local/sbin/.fasty-guard.XXXXXXXX)
  install -m 0750 "$root/previous" "$tmp"
  [[ $(digest "$tmp") == "$stable" ]] || die 'Copy failed.'
  "$BASH" -n "$tmp"
  mv -fT "$tmp" "$ctl"
  tmp=
  rm -f "$root/previous"
  remove_lists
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

rule(){ printf 'add rule inet %s %s %s\n' "$tab" "$1" "$2"; }
chain(){ printf 'add chain inet %s %s\n' "$tab" "$1"; }
# Compare exact plaintext strings in individual packets, using transport-relative offsets.
handshake(){
  local at=$1
  printf '@th,%d,128 0x13426974546f7272656e742070726f74 @th,%d,32 0x6f636f6c' "$at" "$((at+128))"
}
# Literal bytes only. No shell evaluation of packet contents or runtime feeds.
# Emit comparisons in <=128-bit chunks for nft 1.0.2.
literal(){
  local i offset=$1 x=$2 fragment
  match=
  for ((i=0;i<${#x};i+=32)); do
    fragment=${x:i:32}
    match+=" @th,$((offset+i*4)),$((${#fragment}*4)) 0x$fragment"
  done
}
# Compile fixed strings once at build time, without external decoders.
hexstr(){
  local i c
  hex=
  for ((i=0;i<${#1};i++)); do
    printf -v c '%02x' "'${1:i:1}"
    hex+=$c
  done
}
# Two-piece peer greeting. Only a short segment of the exact prefix length
# can arm a set. No payload, addresses or marks are stored, only ct IDs.
split_sets(){
  local i
  echo "add set inet $tab bt_pending { typeof ct id; flags dynamic,timeout; timeout 6s; size 2048; }"
  for i in {1..19}; do
    echo "add set inet $tab cut_$i { typeof ct id; flags dynamic,timeout; timeout 6s; size 512; }"
    # Extend only a confirmed match past TCP retransmission backoff. Each
    # retry still needs the exact suffix, never a drop by ct id alone.
    chain "confirmed_$i"
    rule "confirmed_$i" "update @cut_$i { ct id timeout 3m } update @bt_pending { ct id timeout 3m }"
    rule "confirmed_$i" 'counter name tcp_split drop'
  done
}
split_tcp(){
  local w=$1 pos=$((32*$1)) len=$((4*$1)) cut before after mark hex match full
  hexstr $'\x13BitTorrent protocol'
  full=$hex
  chain "start_$w"
  chain "tail_$w"
  rule "tcp_$w" "@th,$pos,8 0x13 goto start_$w"
  rule "tcp_$w" "@th,$pos,8 >= 0x20 @th,$pos,8 <= 0x74 ct id @bt_pending jump tail_$w"
  rule "start_$w" "$(handshake "$pos") counter name tcp_handshake drop"
  rule "start_$w" "ip length > $((len+39)) return"
  rule "start_$w" "ip6 length > $((len+19)) return"
  for cut in {1..19}; do
    literal "$pos" "${full:0:cut*2}"; before=$match
    literal "$pos" "${full:cut*2}"; after=$match
    # Short suffixes must also carry four normal zero reserved bytes.
    if ((cut>12)); then after+=" @th,$((pos+(20-cut)*8)),32 0"; fi
    mark="add @cut_$cut { ct id } add @bt_pending { ct id } return"
    rule "start_$w" "ip hdrlength 5 ip length $((20+len+cut)) $before $mark"
    rule "start_$w" "ip6 nexthdr tcp ip6 length $((len+cut)) $before $mark"
    rule "tail_$w" "ct id @cut_$cut $after goto confirmed_$cut"
  done
}
# MAX. Dispatch only BEP 15 frames with option 0x02 and valid BEP 41 path.
# Require exact URLData option length and datagram length, no trailing options.
udp28_rules(){
  local path hex match n off suffix key base
  chain url_announce
  rule udp_scan 'udp length >= 117 @th,128,32 1 @th,704,32 <= 3 @th,832,16 != 0 @th,848,8 2 jump url_announce'
  rule url_announce '@th,64,64 0 return'
  rule url_announce '@th,160,32 0 return'
  rule url_announce '@th,192,64 0 return'
  rule url_announce '@th,352,64 0 return'
  for path in /announce /announce.php /announce/ /tracker/announce /bt/announce; do
    n=${#path}; hexstr "$path"; literal 864 "$hex"
    rule url_announce "udp length $((108+n)) @th,856,8 $n $match counter name udp_anon drop"
  done
  # Only on paths already selected by the normal output filters. No INPUT
  # hook or exception for replies. Require ID and separate known KRPC fields.
  chain compact_nodes
  rule udp_scan 'udp length >= 72 @th,64,32 0x64323a69 jump compact_nodes'
  for base in '' 'd2:ip6:' 'd2:ip18:'; do
    case "$base" in
      '') key='dht_check'; off=64; suffix='';;
      *) key='compact_nodes'; hexstr "$base"; literal 64 "$hex"; suffix=$match
         if [[ $base == d2:ip6: ]]; then off=168; else off=272; fi;;
    esac
    if [[ -z $base ]]; then hexstr 'd1:rd2:id20:'; else hexstr '1:rd2:id20:'; fi
    literal "$off" "$hex"; suffix+=$match; off=$((off+4*${#hex}+160))
    for path in '5:nodes' '6:nodes6' '6:valuesl6:' '6:valuesl18:'; do
      hexstr "$path"; literal "$off" "$hex"
      rule "$key" "$suffix $match counter name dht_order drop"
    done
  done
}

# MAX, BEP 9 / 11. Extension numbers are selected by each peer. Check
# framing, a nonzero extension ID and multiple bencoded fields together.
peer_payload(){
  local dst=$1 pos=$2 name=$3 method digits prefix offset tail hex match n idx family stride field length
  local body=$((pos+48)) size=$((pos+16))
  chain "$name"
  rule "$dst" "@th,$((pos+40)),8 != 0 @th,$body,8 0x64 goto $name"
  for method in 0 1 2; do
    hexstr "d8:msg_typei${method}e5:piecei"
    literal "$body" "$hex"; prefix=$match; offset=$((body+4*${#hex}))
    for digits in 1 2 3 4; do
      idx=$((offset+(digits-1)*8))
      prefix+=" @th,$idx,8 >= 0x30 @th,$idx,8 <= 0x39"
      if ((method==1)); then
        hexstr 'e10:total_sizei'; literal "$((idx+8))" "$hex"
        length=$((idx+8+4*${#hex}))
        tail="@th,$size,16 >= $(((length-pos)/8)) $match @th,$length,8 >= 0x31 @th,$length,8 <= 0x39"
      else
        tail="@th,$size,16 $(((idx+24-pos)/8-4)) @th,$((idx+8)),16 0x6565"
      fi
      rule "$name" "$prefix $tail counter name bt_metadata drop"
    done
  done
  # Only match a packed list followed by the matching per-peer flags.
  for family in v4 v6 mixed; do
    case "$family" in
      v4)    field=d5:added; stride=6; tail=7:added.f ;;
      v6)    field=d6:added6; stride=18; tail=8:added6.f ;;
      mixed) field=d5:added0:7:added.f0:6:added6; stride=18; tail=8:added6.f ;;
    esac
    for n in {1..12} 16 20 24; do
      if ((stride==18 && n>7)); then break; fi
      hexstr "$field$((n*stride)):"; literal "$body" "$hex"; prefix=$match
      idx=$((body+4*${#hex}+8*n*stride))
      hexstr "$tail$n:"; literal "$idx" "$hex"
      length=$(((idx-pos)/8+${#hex}/2+n+1-4))
      rule "$name" "@th,$size,16 >= $length $prefix $match counter name peer_exchange drop"
    done
  done
}
# BEP 17 web seeds. Require a known endpoint, a 20-byte hash encoded in
# 20..60 characters and a decimal piece number immediately after it.
webseed_rules(){
  local pos=$1 dst=$2 path hex match width start off name j
  for path in /webseed /seed.php; do
    hexstr "GET $path?info_hash="; literal "$pos" "$hex"
    start=$((pos+4*${#hex})); name=seed_$start
    chain "$name"
    rule "$dst" "$match goto $name"
    # Stop at the first delimiter. This branch is reached only for one
    # of the two literal web seed prefixes. Check each byte at most once.
    j=0
    hexstr '&piece='
    for ((width=20;width<=60;width+=2)); do
      for ((;j<width;j++)); do
        rule "$name" "@th,$((start+j*8)),8 != @fg_token return"
      done
      off=$((start+width*8)); literal "$off" "$hex"
      rule "$name" "$match @th,$((off+56)),8 >= 0x30 @th,$((off+56)),8 <= 0x39 counter name http_seed drop"
    done
  done
}

# BEP 10 length, extended message, handshake ID and specific bencoded key.
peer_extension(){
  local dst=$1 pos=$2 name=$3 prefix hex match
  chain "$name"
  chain "frame_$name"
  rule "$dst" "@th,$pos,16 0 @th,$((pos+16)),16 >= 22 @th,$((pos+32)),8 0x14 jump frame_$name"
  rule "frame_$name" "@th,$((pos+40)),24 0x006431 goto $name"
  peer_payload "frame_$name" "$pos" "data_$name"
  for prefix in d12:complete_agoi d1:md11:ut_metadatai d1:md6:ut_pexi d1:md11:lt_donthavei d1:md11:upload_onlyi d1:md12:ut_holepunchi \
      d1:ei0e1:md11:ut_metadatai d1:ei1e1:md11:ut_metadatai d1:ei0e1:md6:ut_pexi d1:ei1e1:md6:ut_pexi; do
    hexstr "$prefix"; literal "$((pos+48))" "$hex"
    rule "$name" "$match counter name peer_extension drop"
  done
}
# Reached only from GET. Require a tracker endpoint AND query parameter.
# Only after both fixed markers match. Every skipped byte must belong to
# one opaque URI token. Never cross into a header, next query key or URL.
# Chunk lookups to keep each rule short. goto does not grow the jump stack.
token_drop(){
  local src=$1 markers=$2 begin=$3 width=$4 counter=$5 i suffix condition
  local id="tok_${counter}_${begin}_${width}"
  if [[ ! -v tokens[$id] ]]; then chain "$id"; fi
  rule "$src" "$markers goto $id"
  if [[ -v tokens[$id] ]]; then return; fi
  tokens[$id]=1
  condition=''
  for ((i=0;i<width;i++)); do
    if ((i>0 && i%12==0)); then
      suffix="tok_${counter}_${begin}_${width}_$i"
      chain "$suffix"
      rule "$id" "$condition goto $suffix"
      id=$suffix
      condition=''
    fi
    condition+=" @th,$((begin+8*i)),8 @fg_token"
  done
  rule "$id" "$condition counter name $counter drop"
}
private_paths(){
  local pos=$1 dst=$2 width path hex match
  for path in announce scrape announce.php scrape.php; do
    hexstr "/$path?info_hash="
    for width in 16 20 24 32 40 64; do
      if ((width==32)) && [[ $path != *.php ]]; then continue; fi
      literal "$((pos+40+width*8))" "$hex"
      token_drop "$dst" "@th,$((pos+32)),8 0x2f $match" "$((pos+40))" "$width" http_private
    done
  done
  for path in announce announce.php tracker/announce; do
    for width in 'compact=1' 'compact=0' 'no_peer_id=1' 'event=started'; do
      hexstr "GET /$path?$width&info_hash="; literal "$pos" "$hex"
      rule "$dst" "$match counter name http_private drop"
    done
  done
}
# Framed UDP data and SYN variants. Keep unconstrained SYNs observation-only.
peer_udp(){
  chain utp_open
  rule udp_scan 'udp length 28 ct direction original udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,96,32 != 0 @th,128,32 0 @th,208,16 0 jump utp_open'
  rule utp_open '@th,160,32 != 0 @th,192,16 1 counter name utp_syn_strict drop'
  # libtorrent and libutp can randomize seq_nr, unlike the BEP 29 example.
  rule utp_open '@th,160,32 0 @th,192,16 != 0 counter name utp_syn_profile drop'
  rule utp_open '@th,160,32 1048576 @th,192,16 != 0 counter name utp_syn_profile drop'
  chain utp_extension
  rule udp_scan 'udp length >= 54 @th,64,16 0x0100 @th,224,16 0 jump utp_extension'
  peer_extension utp_extension 224 utp_ext_keys
}
# BEP 15 fixed-size announce without a recognizable ASCII peer ID.
# Require default num_want, no IP override, nonempty IDs and port, three
# bounded transfer counters and valid event. Never use a tracker port alone.
anonymous_announce(){
  chain announce_fields
  rule udp_scan 'udp length 106 @th,128,32 1 @th,704,32 <= 3 @th,736,32 0 @th,800,32 0xffffffff @th,832,16 != 0 jump announce_fields'
  # nft 1.0.2 folds adjacent != comparisons into a single inequality.
  # Check each required nonzero field independently.
  rule announce_fields '@th,64,64 0 return'
  rule announce_fields '@th,160,32 0 return'
  rule announce_fields '@th,192,64 0 return'
  rule announce_fields '@th,352,64 0 return'
  rule announce_fields '@th,512,16 0 @th,576,16 0 @th,640,16 0 counter name udp_anon drop'
}

krpc_rules(){
  local method prefix key match hex len idx start
  # Only entered from UDP with d1: at offset zero. Transaction IDs are opaque.
  # A single dispatch per transaction length keeps other UDP off the long path.
  for len in 0 1 2 3 4 5 6 7 8; do
    if ((len)); then
      chain "krpc_$len"
      hexstr "d1:t$len:"
      rule krpc "@th,64,48 0x$hex goto krpc_$len"
      idx=$((112+len*8))
      prefix='1:q'
    else
      idx=64
      prefix='d1:q'
    fi
    for method in get_peers announce_peer find_node sample_infohashes ping; do
      key="${#method}:${method}1:ad"
      # ping is shorter and less specific. Require the exact 20-byte node ID field.
      if [[ $method == ping ]]; then key+='2:id20:'; fi
      for start in "$prefix" "${prefix%1:q}1:y1:q1:q"; do
        hexstr "$start$key"; literal "$idx" "$hex"
        if ((len)); then
          rule "krpc_$len" "$match counter name dht_alt drop"
        else
          rule krpc "$match counter name dht_alt drop"
        fi
      done
    done
  done
}
# No conntrack direction is available for NOTRACK. Only look at highly
# specific wire markers and opening SMTP SYNs, never SMTP replies.
untracked_rules(){
  local w
  chain explicit_wire
  chain plain_tcp
  chain wire_udp
  rule explicit_wire 'tcp dport 25 tcp flags & (syn | ack | rst | fin) == syn counter name smtp25 drop'
  rule explicit_wire 'meta l4proto tcp goto plain_tcp'
  rule explicit_wire 'meta l4proto udp goto wire_udp'
  for w in 8 5 6 7 9 10 11 12 13 14 15; do
    rule plain_tcp "tcp doff $w $(handshake "$((32*w))") counter name untracked_bt drop"
  done
  chain plain_web
  rule plain_tcp 'goto plain_web'
  rule wire_udp 'udp length >= 60 @th,64,96 0x64313a6164323a696432303a counter name untracked_bt drop'
  rule wire_udp 'udp length >= 60 @th,64,128 0x64313a6164393a696e666f5f68617368 @th,192,24 0x32303a counter name untracked_bt drop'
  rule wire_udp 'udp length >= 60 @th,64,128 0x64313a6164363a74617267657432303a counter name untracked_bt drop'
  rule wire_udp 'udp length >= 24 @th,64,96 0x000004172710198000000000 counter name untracked_bt drop'
  rule wire_udp "udp length >= 48 @th,64,16 0x0100 $(handshake 224) counter name untracked_bt drop"
}
# Full (SYN connection_id + 1) modulo 65536. Jammy's nft cannot concatenate
# ct id with a raw payload integer. Store each expected bit in one of two
# short-lived sets keyed by ct id. A missing bit can never authorize a drop.
flow_rules(){
  local i b mask lower side
  for ((i=0;i<16;i++)); do
    for side in 0 1; do
      echo "add set inet $tab cid_${i}_$side { typeof ct id; flags dynamic,timeout; timeout 2m; size 4096; }"
    done
  done
  # One candidate per conntrack entry. Do not mix retransmissions or ID changes.
  rule remember_syn 'ct id @cid_0_0 return'
  rule remember_syn 'ct id @cid_0_1 return'
  for ((i=0;i<16;i++)); do
    b=$((1<<i)); mask=$((2*b-1)); lower=$((b-1))
    # Carry if and only if all less significant bits are set.
    rule remember_syn "@th,80,16 & $mask == $lower add @cid_${i}_1 { ct id }"
    rule remember_syn "@th,80,16 & $mask == $mask add @cid_${i}_0 { ct id }"
    if ((i)); then
      rule remember_syn "@th,80,16 & $lower != $lower @th,80,16 & $b == 0 add @cid_${i}_0 { ct id }"
      rule remember_syn "@th,80,16 & $lower != $lower @th,80,16 & $b != 0 add @cid_${i}_1 { ct id }"
    fi
    rule follow_data "@th,80,16 & $b == 0 ct id != @cid_${i}_0 return"
    rule follow_data "@th,80,16 & $b != 0 ct id != @cid_${i}_1 return"
  done
  rule follow_data 'counter name utp_flow drop'
}
# BEP 20 Azureus-style IDs, only after the fixed BEP 15 fields match.
announce_rules(){
  local off
  rule udp_announce_check '@th,352,8 != 0x2d return'
  for off in 360 368; do
    rule udp_announce_check "@th,$off,8 < 0x41 return"
    rule udp_announce_check "@th,$off,8 > 0x7a return"
    rule udp_announce_check "@th,$off,8 > 0x5a @th,$off,8 < 0x61 return"
  done
  for off in 376 384 392 400; do
    rule udp_announce_check "@th,$off,8 < 0x30 return"
    rule udp_announce_check "@th,$off,8 > 0x39 return"
  done
  rule udp_announce_check 'counter name announce_id drop'
}
# Common tracker aliases with an exact query key. Do not attempt to parse
# arbitrary URLs, or match bare /announce, /scrape or a generic User-Agent.
http_rules(){
  local pos=$1 chain=$2 match hex path
  for path in /tracker/scrape /tracker/announce.php /tracker/scrape.php /announce/ /scrape/ /bt/announce /bt/scrape /announce.php/ /scrape.php/; do
    hexstr "GET $path?info_hash="
    literal "$pos" "$hex"
    rule "$chain" "$match counter name http_alias drop"
  done
  for path in /announce /scrape /announce.php /scrape.php; do
    hexstr "GET $path?passkey="
    literal "$pos" "$hex"
    local start=$match end=$((pos+${#hex}*4+256))
    hexstr '&info_hash='
    literal "$end" "$hex"
    token_drop "$chain" "$start $match" "$((end-256))" 32 http_key
  done
}


# Infrequent layouts branch only on a complete BEP 5 method token.
# Check the transaction length, skip its opaque bytes, then require
# the argument dictionary and an id field. No bare bencode match.
ordered_dht(){
  local method prefix key match hex pos n tail out f
  local -A offsets=()
  for prefix in d1:q d1:y1:q1:q; do
    for method in get_peers find_node announce_peer ping sample_infohashes; do
      key="$prefix${#method}:$method"
      pos=$((64+8*${#key}))
      if [[ ! -v offsets[$pos] ]]; then
        offsets[$pos]=1
        chain "order_$pos"
        for n in {1..8}; do
          hexstr "1:t$n:"; literal "$pos" "$hex"
          f=$match
          out=$((pos+40+8*n))
          for tail in 1:ad2:id20: 1:y1:q1:ad2:id20:; do
            if [[ $prefix != d1:q && $tail == 1:y* ]]; then continue; fi
            hexstr "$tail"; literal "$out" "$hex"
            rule "order_$pos" "$f $match counter name dht_order drop"
          done
        done
      fi
      hexstr "$key"; literal 64 "$hex"
      rule krpc "$match goto order_$pos"
    done
  done
  # Version token before the dictionary, and query marker before transaction.
  for prefix in 'd1:v4:' 'd1:y1:q1:t'; do
    if [[ $prefix == d1:v4: ]]; then
      hexstr "$prefix"; literal 64 "$hex"; f=$match
      hexstr '1:ad2:id20:'; literal 144 "$hex"
      rule krpc "$f $match counter name dht_order drop"
    else
      for n in {1..8}; do
        hexstr "$prefix$n:"; literal 64 "$hex"; f=$match
        for method in get_peers find_node announce_peer ping sample_infohashes; do
          hexstr "1:q${#method}:${method}1:ad2:id20:"; literal "$((160+8*n))" "$hex"
          rule krpc "$f $match counter name dht_order drop"
        done
      done
    fi
  done
}
# Long masks, legacy extension-bits and two-header chains. Each drop
# checks the complete plaintext handshake at the computed payload start.
extended_utp(){
  local n
  chain ext_bits
  chain ext_mask
  rule udp_scan 'udp length >= 58 @th,64,16 0x0102 goto ext_bits'
  rule udp_scan 'udp length >= 64 @th,64,16 0x0101 @th,224,8 2 goto ext_mask'
  rule ext_bits "@th,224,16 8 $(handshake 304) counter name utp_ext drop"
  rule ext_bits '@th,224,16 != 0x0108 return'
  for ((n=4;n<=32;n+=4)); do
    rule ext_bits "udp length >= $((60+n)) @th,304,16 $n $(handshake $((320+n*8))) counter name utp_ext drop"
    rule ext_mask "udp length >= $((60+n)) @th,232,8 $n @th,$((240+n*8)),16 8 $(handshake $((320+n*8))) counter name utp_ext drop"
  done
  # Linux 5.15 rejects raw offsets above byte 255, including the second comparison.
  for ((n=132;n<=208;n+=4)); do
    rule sack_check "@th,232,8 $n udp length >= $((50+n)) $(handshake $((240+n*8))) counter name utp_ext drop"
  done
}
# BEP 20 mainline IDs and documented legacy client tokens.
alternate_ids(){
  local off prefix match hex
  chain alternate_id
  rule udp_scan "udp length >= 106 @th,128,32 1 @th,704,32 <= 3 @th,832,16 != 0 jump alternate_id"
  for prefix in exbc FUTB AZ2500BT; do
    hexstr "$prefix"; literal 352 "$hex"
    rule alternate_id "$match counter name announce_alt drop"
  done
  rule alternate_id '@th,352,8 != 0x4d return'
  for off in 360 376 392; do
    rule alternate_id "@th,$off,8 < 0x30 return"
    rule alternate_id "@th,$off,8 > 0x39 return"
  done
  rule alternate_id '@th,368,8 0x2d @th,384,8 0x2d @th,400,16 0x2d2d counter name announce_alt drop'
}
# Two tracker-specific parameters in reversed order. Never match a
# generic key, path or User-Agent on its own.
other_queries(){
  local pos=$1 dst=$2 path field width hex match f
  for path in /announce /announce.php /tracker/announce; do
    for field in peer_id key; do
      if [[ $field == peer_id ]]; then width=20; else width=8; fi
      hexstr "GET $path?$field="
      literal "$pos" "$hex"; f=$match
      local off=$((pos+${#hex}*4+8*width))
      hexstr '&info_hash='; literal "$off" "$hex"
      token_drop "$dst" "$f $match" "$((off-width*8))" "$width" http_query
    done
  done
}

# Exact, case-sensitive SNI for a bounded set of ClientHello layouts.
# Names are strictly validated before compiling. No DNS, IP lists or TLS interception.
builtin_names=(open.ftorrent.com tracker.7471.top tracker.aburaya.live tracker.foreverpirates.co
               tracker.gcrenwp.top tracker.nekomi.cn tracker.pmman.tech tracker.zhuqiy.com)
tracker_names=("${builtin_names[@]}")
tls_mode=off
# Transport-relative byte offsets, including SNI after a recognized first
# extension. The last literal starts at most at byte 223+32 (uint8 on 5.15).
sni_offsets(){
  local i
  for ((i=72;i<=222;i+=2)); do echo "$i"; done
  for ((i=77;i<=223;i+=2)); do echo "$i"; done
}
mapfile -t sni_positions < <(sni_offsets)
list_id(){
  local sum
  sum=$(printf '%s\n' "$@" | sha256sum) || return 1
  printf 'fg_names_%s' "${sum:0:32}"
}
sni_rules(){
  local at host header hex match len previous=${1:-} marker
  local -A code=()
  marker=$(list_id "${tracker_names[@]}") || return 1
  if [[ -n $previous ]]; then echo "delete chain inet $tab $previous"; fi
  if [[ -n $previous ]]; then chain "$marker"; fi
  for host in "${tracker_names[@]}"; do
    len=${#host}
    printf -v header '0000%04x%04x00%04x' "$((len+5))" "$((len+3))" "$len"
    hexstr "$host"; code[$host]="$header$hex"
  done
  for at in "${sni_positions[@]}"; do
    if [[ -n $previous ]]; then
      echo "flush chain inet $tab sni_$at"
    else
      chain "sni_$at"
    fi
    for host in "${tracker_names[@]}"; do
      literal "$((at*8))" "${code[$host]}"
      rule "sni_$at" "$match counter name tls_tracker drop"
    done
  done
}
tls_rules(){
  local w pos sl n off idx at first
  echo "add counter inet $tab tls_tracker"
  sni_rules
  # Only branch to a name comparison at a validated extension boundary.
  # Exact known extension layouts only. No raw search for names elsewhere.
  for ((at=72;at<=214;at+=2)); do
    off=$((at*8))
    chain "ext_$at"
    rule "ext_$at" "@th,$((off-32)),16 != 0x0100 return"
    rule "ext_$at" "@th,$((off-16)),16 < 37 return"
    rule "ext_$at" "@th,$off,16 0 goto sni_$at"
    # Match the two-extension forms before their single-extension prefixes.
    for first in 002b00050403040303 000500050100000000 ff0100010000170000 00170000ff01000100; do
      rule "ext_$at" "@th,$((off-16)),16 >= 46 @th,$off,72 0x$first goto sni_$((at+9))"
    done
    # Exact EC point formats, supported groups, or a zero-length GREASE.
    rule "ext_$at" "@th,$((off-16)),16 >= 45 @th,$off,64 0x000b000403000102 goto sni_$((at+8))"
    if ((at<=210)); then
      rule "ext_$at" "@th,$((off-16)),16 >= 49 @th,$off,96 0x000a00080006001d00170018 goto sni_$((at+12))"
    fi
    rule "ext_$at" "@th,$((off-16)),16 >= 41 @th,$off,16 { 0x0a0a, 0x1a1a, 0x2a2a, 0x3a3a, 0x4a4a, 0x5a5a, 0x6a6a, 0x7a7a, 0x8a8a, 0x9a9a, 0xaaaa, 0xbaba, 0xcaca, 0xdada, 0xeaea, 0xfafa } @th,$((off+16)),16 0 goto sni_$((at+4))"
    rule "ext_$at" "@th,$((off-16)),16 >= 41 @th,$off,32 0x00170000 goto sni_$((at+4))"
    rule "ext_$at" "@th,$((off-16)),16 >= 42 @th,$off,40 0xff01000100 goto sni_$((at+5))"
    rule "ext_$at" "@th,$((off-16)),16 >= 44 @th,$off,56 0x002b0003020304 goto sni_$((at+7))"
  done
  # Session ID 0/32, all standard even suite-list lengths from 2 to 72.
  # Equal offsets share a chain across different TCP header sizes.
  for ((idx=64;idx<=136;idx+=4)); do
    chain "suites_$idx"
    for ((n=2;n<=72;n+=2)); do
      rule "suites_$idx" "@th,$((idx*8)),16 $n goto ext_$((idx+6+n))"
    done
  done
  for w in 8 5 6 7 9 10 11 12 13 14 15; do
    pos=$((w*32))
    chain "hello_$w"
    rule "tcp_$w" "tcp dport 443 @th,$pos,16 0x1603 @th,$((pos+16)),8 >= 1 @th,$((pos+16)),8 <= 3 @th,$((pos+24)),16 >= 84 @th,$((pos+40)),16 0x0100 @th,$((pos+56)),16 >= 80 @th,$((pos+72)),16 0x0303 goto hello_$w"
    for sl in 0 32; do
      rule "hello_$w" "@th,$((pos+344)),8 $sl goto suites_$((w*4+44+sl))"
    done
  done
  chain "$(list_id "${tracker_names[@]}")"
}

# Automatic updates are data only. Remote names never become commands, URLs,
# paths, DNS queries or nft identifiers. No downloads in load / boot / verify.
timer=fasty-guard-trackers.timer
feed_unit=fasty-guard-trackers.service
fg_unit_dir=/etc/systemd/system
feed_tmp=
valid_host(){
  local host=$1
  [[ ${#host} -le 28 && ( $host == open.ftorrent.com ||
     $host =~ ^tracker[0-9]?\.[a-z0-9]([a-z0-9-]*[a-z0-9])?\.[a-z]{2,12}$ ) ]] || return 1
  case "$host" in
    *.local|*.test|*.invalid|*.example|*.localhost|*.internal|*.onion|*.arpa|*.lan|*.home|*.corp|*.github.io|*.pages.dev|*.duckdns.org|*.workers.dev|*.vercel.app|*.netlify.app|*.blogspot.com|*.cloudfront.net|*.appspot.com|*.herokuapp.com|*.azurewebsites.net|*.amazonaws.com|*.co.uk|*.com.au|*.com.br|*.com.cn|*.co.jp|*.co.in|*.org.uk|*.eu.org) return 1 ;;
  esac
}
text_file(){
  local bytes bad
  [[ -f $1 && ! -L $1 ]] || return 1
  bytes=$(stat -c %s "$1") || return 1
  ((bytes>0 && bytes<=$2)) || return 1
  bad=$(tr -d '\012\015\040-\176' <"$1" | wc -c) || return 1
  ((bad==0))
}
valid_list(){
  local h last_host='' lines=0
  text_file "$1" 2048 || return 1
  while IFS= read -r h || [[ -n $h ]]; do
    valid_host "$h" && [[ $h > $last_host ]] || return 1
    last_host=$h; lines=$((lines+1))
  done <"$1"
  ((lines>=1 && lines<=$2))
}
load_names(){
  tracker_names=("${builtin_names[@]}")
  if [[ -e $root/names || -L $root/names ]]; then
    valid_list "$root/names" 16 || return 1
    mapfile -t tracker_names <"$root/names" || return 1
  fi
}
read_epoch(){
  local t
  t=$(get_value "$1")
  if [[ $t =~ ^[1-9][0-9]{9}$ ]]; then printf '%s' "$t"; else echo 0; fi
}
tracker_stats(){
  auto_state=off
  if [[ -f $root/auto ]]; then auto_state=on; fi
  checked=$(read_epoch "$root/checked")
  changed=$(read_epoch "$root/changed")
  pending=$(read_epoch "$root/pending-since")
  domain_count=0
  if [[ $live_tls == on ]]; then
    if load_names; then domain_count=${#tracker_names[@]}; else domain_count=-1; fi
  fi
}
stamp_text(){
  if [[ $1 == 0 ]]; then echo '—'; else date -u -d "@$1" '+%d.%m.%Y %H:%M UTC'; fi
}
tracker_summary(){
  tracker_stats
  echo " TLS · доменов $domain_count · авто $auto_state · проверка $(stamp_text "$checked")"
  if [[ $changed != 0 ]]; then echo " Список изменён $(stamp_text "$changed")"; fi
  if [[ $pending != 0 ]]; then echo " Изменения ждут подтверждения с $(stamp_text "$pending")"; fi
  if [[ $auto_state == on ]] && ((checked==0 || $(date +%s)-checked>172800)); then
    echo ' !! Нет успешной проверки за 48 ч. См. fasty-guard logs.'
  fi
}
tracker_list(){
  if [[ $EUID == 0 && -f $root/mode ]]; then
    load_names || die 'Invalid tracker cache.'
    if readstate; then echo "Активный фильтр TLS · $live_tls"; tracker_summary; else echo 'Нет данных о состоянии фильтра.'; fi
  else echo 'Встроенные имена. Для текущего списка выполните sudo fasty-guard trackers list.'; fi
  printf '%s\n' "${tracker_names[@]}"
  if [[ $EUID == 0 && -s $root/allowed ]] && valid_list "$root/allowed" 48; then sed 's/^/Исключение · /' "$root/allowed"; fi
  echo 'Только указанные имена на TCP/443. На этих именах могут перестать работать и обычные сайты.'
  echo 'MAX · sudo fasty-guard trackers on|off · trackers auto on|off · trackers preview'
}
workdir(){
  if [[ -z $feed_tmp ]]; then feed_tmp=$(mktemp -d /run/fasty-names.XXXXXXXX); fi
}
# Limit streamed bytes even with older curl and no Content-Length. Do not
# follow redirects. A successful response must contain the entire object.
fetch_data(){
  local url=$1 file=$2 code
  (ulimit -f 256
   code=$(curl -q -fsS --proto '=https' --connect-timeout 6 --max-time 18 \
     --max-filesize 131072 -w '%{http_code}' -o "$file" "$url") || exit 1
   [[ $code == 200 ]]) && text_file "$file" 131072
}
parse_feed(){
  # Ignore unrelated schemes and nonstandard ports. Require enough complete
  # HTTPS announces even when a mixed feed has many unrelated valid lines.
  awk -v mixed="$2" '
    { sub(/\r$/,"") }
    length($0)==0 { next }
    length($0)>512 || $0 !~ /^(https?|udp|wss?):\/\/[^[:space:]]+$/ { exit 1 }
    !mixed && $0 !~ /^https:\/\// { exit 1 }
    /^https:\/\/[a-zA-Z0-9.-]+(:443)?\/announce$/ {
      sub(/^https:\/\//,""); sub(/(:443)?\/announce$/,""); print tolower($0)
    }' "$1" | sort -u >"$3" || return 1
  [[ $(wc -l <"$3") -ge 5 ]]
}
fetch_lists(){
  local base=https://raw.githubusercontent.com d=$feed_tmp
  fetch_data "$base/$REPO/main/trackers.txt" "$d/policy" || die 'Cannot download tracker catalog. Rules unchanged.'
  [[ $(head -1 "$d/policy") == fasty-trackers-v1 && $(tail -1 "$d/policy") == end ]] || die 'Bad catalog format.'
  sed '1d;$d' "$d/policy" >"$d/approved"
  valid_list "$d/approved" 48 || die 'Rejected catalog. Check allowed host format and order.'
  if ! fetch_data "$base/ngosang/trackerslist/master/trackers_all_https.txt" "$d/a" ||
     ! parse_feed "$d/a" 0 "$d/first"; then die 'Invalid or unavailable HTTPS list (ngosang). Rules unchanged.'; fi
  if ! fetch_data "$base/XIU2/TrackersListCollection/master/all.txt" "$d/b" ||
     ! parse_feed "$d/b" 1 "$d/second"; then die 'Invalid or unavailable mixed list (XIU2). Rules unchanged.'; fi
  comm -12 "$d/first" "$d/second" >"$d/both"
  comm -12 "$d/approved" "$d/both" >"$d/proposed"
  if ! valid_list "$d/proposed" 16 || [[ $(wc -l <"$d/proposed") -lt 5 ]]; then die 'Suspicious list size. Rules unchanged.'; fi
}
allowed_file(){
  : >"$feed_tmp/allowed"
  if [[ -e $root/allowed || -L $root/allowed ]]; then
    valid_list "$root/allowed" 48 || die 'Bad local exceptions. Check /etc/fasty-guard/allowed.'
    cat "$root/allowed" >"$feed_tmp/allowed"
  fi
}
save_file(){
  install -m 0600 "$1" "$2.new" && mv -fT "$2.new" "$2"
}
save_time(){
  date +%s >"$1.new" && mv -fT "$1.new" "$1"
}
clear_pending(){
  rm -f -- "$root/pending" "$root/pending-since"
}
# Replace only the named SNI chains in one nft transaction. All counters,
# conntrack-based sets and non-TLS rules are preserved. Prepare a reverse
# batch and a disk snapshot before making any change.
apply_names(){
  local d=$feed_tmp old_id new_id
  local -a before=("${tracker_names[@]}")
  valid_list "$1" 16 || die 'Invalid candidate.'
  mapfile -t tracker_names <"$1"
  old_id=$(list_id "${before[@]}")
  new_id=$(list_id "${tracker_names[@]}")
  if [[ $old_id == "$new_id" ]]; then
    if [[ -n ${2:-} ]]; then save_file "$2" "$root/allowed"; fi
    echo 'Список не изменился.'; return 0
  fi
  sni_rules "$old_id" >"$d/forward"
  tracker_names=("${before[@]}")
  sni_rules "$new_id" >"$d/reverse"
  printf '%s\n' "${before[@]}" >"$d/old"
  nft -c -f "$d/forward" || die 'Rejected by nft. Rules unchanged.'
  [[ $(max_hash) == "$(cat "$stamp")" ]] || die 'Concurrent firewall changes. Aborted.'
  install -m 0600 "$1" "$root/names.new"
  install -m 0600 "$d/old" "$root/previous-names.new"
  install -m 0600 "$stamp" "$d/hash"
  if [[ -n ${2:-} ]]; then install -m 0600 "$2" "$root/allowed.new"; fi
  # shellcheck disable=SC2317
  restore_names(){
    trap - EXIT INT TERM HUP
    set +e
    if [[ $(max_hash) != "$(cat "$feed_tmp/hash")" ]]; then
      nft -f "$feed_tmp/reverse"
    fi
    if [[ -f $feed_tmp/new_allowed && ! -e $root/allowed.new ]]; then
      if [[ -s $feed_tmp/allowed ]]; then
        save_file "$feed_tmp/allowed" "$root/allowed" || echo 'RESTORE FAILED. Check tracker exceptions.' >&2
      else rm -f "$root/allowed"; fi
    fi
    if save_file "$feed_tmp/old" "$root/names" && save_file "$feed_tmp/hash" "$stamp" &&
       [[ $(max_hash) == "$(cat "$stamp")" ]]; then
      echo 'Restored previous TLS list.' >&2
    else echo 'RESTORE FAILED. Run fasty-guard verify tls immediately.' >&2; fi
    rm -f "$root/names.new" "$root/previous-names.new" "$root/allowed.new" "$stamp.new"
    cleanup
    exit 1
  }
  trap restore_names EXIT
  trap 'exit 1' INT TERM HUP
  nft -f "$d/forward"
  mv -fT "$root/names.new" "$root/names"
  max_hash >"$stamp.new"
  mv -fT "$stamp.new" "$stamp"
  verify tls
  # Publish the exception only after the new TLS rules have passed verification.
  if [[ -n ${2:-} ]]; then mv -fT "$root/allowed.new" "$root/allowed"; fi
  mv -fT "$root/previous-names.new" "$root/previous-names"
  trap cleanup EXIT
  trap - INT TERM HUP
  save_time "$root/changed"
  echo "Обновлены только правила TLS · доменов ${#tracker_names[@]} · счётчики сохранены."
}
sync_names(){
  local d=$feed_tmp since now_ts
  allowed_file
  comm -23 "$d/proposed" "$d/allowed" >"$d/next"
  valid_list "$d/next" 16 || die 'No eligible hosts.'
  printf '%s\n' "${tracker_names[@]}" >"$d/current"
  comm -13 "$d/current" "$d/next" >"$d/add"
  comm -23 "$d/current" "$d/next" >"$d/delete"
  sed 's/^/+ /' "$d/add"; sed 's/^/- /' "$d/delete"
  [[ $(wc -l <"$d/add") -le 2 && $(wc -l <"$d/delete") -le 2 ]] || die 'Change exceeds safety limit (2 additions or removals). Rules unchanged.'
  if [[ $2 == preview ]]; then echo 'Предпросмотр. Ничего не изменено.'; return; fi
  if [[ ! -s $d/add && ! -s $d/delete ]]; then
    clear_pending
    echo 'Список актуален. Счётчики сохранены.'
  else
    since=$(read_epoch "$root/pending-since")
    now_ts=$(date +%s)
    if [[ ! -f $root/pending || $(digest "$root/pending") != "$(digest "$d/next")" ]] ||
       ((since==0 || now_ts<since || now_ts-since>259200)); then
      clear_pending
      save_file "$d/next" "$root/pending"
      save_time "$root/pending-since"
      echo 'Новый список ожидает повторной проверки через 12–72 ч. Правила сохранены.'
    elif ((now_ts-since<43200)); then
      echo 'С момента первой проверки прошло менее 12 ч. Правила сохранены.'
    else
      apply_names "$d/next"
      clear_pending
    fi
  fi
  save_time "$root/checked"
  tracker_summary
}

timer_owned(){
  [[ -f $fg_unit_dir/$1 && ! -L $fg_unit_dir/$1 && $(head -1 "$fg_unit_dir/$1") == '# Fasty Guard v2 tracker updater' ]]
}
auto_stop(){
  local f
  for f in "$timer" "$feed_unit"; do
    if [[ -e $fg_unit_dir/$f || -L $fg_unit_dir/$f ]]; then
      timer_owned "$f" || die "Unrecognized unit $f. Check its owner."
    fi
  done
  if [[ ${1:-} == check ]]; then return 0; fi
  rm -f "$root/auto"
  if [[ -f $fg_unit_dir/$timer ]]; then systemctl disable --now "$timer"; fi
  if [[ -f $fg_unit_dir/$timer || -f $fg_unit_dir/$feed_unit ]]; then
    rm -f "$fg_unit_dir/$timer" "$fg_unit_dir/$feed_unit"
    systemctl daemon-reload
  fi
  clear_pending
}
auto_start(){
  local f
  command -v curl >/dev/null || die 'Install curl and ca-certificates.'
  workdir
  cat >"$feed_tmp/$feed_unit" <<'SERVICE'
# Fasty Guard v2 tracker updater
[Unit]
Description=Fasty Guard tracker list refresh
After=network-online.target fasty-guard.service
Wants=network-online.target
ConditionPathExists=/etc/fasty-guard/auto

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/fasty-guard trackers scheduled
TimeoutStartSec=240
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=full
ReadWritePaths=/etc/fasty-guard
RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK
UMask=0077
SERVICE
  cat >"$feed_tmp/$timer" <<'TIMER'
# Fasty Guard v2 tracker updater
[Unit]
Description=Daily Fasty Guard tracker list check

[Timer]
OnCalendar=*-*-* 04:00:00 UTC
RandomizedDelaySec=45m
Persistent=true
Unit=fasty-guard-trackers.service

[Install]
WantedBy=timers.target
TIMER
  for f in "$feed_unit" "$timer"; do
    if [[ -e $fg_unit_dir/$f || -L $fg_unit_dir/$f ]]; then
      timer_owned "$f" || die "Refusing to overwrite $f."
    else
      [[ $(systemctl show -p LoadState --value "$f") == not-found ]] || die "Conflicting unit $f."
    fi
  done
  for f in "$feed_unit" "$timer"; do
    install -m 0644 "$feed_tmp/$f" "$fg_unit_dir/$f.new"
    mv -fT "$fg_unit_dir/$f.new" "$fg_unit_dir/$f"
  done
  systemctl daemon-reload
  echo on >"$root/auto"
  if ! systemctl enable --now "$timer" || ! systemctl is-active --quiet "$timer"; then
    auto_stop
    die 'Cannot start timer. Filter unchanged.'
  fi
  echo 'Автообновление включено · ежедневно 04:00–04:45 UTC. Первая проверка сейчас.'
}
auto_ready(){
  local last now_ts
  [[ -f $root/auto && ! -L $root/auto && $(get_value "$root/auto") == on &&
     -f $root/checked && ! -L $root/checked ]] && timer_owned "$timer" && timer_owned "$feed_unit" &&
    systemctl is-active --quiet "$timer" && systemctl is-enabled --quiet "$timer" || return 1
  last=$(read_epoch "$root/checked")
  now_ts=$(date +%s)
  ((last>0 && last<=now_ts && now_ts-last<=172800))
}
name_command(){
  local d=$feed_tmp host=${3:-}
  case "$2" in
    auto)
      if [[ $3 == off ]]; then auto_stop; echo 'Автообновление выключено. Текущий список сохранён.'; return; fi
      verify tls
      auto_start
      exec 9>&-
      "$ctl" trackers sync
      return ;;
    scheduled)
      [[ -f $root/auto && $tls_mode == on && $persistent == max && ! -e $tokenfile ]] || return 0 ;;
  esac
  verify tls
  case "$2" in
    scheduled|sync|preview) sync_names "$@" ;;
    rollback)
      valid_list "$root/previous-names" 16 || die 'No previous TLS list.'
      allowed_file
      comm -23 "$root/previous-names" "$d/allowed" >"$d/next"
      valid_list "$d/next" 16 || die 'Previous list empty after local exceptions.'
      auto_stop check
      apply_names "$d/next"
      auto_stop
      rm -f "$root/checked"
      echo 'Автообновление выключено. Локальные исключения сохранены.' ;;
    allow|unallow)
      valid_host "$host" || die 'Use a single exact tracker hostname.'
      allowed_file
      printf '%s\n' "$host" >"$d/one"
      if [[ $2 == allow ]]; then
        sort -u "$d/allowed" "$d/one" >"$d/new_allowed"
        valid_list "$d/new_allowed" 48 || die 'Too many local exceptions.'
        printf '%s\n' "${tracker_names[@]}" >"$d/current"
        comm -23 "$d/current" "$d/new_allowed" >"$d/next"
        valid_list "$d/next" 16 || die 'To disable all tracker names use trackers off.'
        apply_names "$d/next" "$d/new_allowed"
        echo "Исключение сохранено · $host"
      else
        comm -23 "$d/allowed" "$d/one" >"$d/new_allowed"
        if [[ -s $d/new_allowed ]]; then save_file "$d/new_allowed" "$root/allowed"; else rm -f "$root/allowed"; fi
        echo 'Исключение снято. Добавление имени требует обычных двух проверок.'
      fi
      clear_pending ;;
    *) die 'Invalid subcommand.' ;;
  esac
}

remove_lists(){
  local f
  for f in names previous-names allowed pending pending-since checked changed auto; do
    rm -f -- "$root/$f" "$root/$f.new"
  done
}
# Optional hourly files of one-minute packet totals. No packet data or flow identifiers.
hist_dir=/var/lib/fasty-guard-history-v2
hist_gen=/run/fasty-guard-v2.generation
hist_service=fasty-guard-history.service
hist_timer=fasty-guard-history.timer
history_generation(){
  # Called under the rule lock. History failures must never undo a firewall update.
  if ! cat /proc/sys/kernel/random/uuid >"$hist_gen"; then
    rm -f -- "$hist_gen" || :
    echo 'History generation unavailable.' >&2
  fi
}
history_owned(){
  [[ -f $fg_unit_dir/$1 && ! -L $fg_unit_dir/$1 && $(head -1 "$fg_unit_dir/$1") == '# Fasty Guard v2 aggregate history' ]]
}
history_safe(){
  [[ -d $hist_dir && ! -L $hist_dir && $(stat -c '%u:%a' "$hist_dir") == 0:700 ]]
}
history_stop(){
  # The caller holds the install lock. Only touch units installed by this helper.
  if ! history_owned "$hist_service" && ! history_owned "$hist_timer"; then return 0; fi
  local f
  for f in "$hist_timer" "$hist_service"; do
    [[ ! -e $fg_unit_dir/$f && ! -L $fg_unit_dir/$f ]] || history_owned "$f" || die "Foreign unit: $f"
  done
  if [[ ${1:-} == check ]]; then return 0; fi
  if history_owned "$hist_timer"; then systemctl disable --now "$hist_timer"; fi
  if history_owned "$hist_service"; then systemctl stop "$hist_service"; fi
  rm -f "$fg_unit_dir/$hist_timer" "$fg_unit_dir/$hist_service"
  systemctl daemon-reload
}
history_sample(){
  local g k row f h bucket last
  exec 6>/run/fasty-guard-history.lock
  flock -w 2 6 || die 'History is busy.'
  exec 9>/run/fasty-guard-v2.lock
  # Skip a scheduled sample while a long transaction holds the lock.
  # Never read across generations. history show reports the resulting gap.
  if flock -s -E 75 -w 8 9; then :
  elif [[ $? == 75 && ${1:-} != start ]]; then
    echo 'History sample skipped during rule update.' >&2
    return 0
  else die 'Cannot acquire history read lock.'; fi
  history_safe || die 'Check aggregate history directory.'
  if [[ ${1:-} == start && ! -e $hist_gen ]]; then history_generation; fi
  g=$(get_value "$hist_gen")
  [[ $g =~ ^[0-9a-f-]{36}$ ]] || die 'Unknown rule generation.'
  readstate || die 'History cannot sample current rules.'
  bucket=$((now/3600))
  f=$hist_dir/$bucket.tsv
  [[ ! -L $f && ( ! -e $f || -f $f ) ]] || die 'Invalid history file.'
  if [[ -s $f ]]; then
    last=$(tail -1 "$f"); last=${last%% *}
    if [[ $last =~ ^[1-9][0-9]{9}$ ]] && ((last/60>=now/60)); then return 0; fi
  fi
  row="$now $g $VERSION $active $live_tls $dropped"
  for k in "${names[@]}"; do row+=" $k=${pkts[$k]}"; done
  printf '%s\n' "$row" >>"$f"
  for f in "$hist_dir"/[0-9]*.tsv; do
    h=${f##*/}; h=${h%.tsv}
    if [[ $h =~ ^[1-9][0-9]{5,6}$ ]] && ((h<bucket-72)); then rm -f -- "$f"; fi
  done
}
history_show(){
  local t future=0
  if [[ -n ${1:-} ]]; then
    [[ $1 =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$ ]] || die 'Use UTC YYYY-MM-DDTHH:MM:SSZ'
    t=$(date -u -d "$1" +%s) || die 'Invalid UTC timestamp.'
    future=900
  else t=$(date +%s); fi
  if ! history_safe || ! compgen -G "$hist_dir/[0-9]*.tsv" >/dev/null; then echo 'Нет снимков.'; return 0; fi
  TZ=UTC awk -v t="$t" -v future="$future" '
    function utc(x){return strftime("%Y-%m-%d %H:%M:%S",x)}
    $1>=t-900 && $1<=t+future && NF>=7 {
      key=$2 FS $3 FS $4 FS $5
      reset=(key!=old || $6+0<drop || NF!=fields)
      for(i=7;i<=NF;i++){
        split($i,a,"="); if((a[1]!=name[i]) || (a[2]+0<prev[i])) reset=1
        name[i]=a[1]; delta[i]=a[2]-prev[i]; prev[i]=a[2]+0
      }
      if(!n++) first=$1
      else if($1<=last || $1-last>90) gaps++
      else if(reset) resets++
      else {
        dt+=$1-last; dropped+=$6-drop
        for(i=7;i<=NF;i++) if(delta[i]>0) totals[name[i]]+=delta[i]
      }
      old=key; last=$1; fields=NF; drop=$6+0; modes[$3"/"$4"/tls="$5]=1
    }
    END{
      print "UTC",utc(t-900),"—",utc(t+future)
      if(!n){print "Нет снимков в этом окне."; exit}
      print "Снимки",n,utc(first),"—",utc(last)
      for(m in modes) print "Режим",m
      print "Разрывы",gaps+0,"· смены правил или сбросы",resets+0
      if(!dt){print "Нет сравнимых интервалов."; exit}
      print "Учтено секунд",dt,"· отброшено пакетов",dropped+0
      for(k in totals) print k,totals[k]
    }' "$hist_dir"/[0-9]*.tsv
}
history_command(){
  local f
  [[ $self == "$ctl" ]] || die 'Use the installed fasty-guard command.'
  case "${1:-status}/$#" in
    status/0|status/1)
      if history_owned "$hist_timer" && systemctl is-active --quiet "$hist_timer" && systemctl is-enabled --quiet "$hist_timer"; then echo 'History timer ON'; else echo 'History timer OFF'; fi
      history_show; return ;;
    show/1|show/2) history_show "${2:-}"; return ;;
    sample/1)
      if ! history_owned "$hist_service" || ! history_owned "$hist_timer"; then die 'History is off.'; fi
      history_sample; return ;;
    on/1|off/1|purge/1) exec 8>/run/fasty-guard-v2.install.lock; flock -n 8 || die 'Busy.' ;;
    *) die 'Usage: history on|off|status|show [YYYY-MM-DDTHH:MM:SSZ]|purge' ;;
  esac
  if [[ $1 == off ]]; then history_stop; echo 'History OFF. Existing samples retained.'; return; fi
  if [[ $1 == purge ]]; then
    history_safe || die 'Missing or unsafe history directory.'
    if history_owned "$hist_timer" || history_owned "$hist_service"; then die 'Run history off first.'; fi
    for f in "$hist_dir"/[0-9]*.tsv; do
      if [[ ${f##*/} =~ ^[1-9][0-9]{5,6}\.tsv$ ]]; then rm -f -- "$f"; fi
    done
    return
  fi
  for f in "$hist_service" "$hist_timer"; do
    if ! history_owned "$f"; then
      [[ ! -e $fg_unit_dir/$f && ! -L $fg_unit_dir/$f && $(systemctl show -p LoadState --value "$f") == not-found ]] || die "Conflicting unit $f."
    fi
  done
  if [[ ! -e $hist_dir ]]; then mkdir -m 700 "$hist_dir"; fi
  history_safe || die 'Check aggregate history directory.'
  workdir
  cat >"$feed_tmp/$hist_service" <<'SERVICE'
# Fasty Guard v2 aggregate history
[Unit]
Description=Sample Fasty Guard packet counters
After=fasty-guard.service
[Service]
Type=oneshot
ExecStart=/usr/local/sbin/fasty-guard history sample
TimeoutStartSec=20
NoNewPrivileges=yes
ProtectSystem=full
ProtectHome=yes
UMask=0077
SERVICE
  cat >"$feed_tmp/$hist_timer" <<'TIMER'
# Fasty Guard v2 aggregate history
[Unit]
Description=Fasty Guard aggregate history
[Timer]
OnActiveSec=60s
OnUnitActiveSec=60s
AccuracySec=2s
[Install]
WantedBy=timers.target
TIMER
  history_sample start
  exec 9>&- 6>&-
  for f in "$hist_service" "$hist_timer"; do
    install -m 0644 "$feed_tmp/$f" "$fg_unit_dir/$f.new"
    mv -fT "$fg_unit_dir/$f.new" "$fg_unit_dir/$f"
  done
  systemctl daemon-reload
  if ! systemctl enable --now "$hist_timer" || ! systemctl is-active --quiet "$hist_timer"; then
    history_stop
    die 'Cannot enable history. Guard rules unchanged.'
  fi
  echo 'History ON · UTC · 60s · ~72h'
}

# Optional permanent MAX watchdog. Checks never reload rules. A repair can
# only create an absent table with exactly its previous running fingerprint.
wd_service=fasty-guard-watchdog.service
wd_timer=fasty-guard-watchdog.timer
wd_owned(){
  [[ -f $fg_unit_dir/$1 && ! -L $fg_unit_dir/$1 && $(head -1 "$fg_unit_dir/$1") == '# Fasty Guard v2 watchdog' ]]
}
watchdog_stop(){
  # Under the install lock, including removal and controller rollback.
  if ! wd_owned "$wd_service" && ! wd_owned "$wd_timer"; then return 0; fi
  local f
  for f in "$wd_timer" "$wd_service"; do
    { [[ ! -e $fg_unit_dir/$f && ! -L $fg_unit_dir/$f ]] || wd_owned "$f"; } || die "Foreign unit: $f"
  done
  if [[ ${1:-} == check ]]; then return 0; fi
  if wd_owned "$wd_timer"; then systemctl disable --now "$wd_timer"; fi
  if wd_owned "$wd_service"; then systemctl stop "$wd_service"; fi
  rm -f "$fg_unit_dir/$wd_timer" "$fg_unit_dir/$wd_service"
  systemctl daemon-reload
}
wd_policy(){
  if [[ -e $root/tls || -L $root/tls ]]; then
    [[ -f $root/tls && ! -L $root/tls && $(get_value "$root/tls") == on ]] || die 'Invalid TLS setting.'
    load_names || die 'Invalid tracker cache.'
  fi
  if [[ -e $root/auto || -L $root/auto ]]; then
    [[ -f $root/tls && -f $root/auto && ! -L $root/auto && $(get_value "$root/auto") == on ]] || die 'Invalid tracker auto setting.'
    auto_ready || die 'Check tracker updates.'
  fi
}
wd_verify(){
  wd_policy
  if [[ -e $root/auto ]]; then verify auto; else verify max; fi
}
wd_preflight(){
  { [[ $self == "$ctl" && -f $unitfile && ! -L $unitfile ]] && grep -Fqx "ExecStart=$ctl load" "$unitfile"; } || die 'Unknown controller or unit.'
  { systemctl is-active --quiet "$unit" && systemctl is-enabled --quiet "$unit"; } || die 'Guard inactive or disabled.'
  [[ ! -e $tokenfile && ! -L $tokenfile && $(get_value "$root/mode") == max ]] || die 'Need permanent MAX.'
  [[ -s $stamp && ! -L $stamp && $old =~ ^[0-9a-f]{64}$ && $(get_value "$stamp") == "$old" ]] || die 'Missing or changed MAX fingerprint.'
  [[ -n $routes && $routes == "$(get_value "$root/devices")" && $routes == "$(discover)" ]] || die 'Default route changed.'
  wd_policy
}
wd_restore(){
  local have=0 mode=max verdict=drop synverdict=return tls_mode=off dev ns sum
  local -a uplinks
  mapfile -t uplinks <<<"$routes"
  for dev in "${uplinks[@]}"; do { safe_device "$dev" && ip link show dev "$dev" >/dev/null; } || die 'Invalid uplink.'; done
  if [[ -e $root/tls ]]; then tls_mode=on; fi
  workdir
  build >"$feed_tmp/create.nft"
  awk -v t="$tab" 'NR==1 {if ($0!="create table inet "t) exit 1; next}
    $1!="add" || $3!="inet" || $4!=t {exit 1}' "$feed_tmp/create.nft" || die 'Not a create-only batch.'
  ns=$(readlink /proc/self/ns/net)
  [[ $ns == net:* ]] || die 'No network namespace.'
  sum=$(timeout 60 unshare --net /bin/bash -s -- "$ns" "$feed_tmp/create.nft" "$tab" <<'LAB'
set -eu -o pipefail
ns=$(readlink /proc/self/ns/net)
[[ $ns == net:* && $ns != "$1" && -z $(ip route) && -z $(nft list tables) ]] || exit 1
nft -f "$2"
nft -snt list table inet "$3" | sha256sum
LAB
  ) || die 'Isolated repair validation failed.'
  [[ ${sum%% *} == "$old" ]] || die 'Candidate differs from previous MAX. No repair.'
  wd_preflight
  inventory
  ((have==0)) || die 'Table reappeared. No repair.'
  # Exclusive create also aborts the whole transaction if another loader wins.
  nft -c -f "$feed_tmp/create.nft"
  nft -f "$feed_tmp/create.nft"
  history_generation
  echo 'Missing MAX table restored. Counters restarted.'
  wd_verify
}
wd_run(){
  local have=0 old routes marker
  old=$(get_value "$stamp")
  routes=$(get_value "$root/devices")
  wd_preflight
  inventory
  if ((have)); then
    [[ $(max_hash) == "$old" ]] || die 'MAX rules changed. Existing table left untouched.'
    { readstate && [[ $active == max ]]; } || die 'MAX counters unavailable.'
    if [[ -e $root/tls ]]; then
      marker=$(list_id "${tracker_names[@]}")
      { [[ $live_tls == on ]] && nft list chain inet "$tab" "$marker" >/dev/null; } || die 'TLS rules differ from tracker cache.'
    elif [[ $live_tls != off ]]; then die 'Unexpected TLS rules.'; fi
    echo 'OK MAX · service, route and fingerprint verified.'
  elif [[ $1 == repair ]]; then wd_restore
  else die 'Missing MAX table. Watchdog is read-only.'; fi
}
watchdog_command(){
  local sub=${1:-status} extra=${2:-} f flag='' policy=check
  case "$sub/$#" in
    status/0|status/1|check/1|on/1|off/1|repair/1|scheduled/1) ;;
    on/2|scheduled/2) [[ $extra == --repair ]] || die 'Unknown watchdog option.'; flag=' --repair'; policy=repair ;;
    *) die 'Usage: watchdog on [--repair]|off|check|status|repair' ;;
  esac
  if [[ $sub == on || $sub == off || $sub == repair || $sub == scheduled ]]; then
    exec 8>/run/fasty-guard-v2.install.lock
    flock -n 8 || die 'Install or removal in progress.'
  fi
  if [[ $sub == off ]]; then watchdog_stop; echo 'Watchdog OFF'; return; fi
  if [[ $sub == status ]]; then
    if wd_owned "$wd_timer" && wd_owned "$wd_service" && systemctl is-active --quiet "$wd_timer" && systemctl is-enabled --quiet "$wd_timer"; then
      if grep -Fqx "ExecStart=$ctl watchdog scheduled --repair" "$fg_unit_dir/$wd_service"; then policy=repair; fi
      echo "Watchdog ON · $policy · 120s"
      systemctl show "$wd_service" -p Result -p ExecMainExitTimestamp
    else echo 'Watchdog OFF'; fi
  fi
  if [[ $sub == scheduled ]]; then
    { wd_owned "$wd_timer" && wd_owned "$wd_service" && grep -Fqx "ExecStart=$ctl watchdog scheduled$flag" "$fg_unit_dir/$wd_service"; } || die 'Unknown watchdog policy.'
  fi
  exec 9>/run/fasty-guard-v2.lock
  if [[ $sub == repair || ( $sub == scheduled && $policy == repair ) ]]; then
    flock -w 12 9 || die 'Guard busy.'
    wd_run repair; return
  fi
  flock -s -w 12 9 || die 'Guard busy.'
  if [[ $sub == scheduled ]]; then wd_run check; return; fi
  wd_verify
  exec 9>&-
  [[ $sub == on ]] || return 0
  [[ $self == "$ctl" ]] || die 'Use the installed controller.'
  for f in "$wd_service" "$wd_timer"; do
    if ! wd_owned "$f"; then
      [[ ! -e $fg_unit_dir/$f && ! -L $fg_unit_dir/$f && $(systemctl show -p LoadState --value "$f") == not-found ]] || die "Conflicting unit $f."
    fi
  done
  workdir
  cat >"$feed_tmp/$wd_service" <<SERVICE
# Fasty Guard v2 watchdog
[Unit]
Description=Validate permanent Fasty Guard MAX
After=fasty-guard.service
[Service]
Type=oneshot
ExecStart=$ctl watchdog scheduled$flag
TimeoutStartSec=120
UMask=0077
NoNewPrivileges=yes
ProtectHome=yes
ProtectSystem=full
SERVICE
  cat >"$feed_tmp/$wd_timer" <<'TIMER'
# Fasty Guard v2 watchdog
[Unit]
Description=Fasty Guard MAX health check
[Timer]
OnActiveSec=120s
OnUnitActiveSec=120s
AccuracySec=5s
[Install]
WantedBy=timers.target
TIMER
  for f in "$wd_service" "$wd_timer"; do
    install -m 0644 "$feed_tmp/$f" "$fg_unit_dir/$f.new"
    mv -fT "$fg_unit_dir/$f.new" "$fg_unit_dir/$f"
  done
  systemctl daemon-reload
  if ! systemctl enable --now "$wd_timer" || ! systemctl is-active --quiet "$wd_timer"; then
    watchdog_stop
    die 'Watchdog activation failed.'
  fi
  echo "Watchdog ON · $policy · 120s"
}

build(){
  local -A tokens=()
  local dev w pos rest pre slot next extra='' dht=udp_scan
  case "$mode" in audit) extra='return' ;; plus|max) extra=drop ;; esac
  if ((have)); then echo "delete table inet $tab"; fi
  echo "create table inet $tab"
  for n in smtp25 dht_query udp_tracker utp_data utp_syn_candidate tcp_handshake http_tracker; do
    echo "add counter inet $tab $n"
  done
  if [[ -n $extra ]]; then
    # PLUS and AUDIT use the original four sets. Only transient conntrack IDs, no endpoint lists or packet logs.
    if [[ $mode != max ]]; then
      for slot in 0 1 2 3; do
        echo "add set inet $tab syn_$slot { typeof ct id; flags dynamic,timeout; timeout 2m; size 4096; }"
      done
    fi
    for n in "${extra_names[@]}"; do echo "add counter inet $tab $n"; done
  fi
  if [[ $mode == max ]]; then
    for n in "${max_names[@]}"; do echo "add counter inet $tab $n"; done
    echo "add chain inet $tab fasty_forward_v2 { type filter hook forward priority 9; policy accept; }"
    # RFC 3986 unreserved ASCII plus % for encoded data. No separators.
    echo "add set inet $tab fg_token { typeof @th,64,8; flags constant,interval; elements = { 0x25, 0x2d-0x2e, 0x30-0x39, 0x41-0x5a, 0x5f, 0x61-0x7a, 0x7e }; }"
    chain docker_egress
    chain routed_max
    chain bridge_wire
    untracked_rules
  fi
  echo "add chain inet $tab fasty_output_v2 { type filter hook output priority 9; policy accept; }"
  chain "mode_$mode"
  chain tcp_scan
  chain udp_scan
  for dev in "${uplinks[@]}"; do
    rule fasty_output_v2 "oifname \"$dev\" ct direction original goto mode_$mode"
  done
  if [[ $mode == max ]]; then
    for dev in "${uplinks[@]}"; do
      rule fasty_output_v2 "oifname \"$dev\" ct state untracked goto explicit_wire"
      rule fasty_forward_v2 "oifname \"$dev\" ct state untracked goto bridge_wire"
    done
    chain routed_wire
    rule routed_wire 'tcp dport 25 tcp flags & (syn | ack | rst | fin) == syn counter name smtp25_forward drop'
    rule routed_wire 'goto explicit_wire'
    rule bridge_wire 'iifname "docker0" goto routed_wire'
    rule bridge_wire 'iifname "br-*" goto routed_wire'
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
  if [[ $mode == max ]]; then
    dht=dht_check
    chain dht_check
    rule udp_scan "udp length >= 60 @th,64,24 0x64313a goto dht_check"
  fi
  # BEP 5: common KRPC argument encodings. BEP 15: tracker connect magic + action.
  rule "$dht" "udp length >= 60 @th,64,96 0x64313a6164323a696432303a counter name dht_query $verdict"
  rule "$dht" "udp length >= 60 @th,64,128 0x64313a6164393a696e666f5f68617368 @th,192,24 0x32303a counter name dht_query $verdict"
  rule "$dht" "udp length >= 60 @th,64,128 0x64313a6164363a74617267657432303a counter name dht_query $verdict"
  rule udp_scan "udp length >= 24 @th,64,96 0x000004172710198000000000 counter name udp_tracker $verdict"
  if [[ $mode == max ]]; then
    # BEP 14 peer discovery and alternate KRPC key order (BEP 5).
    # No rule based solely on a UDP port or a short, generic bencode marker.
    rule udp_scan "udp length >= 60 @th,64,128 0x42542d534541524348202a2048545450 @th,192,96 0x2f312e310d0a486f73743a20 counter name bt_search drop"
    chain krpc
    udp28_rules
    rule dht_check 'goto krpc'
    krpc_rules
    ordered_dht
    split_sets
    # Narrow BEP 29 v1 SYN. Other SYN candidates remain observation-only.
    peer_udp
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
    if [[ $mode == max ]]; then announce_rules; fi
    chain sack_check
    if [[ $mode == max ]]; then
      rule udp_scan "udp length >= 35 @th,64,16 0x0101 @th,224,8 0 goto sack_check"
    else
      rule udp_scan "udp length >= 62 @th,64,16 0x0101 @th,224,8 0 goto sack_check"
    fi
    for w in 12 16 20 24 28 32; do
      rule sack_check "udp length >= $((50+w)) @th,232,8 $w $(handshake $((240+w*8))) counter name utp_sack $extra"
    done
  fi
  if [[ $mode == max ]]; then
    # Longer SACK masks with a complete protocol header. Inspect only SACK packets.
    for ((w=36;w<=128;w+=4)); do
      rule sack_check "@th,232,8 $w udp length >= $((50+w)) $(handshake $((240+w*8))) counter name utp_sack drop"
    done
    extended_utp
    alternate_ids
    anonymous_announce
    # A nonmatching SACK can still carry opaque data in an observed uTP flow.
    chain sack_payload
    rule sack_check 'ct status seen-reply @th,128,32 != 0 @th,208,16 != 0 goto sack_payload'
    # BEP 29: complete SACK mask plus at least one DATA byte.
    for ((w=4;w<=252;w+=4)); do
      rule sack_payload "@th,232,8 $w udp length >= $((31+w)) goto follow_data"
    done
    rule udp_scan 'ct state untracked return'
  fi
  if [[ -n $extra ]]; then
    # BEP 29 heuristic. MAX compares the whole ID, PLUS preserves its older check.
    # Require a reply, nonzero timing and ACK, same conntrack entry and a previous SYN.
    chain remember_syn
    rule udp_scan "udp length 28 udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,128,32 0 @th,208,16 0 jump remember_syn"
    if [[ $mode == max ]]; then
      rule udp_scan 'udp length >= 29 @th,64,16 0x0100 ct status seen-reply @th,128,32 != 0 @th,208,16 != 0 goto follow_data'
    else
      rule udp_scan 'udp length >= 48 @th,64,16 0x0100 ct status seen-reply @th,128,32 != 0 @th,208,16 != 0 goto follow_data'
    fi
    if [[ $mode == max ]]; then
      flow_rules
    else
      for slot in 0 1 2 3; do
        next=$(((slot+1)%4))
        rule remember_syn "@th,80,16 & 3 == $slot add @syn_$slot { ct id } return"
        rule follow_data "@th,80,16 & 3 == $next ct id @syn_$slot update @syn_$slot { ct id } counter name utp_flow $extra"
      done
    fi
  fi
  # Candidate SYN is weaker evidence: observation only unless strong is explicitly selected.
  rule udp_scan "udp length 28 udp dport != 53 udp dport != 5353 @th,64,16 0x4100 @th,128,32 0 @th,208,16 0 counter name utp_syn_candidate $synverdict"
  if [[ $mode == max ]]; then
    # Reuse exact signatures on NOTRACK. Direction-dependent heuristics
    # stay on the original tracked path. Never inspect SMTP replies as SYN.
    rule wire_udp 'goto udp_scan'
  fi
  # Direct header-length dispatch (5.15 compatible); exact prefix only, never reassemble streams.
  for w in 8 5 6 7 9 10 11 12 13 14 15; do
    pos=$((w*32)); rest=$((pos+128))
    chain "tcp_$w"
    rule tcp_scan "tcp doff $w goto tcp_$w"
    if [[ $mode == max ]]; then
      split_tcp "$w"
      peer_extension "tcp_$w" "$pos" "ext_msg_$w"
    else
      rule "tcp_$w" "$(handshake "$pos") counter name tcp_handshake $verdict"
    fi
    if [[ -n $extra ]]; then
      # In the extended modes only GET requests need the tracker path checks.
      if [[ $mode == max ]]; then
        chain "web_$w"
        rule plain_web "tcp doff $w @th,$pos,32 0x47455420 goto web_$w"
        rule "tcp_$w" "@th,$pos,32 0x47455420 goto web_$w"
      else
        rule "tcp_$w" "@th,$pos,32 != 0x47455420 return"
      fi
    fi
    local dst="tcp_$w"
    if [[ $mode == max ]]; then dst="web_$w"; fi
    pre="@th,$pos,128 0x474554202f616e6e6f756e63653f696e"
    rule "$dst" "$pre @th,$rest,64 0x666f5f686173683d counter name http_tracker $verdict"
    rule "$dst" "@th,$pos,128 0x474554202f7363726170653f696e666f @th,$rest,48 0x5f686173683d counter name http_tracker $verdict"
    if [[ -n $extra ]]; then
      rule "$dst" "@th,$pos,128 0x474554202f616e6e6f756e63652e7068 @th,$rest,96 0x703f696e666f5f686173683d counter name http_extra $extra"
      rule "$dst" "@th,$pos,128 0x474554202f7363726170652e7068703f @th,$rest,80 0x696e666f5f686173683d counter name http_extra $extra"
      rule "$dst" "@th,$pos,128 0x474554202f747261636b65722f616e6e @th,$rest,128 0x6f756e63653f696e666f5f686173683d counter name http_extra $extra"
    fi
    if [[ $mode == max ]]; then
      http_rules "$pos" "$dst"
      other_queries "$pos" "$dst"
      private_paths "$pos" "$dst"
      webseed_rules "$pos" "$dst"
      # GET /<32 bytes>/announce or scrape. Do not retain the path or its token.
      token_drop "$dst" "@th,$((pos+32)),8 0x2f @th,$((pos+296)),128 0x2f616e6e6f756e63653f696e666f5f68 @th,$((pos+424)),32 0x6173683d" "$((pos+40))" 32 http_path
      token_drop "$dst" "@th,$((pos+32)),8 0x2f @th,$((pos+296)),128 0x2f7363726170653f696e666f5f686173 @th,$((pos+424)),16 0x683d" "$((pos+40))" 32 http_path
    fi
  done
  if [[ $mode == max && $tls_mode == on ]]; then tls_rules; fi
}

# Compile a fresh table. selftest runs only in an empty, private network
# namespace. Never use the host rules, routing table, peers, or Docker.
compile_max(){
  local have=0 mode=max verdict=drop synverdict='return'
  local -a uplinks=("$1")
  build
}
selftest(){
  command -v unshare >/dev/null || die 'Missing util-linux unshare.'
  local netns
  netns=$(readlink /proc/self/ns/net)
  [[ $netns == net:* ]] || die 'Cannot identify network namespace.'
  tmp=$(mktemp /run/fasty-test.XXXXXXXX)
  compile_max lo >"$tmp"
  timeout 120 unshare --net /bin/bash -s -- "$netns" "$tmp" <<'PROBES'
set -eu
[[ $(readlink /proc/self/ns/net) != "$1" && -z $(ip route) && -z $(nft list tables) ]] || exit 1
ip link set lo up
nft -c -f "$2"
nft -f "$2"
nft -f - <<'END'
table inet lab {
  chain rawout { type filter hook output priority -300; policy accept;
    udp dport 40002 notrack
  }
  chain passed { type filter hook output priority 50; policy accept;
    udp dport 40001 counter
    udp dport 40002 counter
  }
}
END
dht='d1:ad2:id20:12345678901234567890e1:q4:ping1:t2:ab1:y1:qe'
for port in 40001 40002; do
  if printf %s 'd1:q9:get_peers1:t2:ab1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:y1:qe' 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL KRPC order'; exit 1; fi
  if printf '\x01\x02%018d\x00\x08%08d\x13BitTorrent protocol' 0 0 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL extended uTP'; exit 1; fi
  printf %s 'd1:q9:get_items1:t2:ab1:ad2:id20:123456789012345678909:info_hash20:12345678901234567890e1:y1:qe' >"/dev/udp/127.0.0.1/$port"
  if printf %s "$dht" 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL DHT'; exit 1; fi
  if printf '\x00\x00\x04\x17\x27\x10\x19\x80\x00\x00\x00\x00\x01\x02\x03\x04' 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL tracker'; exit 1; fi
  if printf '\x01\x00%018d\x00\x00\x00\x1a\x14\x00d1:md11:ut_metadatai2eee' 0 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL peer extension'; exit 1; fi
  if printf '\x01\x00%018d\x00\x00\x00\x1b\x14\x03d8:msg_typei0e5:piecei0ee' 0 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL BEP9'; exit 1; fi
  if printf '\x01\x00%018d\x00\x00\x00\x1f\x14\x07d5:added6:1234567:added.f1:Xe' 0 2>/dev/null >"/dev/udp/127.0.0.1/$port"; then echo 'FAIL BEP11'; exit 1; fi
  printf '\x01\x00%018d\x00\x00\x00\x1b\x14\x03d8:msg_typei0e5:otheri0ee' 0 >"/dev/udp/127.0.0.1/$port"
  printf 'ordinary datagram' >"/dev/udp/127.0.0.1/$port"
  printf '%s' "x${dht:1}" >"/dev/udp/127.0.0.1/$port"
done
if printf '\x41\x00\x55\x11\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00\x19\x4d\x00\x00' 2>/dev/null >/dev/udp/127.0.0.1/40001; then echo 'FAIL SYN zero'; exit 1; fi
if printf '\x41\x00\x55\x11\x01\x02\x03\x04\x00\x00\x00\x00\x00\x10\x00\x00\x19\x4d\x00\x00' 2>/dev/null >/dev/udp/127.0.0.1/40001; then echo 'FAIL SYN window'; exit 1; fi
printf '\x41\x00\x55\x11\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00\x19\x4d\x00\x01' >/dev/udp/127.0.0.1/40001
printf '\x41\x00\x55\x11\x01\x02\x03\x04\x00\x00\x00\x00\x00\x00\x00\x00\x19\x4d\x00\x00' >/dev/udp/127.0.0.1/40002
# Read all named counters from one snapshot even on slower hosts.
stats=$(nft list counters table inet fasty_guard_v2)
awk '
  $1=="counter" && $3=="{" {name=$2; next}
  $1=="packets" && name!="" {p[name]=$2; name=""}
  END {exit !(p["utp_syn_profile"]==2 && p["bt_metadata"]==2 &&
    p["peer_exchange"]==2 && p["peer_extension"]==2 && p["dht_query"]==1 &&
    p["udp_tracker"]==1 && p["untracked_bt"]==2 && p["dht_order"]==2 &&
    p["utp_ext"]==2)}
' <<<"$stats"
[[ $(nft list chain inet lab passed | grep -c 'packets 5 ') == 2 ]]
echo 'OK  isolated MAX   tracked + untracked   blocked=16   passed=10'
PROBES
}


# Print only. Xray can apply precise domain rules before the destination is
# resolved. Do not fetch mutable feeds or modify a user's Remnawave profile.
export_xray(){
  local inbound=${1:-} outbound=${2:-BLOCK}
  [[ $# -ge 1 && $# -le 2 && $inbound =~ ^[a-zA-Z0-9._-]{1,128}$ &&
     $outbound =~ ^[a-zA-Z0-9._-]{1,128}$ ]] || die 'Usage: xray-rules INBOUND_TAG [BLACKHOLE_TAG]'
  cat <<RULES
[
  {
    "type": "field",
    "inboundTag": ["$inbound"],
    "protocol": ["bittorrent"],
    "outboundTag": "$outbound"
  },
  {
    "type": "field",
    "inboundTag": ["$inbound"],
    "network": "tcp,udp",
    "port": "443",
    "domain": [
      "full:tracker.aburaya.live",
      "full:tracker.pmman.tech",
      "full:tracker.nekomi.cn",
      "full:tracker.gcrenwp.top",
      "full:tracker.7471.top",
      "full:tracker.zhuqiy.com",
      "full:tracker.foreverpirates.co",
      "full:open.ftorrent.com"
    ],
    "outboundTag": "$outbound"
  },
  {
    "type": "field",
    "inboundTag": ["$inbound"],
    "network": "udp",
    "domain": [
      "full:dht.libtorrent.org",
      "full:router.bittorrent.com",
      "full:router.utorrent.com",
      "full:tracker.torrent.eu.org",
      "full:open.demonii.com",
      "full:open.tracker.cl",
      "full:tracker.qu.ax",
      "full:tracker-udp.gbitt.info",
      "full:tracker.dler.org",
      "full:tracker2.dler.org",
      "full:tracker.t-rb.org"
    ],
    "outboundTag": "$outbound"
  }
]
RULES
}

if [[ $# -eq 0 ]] && tty_ok; then action=menu; fi
case "$action" in
  help|-h|--help) howto; exit 0 ;;
  xray-rules) shift; export_xray "$@"; exit 0 ;;
  trackers)
    case "${2:-}/$#" in
      list/2) tracker_list; exit 0 ;;
      on/2|off/2|preview/2|sync/2|scheduled/2|rollback/2|allow/3|unallow/3) ;;
      auto/3) [[ $3 == on || $3 == off ]] || die 'Use trackers auto on|off.' ;;
      *) die 'Usage: trackers list|on|off|preview|sync|auto on|off|allow HOST|unallow HOST|rollback' ;;
    esac ;;
  render-max)
    if [[ $# == 3 && $3 == --tls ]]; then tls_mode=on
    elif [[ $# != 2 ]]; then die 'Usage: render-max DEVICE [--tls]'; fi
    safe_device "$2" || die 'Invalid uplink.'
    compile_max "$2"; exit 0 ;;
  version|-V|--version) echo "Fasty Guard $VERSION"; exit 0 ;;
esac
[[ $EUID -eq 0 ]] || die 'Run with sudo.'
case "$action" in
  selftest) selftest; exit 0 ;;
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
  watchdog) shift; watchdog_command "$@"; exit 0 ;;
  history) shift; history_command "$@"; exit 0 ;;
  risks) risks; exit 0 ;;
  rollback-max) rollback_max; exit 0 ;;
  rollback) revert_controller; exit 0 ;;
  logs) exec journalctl -u "$unit" -u "$feed_unit" -u "$wd_service" -n 25 --no-pager -o short-iso ;;
  doctor) doctor; exit $? ;;
  verify) [[ $# -le 2 ]] || die 'Usage: verify [max|tls|auto|plus]'; verify "${2:-}"; exit 0 ;;
  update) upgrade "${2:-}"; exit 0 ;;
esac
if [[ $action == install ]]; then
  for x in nft ip awk grep sort flock mktemp install systemctl systemd-run sha256sum; do
    command -v "$x" >/dev/null || die "Missing $x"
  done
  [[ -f $0 && $0 != /dev/* ]] || die 'Save this script as a regular file before installation.'
  for f in "$ctl" "$root" "$unitfile" "$tokenfile"; do
    [[ ! -e $f && ! -L $f ]] || die "Exists: $f. Check sudo fasty-guard status"
  done
  inventory
  ((have==0)) || die 'Existing table. No changes.'
  [[ $(systemctl show -p LoadState --value "$unit") == not-found ]] || die 'Existing unit or no systemd.'
  devices=$(discover) || die 'No main default route.'
  while IFS= read -r dev; do
    safe_device "$dev" || die "Unsupported interface: $dev"
    ip link show dev "$dev" >/dev/null || die "Unknown device: $dev"
    echo "Uplink: $dev"
  done <<<"$devices"
  initial=observe
  case ${2:-} in --plus) initial=plus ;; --max) initial=max ;; '') ;; *) die 'Unknown installation mode.' ;; esac
  if [[ $initial == max ]]; then "$BASH" "$self" selftest; fi
  echo "Initial mode: $initial. Existing filters remain in effect."
  mkdir -m 700 "$root"
  # shellcheck disable=SC2317  # invoked via EXIT trap on failed installation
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
  if [[ ! -f $unitfile ]] || ! grep -Fqx "ExecStart=$ctl load" "$unitfile"; then die 'Unexpected service file.'; fi
  watchdog_stop check
  history_stop check
  if [[ -e $root/auto ]] || timer_owned "$timer" || timer_owned "$feed_unit"; then auto_stop check; fi
  watchdog_stop
  history_stop
  if [[ -e $root/auto ]] || timer_owned "$timer" || timer_owned "$feed_unit"; then auto_stop; fi
  systemctl disable --now "$unit"
  "$ctl" unload
  remove_lists
  if [[ -f $root/max-260 && ! -L $root/max-260 && $(digest "$root/max-260") == "$v260" ]]; then rm -f "$root/max-260"; fi
  if [[ -f $root/max-270 && ! -L $root/max-270 && $(digest "$root/max-270") == "$v270" ]]; then rm -f "$root/max-270"; fi
  if [[ -f $root/max-280 && ! -L $root/max-280 && $(digest "$root/max-280") == "$v280" ]]; then rm -f "$root/max-280"; fi
  if [[ -f $root/max-250 && ! -L $root/max-250 && $(digest "$root/max-250") == "$v250" ]]; then rm -f "$root/max-250"; fi
  if [[ -f $root/previous && ! -L $root/previous && $(digest "$root/previous") == "$stable" ]]; then rm -f "$root/previous"; fi
  if [[ -f $root/max-230 && ! -L $root/max-230 && $(digest "$root/max-230") == "$v230" ]]; then rm -f "$root/max-230"; fi
  if [[ -f $root/max-240 && ! -L $root/max-240 && $(digest "$root/max-240") == "$v240" ]]; then rm -f "$root/max-240"; fi
  rm -f "$root"/{mode,devices,mode.new,tls,tls.new} "$unitfile" "$ctl"
  rmdir "$root"
  systemctl daemon-reload
  echo 'Removed fasty-guard only.'
  exit 0
fi
if [[ $action == trackers ]]; then
  [[ $self == "$ctl" ]] || die 'Use the installed fasty-guard command.'
  case "$2" in
    preview|sync|scheduled)
      if [[ $2 == scheduled && ( ! -f $root/auto || -e $tokenfile ) ]]; then exit 0; fi
      [[ -f $root/tls && $(get_value "$root/mode") == max ]] || die 'Enable the TLS tracker filter in permanent MAX first.'
      # Fetch outside the rule lock. Re-check the controller and enabled
      # state under lock before applying anything.
      exec 7>/run/fasty-guard-feed.lock
      flock -w 5 7 || die 'Tracker check already running.'
      owner_sha=$(digest "$ctl")
      workdir
      fetch_lists ;;
    rollback|allow|unallow) workdir ;;
  esac
fi
exec 9>/run/fasty-guard-v2.lock
if [[ $action == check ]]; then
  # Dry-run validation must not exclude concurrent history readers.
  flock -s -w 15 9 || die 'Busy.'
else
  flock -w 15 9 || die 'Busy.'
fi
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
  rm -f -- "$stamp" "$hist_gen"
  exit 0
fi
devices=$(cat "$root/devices")
[[ -n $devices ]] || die 'Missing interfaces.'
mapfile -t uplinks <<<"$devices"
for dev in "${uplinks[@]}"; do safe_device "$dev" || die 'Invalid saved interface.'; done
persistent=$(cat "$root/mode")
if [[ -e $root/tls ]]; then
  [[ $(get_value "$root/tls") == on && ! -L $root/tls ]] || die 'Invalid TLS setting.'
  tls_mode=on
fi
case "$persistent" in observe|block|strong|plus|max) ;; *) die 'Invalid saved mode.';; esac
check_uplinks(){
  local current
  current=$(discover) || { echo 'No main default route.' >&2; return 1; }
  [[ $devices == "$current" ]] || { echo "WARNING: default routes changed. Current: $current. Recheck installation." >&2; return 1; }
}
case "$action" in
  trackers)
    if [[ $2 != off && $2 != on ]]; then
      if [[ -n ${owner_sha:-} && $(digest "$ctl") != "$owner_sha" ]]; then die 'Controller changed during download.'; fi
      name_command "$@"
      exit 0
    fi
    [[ $self == "$ctl" && $persistent == max && ! -e $tokenfile ]] || die 'Need installed, permanent MAX without trial.'
    # Disabling the optional policy also works after rule drift. Rebuild
    # only our own MAX table, never auto-repair unrelated state.
    stop_tracker=0
    if [[ $2 == off && ( -e $root/auto || -e $fg_unit_dir/$timer ) ]]; then auto_stop check; stop_tracker=1; fi
    if [[ $2 == off && $tls_mode == on ]]; then
      systemctl is-active --quiet "$unit" || die 'Service inactive.'
      systemctl is-enabled --quiet "$unit" || die 'Autostart disabled.'
      check_uplinks || die 'Check interfaces.'
      live_tls=on
    else
      verify max
    fi
    if [[ $live_tls == "$2" ]]; then
      if ((stop_tracker)); then auto_stop; fi
      echo "TLS already $2. Counters preserved."; exit 0
    fi
    tls_mode=$2
    mode=max ;;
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
        if readstate && [[ $active == plus && $trial_now == 1 && $seconds_left -gt 0 ]]; then :; else die 'First run sudo fasty-guard trial plus.'; fi
      fi
      if [[ $action == trial ]]; then
        if readstate && [[ $active == block ]]; then :; else die 'Need active BLOCK.'; fi
      fi
    fi
    ;;
  *) howto; exit 2 ;;
esac
# nft transaction. Counters start over on every successful activation/mode change.
verdict=drop
[[ $mode != observe ]] || verdict='return'
synverdict='return'
[[ $mode != strong ]] || synverdict=drop
if [[ $mode == max && $tls_mode == on ]] && ! load_names; then
  if [[ $action == load ]]; then
    echo 'Invalid cached names. Keeping base MAX, TLS disabled. Check doctor.' >&2
    tls_mode=off
  else die 'Invalid tracker cache. Check /etc/fasty-guard/names.'; fi
fi
tmp=$(mktemp /run/fasty-guard.XXXXXXXX)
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
if [[ $action == trackers && $tls_mode == on ]]; then
  printf 'on\n' >"$root/tls.new"
fi
if ! nft -f "$tmp"; then
  if [[ $action == trackers ]]; then rm -f -- "$root/tls.new"; fi
  if [[ $action == trial ]]; then clear_trial; fi
  die 'Transaction failed. Check status.'
fi
history_generation
if [[ $mode == max ]]; then
  if [[ $action == trackers ]]; then
    if [[ $tls_mode == on ]]; then mv -fT "$root/tls.new" "$root/tls"; else rm -f -- "$root/tls"; fi
  fi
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
  if [[ $action == trackers ]]; then
    verify max
    if ((stop_tracker)); then auto_stop; fi
  fi
  if [[ $mode != max && $persistent == max ]]; then
    rm -f -- "$root/tls"
    if [[ -e $root/auto || -e $fg_unit_dir/$timer ]]; then auto_stop; fi
  fi
  echo "Active: $mode. New counters."
fi
