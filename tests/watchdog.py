#!/usr/bin/env python3
"""Offline tests. No root, real systemd, netns or nft calls."""
from pathlib import Path
import tempfile
import subprocess

source = Path(__file__).resolve().parents[1] / 'fasty-guard.sh'
src = source.read_text(encoding='utf-8')
i = src.index('wd_service=fasty-guard-watchdog.service')
src = src[i:src.index('\n}', src.index('watchdog_command(){', i))+2]
pre = r'''
set -Eeuo pipefail
umask 077
die(){ echo "ERROR: $*" >&2; exit 1; }
d=$PWD; root=$d; fg_unit_dir=$d; ctl=/usr/local/sbin/fasty-guard; self=$ctl
tokenfile=$d/trial; stamp=$d/stamp; unit=fasty-guard.service; unitfile=$d/$unit
tab=fasty_guard_v2
workdir(){ feed_tmp=$d/tmp; mkdir -p "$feed_tmp"; }
systemctl(){
  echo "$*" >>"$d/systemlog"
  case "$1" in
    show) echo not-found ;;
    is-active|is-enabled) [[ ! -e $d/inactive ]] ;;
    enable) [[ ! -e $d/fail ]] ;;
    stop|disable|daemon-reload) return 0 ;;
    *) die "unknown systemctl $*" ;;
  esac
}
nft(){
  echo "$*" >>"$d/events"
  [[ $1 == -c || $1 == -f ]] || die 'unexpected nft call'
  if [[ $1 == -f ]]; then touch "$d/live"; fi
}
get_value(){ cat "$1" 2>/dev/null || echo '?'; }
verify(){ [[ -e $d/live && ! -e $d/drift ]] || die 'unhealthy'; echo 'OK MAX'; }
safe_device(){ [[ $1 == ens3 ]]; }
discover(){ echo ens3; }
inventory(){ have=0; if [[ -e $d/live ]]; then have=1; fi; }
max_hash(){ if [[ -e $d/drift ]]; then echo wrong; else cat "$stamp"; fi; }
ip(){ :; }
auto_ready(){ [[ ! -e $d/stale ]]; }
load_names(){ [[ ! -e $d/badnames ]]; }
build(){
  [[ $have == 0 && $mode == max && $verdict == drop && ${uplinks[*]} == ens3 ]] || die 'wrong profile'
  echo 'create table inet fasty_guard_v2'
  echo 'add counter inet fasty_guard_v2 test'
  if [[ -e $d/badbatch ]]; then echo 'delete table inet fasty_guard_v2'; fi
}
timeout(){
  [[ $2 == unshare && $3 == --net && ! -e $d/nons ]] || return 1
  if [[ -e $d/race ]]; then touch "$d/live"; fi
  if [[ -e $d/diff ]]; then echo wrong; else cat "$stamp"; fi
}
history_generation(){ echo generation >>"$d/events"; }
'''
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    (d/'script').write_text(pre+src.replace('/run/', str(d)+'/')+'\nwatchdog_command "$@"\n')
    def put(name, value='x'):
        (d/name).write_text(value+'\n')
    def delete(*names):
        for name in names:
            (d/name).unlink(missing_ok=True)
    def run(cmd, ok=True, repair=False):
        delete('events')
        result = subprocess.run(['bash','script',*cmd.split()], cwd=d,
                                text=True, capture_output=True, timeout=5,
                                env={'PATH':'/usr/bin:/bin'})
        assert (result.returncode==0)==ok,(cmd,result)
        if repair:
            assert (d/'events').read_text().splitlines()==[
                f'-c -f {d}/tmp/create.nft',f'-f {d}/tmp/create.nft','generation']
        else:
            assert not (d/'events').exists(),(cmd,result)
        return result.stdout
    put('stamp','a'*64)
    put('mode','max')
    put('devices','ens3')
    put('fasty-guard.service','ExecStart=/usr/local/sbin/fasty-guard load')
    put('live')
    timer = 'fasty-guard-watchdog.timer'
    service = 'fasty-guard-watchdog.service'
    for cmd in ['on --force','off --repair','check --repair','fake','scheduled','on --repair x']:
        run(cmd,False)
    put(timer,'foreign')
    run('on',False)
    run('off')
    assert (d/timer).read_text()=='foreign\n'
    delete(timer)
    put('fail')
    run('on',False)
    assert not (d/timer).exists() and not (d/service).exists()
    delete('fail')
    run('on')
    assert 'ON · check' in run('status')
    run('scheduled')
    run('scheduled --repair',False)
    run('check')
    run('repair')
    delete('live')
    run('check',False)
    run('scheduled',False)
    run('repair',True,True)
    run('on --repair')
    assert 'ON · repair' in run('status')
    put('drift')
    run('scheduled --repair',False)
    run('repair',False)
    delete('drift','live')
    for flag in ['trial','inactive','diff','badbatch','nons','race','tls']:
        put(flag); run('scheduled --repair',False); delete(flag,'live')
    for field in ['devices','mode','stamp']:
        before=(d/field).read_text()
        put(field,'changed'); run('repair',False)
        (d/field).write_text(before)
    put('tls','on'); put('auto')
    for flag in ['stale','badnames']:
        put(flag); run('repair',False); delete(flag)
    run('scheduled --repair',True,True)
    run('off')
    run('scheduled --repair',False)
    assert not (d/timer).exists() and not (d/service).exists()
    assert all('restart' not in line for line in (d/'systemlog').read_text().splitlines())
print('OK watchdog lifecycle, disabled by default, missing-only repair, drift, trials, update health, conflicts and races')
