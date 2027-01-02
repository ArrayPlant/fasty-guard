"""Offline data-policy tests. No network, root, cron, systemd or nft required."""
import fcntl
from pathlib import Path
import tempfile
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
# Evaluate the same Bash functions as the CLI in a test process, with fixture
# transports and a local apply recorder. Production has no test-mode switch.
SRC = (ROOT / 'fasty-guard.sh').read_text().split('if [[ $# -eq 0 ]] && tty_ok;')[0]
HARNESS = r'''
root=$1
feed_tmp=$1/work
live_tls=on
load_names
curl(){
  [[ $1 == -q ]] || return 1
  while [[ $1 != -o ]]; do shift; done
  case $3 in
    https://raw.githubusercontent.com/ArrayPlant/fasty-guard/main/trackers.txt) cp "$root/catalog" "$2" ;;
    https://raw.githubusercontent.com/ngosang/trackerslist/master/trackers_all_https.txt) cp "$root/a" "$2" ;;
    https://raw.githubusercontent.com/XIU2/TrackersListCollection/master/all.txt) cp "$root/b" "$2" ;;
    *) return 1 ;;
  esac
  echo "$3" >>"$root/contacts"
  cat "$root/http"
}
apply_names(){ cp "$1" "$root/names"; }
fetch_lists
sync_names trackers "$2"
'''
# Supply fictitious data, regardless of the live catalog.
BASE = sorted(['tracker.aburaya.live', 'tracker.pmman.tech', 'tracker.nekomi.cn',
               'tracker.gcrenwp.top', 'tracker.7471.top', 'tracker.zhuqiy.com',
               'tracker.foreverpirates.co', 'open.ftorrent.com'])
NEW = 'tracker.demofeed.org'


class Updates(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.d = Path(work.name)
        (self.d/'work').mkdir()
        (self.d/'http').write_text('200')
        self.catalog(BASE+[NEW])
        self.feeds(BASE+[NEW])

    def catalog(self, hosts):
        (self.d/'catalog').write_text('fasty-trackers-v1\n'+'\n'.join(sorted(hosts))+'\nend\n')

    def feeds(self, hosts):
        urls = ''.join(f'https://{h}:443/announce\n\n' for h in hosts)
        (self.d/'a').write_text(urls)
        (self.d/'b').write_text(urls+'udp://demo.invalid:80/announce\n')

    def check(self, ok=True, cmd='sync'):
        res = subprocess.run(['/bin/bash', '-s', '--', str(self.d), cmd],
                             input=SRC+HARNESS, text=True, capture_output=True,
                             cwd=ROOT, timeout=10, env={'PATH':'/usr/bin:/bin'})
        self.assertEqual(res.returncode == 0, ok, res.stdout+res.stderr)
        return res.stdout

    def age(self, seconds):
        import time
        (self.d/'pending-since').write_text(str(int(time.time())-seconds))

    def test_quarantine(self):
        self.assertIn('+ '+NEW, self.check(cmd='preview'))
        self.assertFalse((self.d/'pending').exists())
        self.check()
        self.check()
        self.assertFalse((self.d/'names').exists())
        self.age(13*3600)
        self.check()
        self.assertEqual((self.d/'names').read_text().splitlines(), sorted(BASE+[NEW]))
        self.assertFalse((self.d/'pending').exists())
        self.assertEqual(len((self.d/'contacts').read_text().splitlines()), 12)

    def test_expired_or_changed(self):
        self.check()
        self.age(80*3600)
        self.check()
        self.assertFalse((self.d/'names').exists())
        self.age(13*3600)
        self.feeds(BASE)
        self.check()
        self.assertFalse((self.d/'pending').exists())
        self.assertFalse((self.d/'names').exists())

    def test_reject_unreviewed_and_local_allow(self):
        self.catalog(BASE)
        self.check()
        self.assertFalse((self.d/'pending').exists())
        self.catalog(BASE+[NEW])
        (self.d/'allowed').write_text(NEW+'\n')
        self.check()
        self.assertFalse((self.d/'pending').exists())

    def test_missing_source_and_wrong_port(self):
        for line in ['', f'https://{NEW}:8443/announce', f'https://{NEW}:443/other',
                     f'https://{NEW}.example:443/announce', f'https://{NEW}:443/announce?x=1']:
            self.feeds(BASE+[NEW])
            (self.d/'b').write_text('\n'.join('https://'+h+'/announce' for h in BASE)+'\n'+line+'\n')
            self.check()
            self.assertFalse((self.d/'pending').exists())

    def test_bad_catalog(self):
        for host in ['example.com', '*.demo.org', '127.0.0.1', 'tracker.github.io',
                     'tracker.co.uk', 'tracker.exam_ple.org', 'tracker..example.org',
                     'tracker.abc.org;reboot', 'tracker.a.org\x00', 'tracker.'+'a'*28+'.com']:
            with self.subTest(host=host):
                self.catalog(BASE+[host])
                self.check(False)
        self.assertFalse((self.d/'names').exists())

    def test_damage_does_not_replace_cache(self):
        cache = (self.d/'names')
        cache.write_text('\n'.join(BASE)+'\n')
        for bad in [b'', b'<html>500</html>', b'\0', b'a'*131073, b'https://tracker.demo.org/announce\n']:
            (self.d/'b').write_bytes(bad)
            self.check(False)
        self.feeds(BASE+[NEW])
        for code in ['302', '404', '206', '000']:
            (self.d/'http').write_text(code)
            self.check(False)
        self.assertEqual(cache.read_text().splitlines(), BASE)
        self.assertFalse((self.d/'checked').exists())

    def test_change_limits(self):
        for hosts in [BASE[3:], BASE[:4], BASE+[f'tracker.{i}demo.org' for i in range(3)]]:
            self.catalog(hosts)
            self.feeds(hosts)
            self.check(False)
        self.assertFalse((self.d/'pending').exists())


class Transactions(unittest.TestCase):
    """Fixture files and mock devices only. No privileges or real services."""
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.d = Path(work.name)
        (self.d/'config').mkdir()
        (self.d/'work').mkdir()
        self.config = self.d/'config'
        self.src = SRC.replace('/run/', str(self.d)+'/').replace('/usr/local/sbin/', str(self.d)+'/')
        self.src += r'''
root=$PWD/config
feed_tmp=$PWD/work
fg_unit_dir=$PWD
unitfile=$PWD/main.service
ctl=$PWD/guard
self=$ctl
systemctl(){ echo "$*" >>"$PWD/svc"; }
max_hash(){ cat "$PWD/active"; }
verify(){ [[ ! -e $PWD/reject_verify || $(max_hash) == old ]] || die 'verification failed'; }
sni_rules(){ echo 'mock'; }
mv(){
  if [[ -f reject_commit && $* == *previous-names.new* ]]; then return 1; fi
  command mv "$@"
}
nft(){
  case $1 in
    -c) [[ ! -e $PWD/reject_check ]] ;;
    -f) if [[ $2 == */reverse ]]; then echo old >active
        elif [[ -e reject_apply ]]; then return 1
        else echo changed >active; fi ;;
    *) die 'Unexpected nft invocation.' ;;
  esac
}
'''
    def guard(self, cmd, ok=True):
        res=subprocess.run(['/bin/bash','-s','--'],input=self.src+cmd, text=True,
                           cwd=self.d, capture_output=True, timeout=10,
                           env={'PATH':'/usr/bin:/bin'})
        self.assertEqual(res.returncode == 0,ok,res.stdout+res.stderr)
        return res

    def test_allowed_transaction(self):
        cmd = 'load_names; echo old >active; echo old >"$stamp"; name_command trackers allow open.ftorrent.com'
        (self.config/'allowed').write_text(NEW+'\n')
        for path in ['reject_check','reject_apply','reject_verify','reject_commit']:
            (self.d/path).touch()
            self.guard(cmd,False)
            self.assertEqual((self.config/'allowed').read_text(),NEW+'\n')
            self.assertEqual((self.d/'active').read_text(),'old\n')
            self.assertFalse((self.config/'allowed.new').exists())
            (self.d/path).unlink()
        self.guard(cmd)
        self.assertEqual((self.config/'allowed').read_text().splitlines(),['open.ftorrent.com',NEW])
        self.assertNotIn('open.ftorrent.com',(self.config/'names').read_text().splitlines())
        self.guard('load_names; name_command trackers allow tracker.other.org')
        self.assertIn('tracker.other.org',(self.config/'allowed').read_text().splitlines())

    def test_tracker_failure_keeps_timer(self):
        (self.config/'previous-names').write_text('\n'.join(BASE[1:])+'\n')
        (self.config/'auto').write_text('on\n')
        (self.config/'tls').write_text('on\n')
        (self.d/'reject_apply').touch()
        timer = self.d/'fasty-guard-trackers.timer'
        timer.write_text('# Fasty Guard v2 tracker updater\n')
        ctl = (ROOT/'fasty-guard.sh').read_text()
        tail = ctl[ctl.index('case "$action" in',ctl.index('check_uplinks(){')):]
        off = """
set -- trackers off
action=trackers; persistent=max; tls_mode=on
check_uplinks(){ :; }
clear_trial(){ :; }
build(){ echo mock; }
""" + tail.replace('/run/', str(self.d)+'/')
        for cmd in ['name_command trackers rollback',off]:
            res=self.guard('load_names; echo old >active; echo old >"$stamp"\n'+cmd,False)
            self.assertTrue(timer.exists(),res.stderr)
            self.assertTrue((self.config/'auto').exists())
            self.assertTrue((self.config/'tls').exists())
        (self.d/'reject_apply').unlink()
        self.guard(off)
        self.assertFalse(timer.exists())
        self.assertFalse((self.config/'auto').exists())
        self.assertFalse((self.config/'tls').exists())

    def prepare_timers(self):
        for kind, marker in [('watchdog','watchdog'), ('history','aggregate history')]:
            for ext in ['timer','service']:
                (self.d/f'fasty-guard-{kind}.{ext}').write_text('# Fasty Guard v2 '+marker+'\n')

    def test_rollback_preflight_and_revert(self):
        self.prepare_timers()
        cmd = r'''
printf '#!/bin/bash\nexit 0\n' >"$ctl"; chmod +x "$ctl"
echo '#!/bin/bash' >"$root/max-260"
echo '[[ $1 != load || ! -e reject_load ]]' >>"$root/max-260"
v260=$(digest "$root/max-260")
echo max >"$root/mode"
printf '%064d\n' 0 >"$stamp"
if [[ -f drift ]]; then echo changed >active; else cp "$stamp" active; fi
rollback_max
'''
        # A concurrent watchdog can own this lock. The refusal must be
        # side-effect free even with both legacy-incompatible timers enabled.
        with (self.d/'fasty-guard-v2.install.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            res=self.guard(cmd,False)
            self.assertIn('Busy.',res.stderr)
            for which in ['watchdog','history']:
                self.assertTrue((self.d/f'fasty-guard-{which}.timer').exists())
            self.assertFalse((self.d/'svc').exists())
        for name in ['drift','reject_load']:
            (self.d/name).touch()
            res=self.guard(cmd,False)
            self.assertIn('MAX changed' if name=='drift' else 'RESTORED',res.stderr)
            for which in ['watchdog','history']:
                self.assertTrue((self.d/f'fasty-guard-{which}.timer').exists())
            self.assertFalse((self.d/'svc').exists())
            (self.d/name).unlink()
        self.guard(cmd)
        self.assertFalse((self.d/'fasty-guard-watchdog.timer').exists())
        self.assertFalse((self.d/'fasty-guard-history.timer').exists())

    def test_remove_preflight(self):
        self.prepare_timers()
        other=self.d/'fasty-guard-history.service'
        other.write_text('Foreign unit\n')
        remove=(ROOT/'fasty-guard.sh').read_text().split('if [[ $action == remove ]]; then\n',1)[1].split('\nfi\n',1)[0]
        self.guard('echo "ExecStart=$ctl load" >"$unitfile"\n'+remove,False)
        self.assertTrue((self.d/'fasty-guard-watchdog.timer').exists())
        self.assertFalse((self.d/'svc').exists())
        self.assertEqual(other.read_text(),'Foreign unit\n')


if __name__ == '__main__':
    unittest.main(verbosity=2)
