"""Offline data-policy tests. No network, root, cron, systemd or nft required."""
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


if __name__ == '__main__':
    unittest.main(verbosity=2)
