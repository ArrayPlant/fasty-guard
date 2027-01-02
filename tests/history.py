"""Non-root mock of history and its scheduled samples. No systemd, nft or traffic."""
from pathlib import Path
import os
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'fasty-guard.sh'


class History(unittest.TestCase):
    def setUp(self):
        src = SCRIPT.read_text()
        fragment = src[src.index('# Optional hourly files'):src.index('\n}', src.index('history_command(){'))+2]
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.d = d = Path(self.work.name)
        fragment = fragment.replace('/run/', '"$d"/').replace('/var/lib/', '"$d"/')
        fragment = fragment.replace('== 0:700', '== "$EUID":700')
        fragment = fragment.replace('/proc/sys/kernel/random/uuid', '"$d/fake-uuid"')
        self.gen = d/'fasty-guard-v2.generation'
        self.base = 1784031300
        self.hist = d/'fasty-guard-history-v2'
        self.unit = d/'fasty-guard-history.service'
        self.timer = d/'fasty-guard-history.timer'
        (d/'fake-uuid').write_text('0'*36+'\n')
        (d/'mock.sh').write_text(r"""
set -euo pipefail
export LC_ALL=C
die(){ echo "$*" >&2; exit 1; }
d=$PWD; self=mock; ctl=mock; fg_unit_dir=$d; VERSION=2.8.0
get_value(){ cat "$1" 2>/dev/null || echo '?'; }
workdir(){ feed_tmp=$d/temp; mkdir -p "$feed_tmp"; }
systemctl(){
  case "$1" in
    show) echo not-found ;;
    enable|is-active|is-enabled) [[ $FAIL != yes ]] ;;
    daemon-reload|disable|stop) : ;;
    *) exit 20 ;;
  esac
}
readstate(){
  now=$TIME
  active=$MODE; live_tls=on; dropped=$COUNT
  names=(dht_query utp_syn_candidate)
  declare -gA pkts=([dht_query]=$COUNT [utp_syn_candidate]=7)
}
""" +fragment +r"""
case "$1" in
 generation) history_generation ;;
 *) history_command "$@" ;;
esac
""")
        self.run_h('generation')

    def run_h(self, *args, shift=0, count=10, mode='max', ok=True, fail='no'):
        r=subprocess.run(['bash','mock.sh', *args], cwd=self.d, text=True,
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                         env=dict(os.environ, TIME=str(self.base+shift), COUNT=str(count), MODE=mode, FAIL=fail))
        self.assertEqual(r.returncode==0, ok, r.stdout)
        return r.stdout

    def show(self):
        return self.run_h('show','2026-07-14T12:15:00Z')

    def test_comparison(self):
        self.run_h('on')
        self.run_h('sample',shift=5)
        self.run_h('sample',shift=60,count=13)
        self.run_h('sample',shift=120,count=22,mode='block')
        self.run_h('sample',shift=310,count=200)
        self.run_h('sample',shift=370,count=201)
        self.run_h('sample',shift=430,count=1)
        self.gen.write_text('1'*36+'\n')
        self.run_h('sample',shift=490,count=900)
        out=self.show()
        self.assertIn('Снимки 7', out)
        self.assertIn('сбросы 3', out)
        self.assertIn('Разрывы 1', out)
        self.assertIn('Учтено секунд 120', out)
        self.assertIn('отброшено пакетов 4', out)
        self.assertIn('dht_query 4', out)
        self.assertNotIn('utp_syn_candidate', out)
        self.assertIn('2026-07-14 12:00:00', out)
        self.assertIn('2026-07-14 12:30:00', out)

    def test_write_lock(self):
        # Exercise the actual flock conflict code with only the wait shortened.
        import fcntl
        stub = self.d/'mock.sh'
        text = stub.read_text()
        self.assertIn('flock -s -E 75 -w 8 9', text)
        stub.write_text(text.replace('flock -s -E 75 -w 8 9', 'flock -s -E 75 -w 0.1 9'))
        self.run_h('on')
        with (self.d/'fasty-guard-v2.lock').open('w') as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn('skipped', self.run_h('sample',shift=60,count=30))
            self.run_h('on',shift=60,ok=False)
        self.run_h('sample',shift=120,count=50)
        self.assertIn('Разрывы 1', self.show())
        self.assertIn('Нет сравнимых', self.show())
        self.run_h('sample',shift=180,count=53)
        self.assertIn('отброшено пакетов 3', self.show())

    def test_lifecycle(self):
        self.run_h('sample',ok=False)
        self.gen.unlink()
        self.run_h('on')
        self.assertTrue(self.gen.is_file())
        self.assertTrue(self.unit.is_file())
        self.assertEqual(self.hist.stat().st_mode & 0o777, 0o700)
        self.assertIn('Нет сравнимых', self.show())
        self.run_h('purge',ok=False)
        self.run_h('show','bad-date',ok=False)
        self.run_h('off')
        self.assertFalse(self.unit.exists())
        self.assertIn('Нет сравнимых', self.show())
        self.run_h('purge')
        self.assertIn('Нет снимков.',self.show())

    def test_guardrails(self):
        self.timer.write_text('foreign\n')
        self.run_h('on',ok=False)
        self.run_h('off')
        self.assertEqual(self.timer.read_text(),'foreign\n')
        self.timer.unlink()
        self.run_h('on',fail='yes',ok=False)
        self.assertFalse(self.unit.exists())
        self.run_h('on')
        self.gen.unlink()
        self.run_h('sample',ok=False)
        self.run_h('generation')
        self.run_h('sample',shift=73*3600)
        self.assertIn('Нет снимков в этом окне', self.show())


if __name__ == '__main__':
    unittest.main(verbosity=2)
