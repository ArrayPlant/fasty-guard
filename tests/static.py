"""No root or network needed. Execute from the repository with python3 tests/static.py."""
import hashlib
import json
import re
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'fasty-guard.sh'


def guard(*args, ok=True):
    result = subprocess.run(
        ['bash', str(SCRIPT), *args], cwd=ROOT, capture_output=True, text=True,
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TERM': 'dumb'},
        timeout=20,
    )
    if (result.returncode == 0) != ok:
        raise AssertionError(result.stderr[:250])
    return result.stdout


class Controller(unittest.TestCase):
    def test_digest(self):
        digest = hashlib.sha256(SCRIPT.read_bytes()).hexdigest()
        self.assertEqual((ROOT/'SHA256SUMS').read_text(), digest+'  fasty-guard.sh\n')
        self.assertIn(digest, (ROOT/'README.md').read_text())
        self.assertEqual(guard('version').strip(), 'Fasty Guard 2.8.1')

    def check_http_boundaries(self, rules):
        """Derive each gap from wire offsets, independently of generated chain names."""
        chains = {}
        for line in rules.splitlines():
            if line.startswith('add rule '):
                src, body = line.split(maxsplit=5)[4:]
                chains.setdefault(src, []).append(body)
        paths = seeds = 0
        for src, bodies in chains.items():
            if not src.startswith('web_'):
                continue
            for body in bodies:
                if not re.search(' goto (tok_|seed_)', body):
                    continue
                dest = body.split()[-1]
                spans = [(int(i), int(i)+int(w))
                         for i,w in re.findall(r'@th,(\d+),(\d+) 0x', body)]
                if dest.startswith('seed_'):
                    checked = []
                    for row in chains[dest]:
                        at = int(row.split(',')[1])
                        if 'http_seed drop' in row:
                            self.assertEqual(checked, list(range(spans[-1][1], at, 8)), body)
                            seeds += 1
                        else:
                            self.assertEqual(row, f'@th,{at},8 != @fg_token return')
                            checked.append(at)
                    continue
                gaps = [(a[1],b[0]) for a,b in zip(spans, spans[1:]) if a[1] != b[0]]
                self.assertEqual(len(gaps), 1, body)
                seen, checked = set(), []
                while True:
                    self.assertNotIn(dest, seen)
                    seen.add(dest)
                    row, = chains[dest]
                    checked.extend(int(at) for at in re.findall(r'@th,(\d+),8 @fg_token', row))
                    if ' goto ' not in row:
                        self.assertRegex(row, r'counter name http_\w+ drop$')
                        break
                    dest = row.split()[-1]
                self.assertEqual(checked, list(range(*gaps[0], 8)), body)
                paths += 1
        self.assertEqual((paths, seeds), (374, 462))

    def test_render(self):
        rules = guard('render-max', 'ens3')
        self.assertEqual(rules, guard('render-max', 'ens3'))
        for line in rules.splitlines():
            self.assertTrue(line.startswith(('create table inet fasty_guard_v2',
                'add counter inet fasty_guard_v2 ', 'add rule inet fasty_guard_v2 ',
                'add chain inet fasty_guard_v2 ', 'add set inet fasty_guard_v2 ')), line)
        self.assertEqual(rules.count('add counter inet'), 32)
        self.assertEqual(rules.count('counter name dht_alt drop'), 90)
        self.assertEqual(rules.count('add set inet fasty_guard_v2 fg_token '), 1)
        self.check_http_boundaries(rules)
        self.assertEqual(rules.count('counter name http_key drop'), 24)
        self.assertEqual(rules.count('counter name http_path drop'), 11)
        chains = set()
        for line in rules.splitlines():
            if line.startswith('add chain '):
                chains.add(line.split()[4])
            if ' goto tok_' in line:
                self.assertIn(line.split()[-1], chains, line)
        self.assertEqual(rules.count('type filter hook output priority 9; policy accept;'), 1)
        self.assertEqual(rules.count('type filter hook forward priority 9; policy accept;'), 1)
        self.assertEqual(rules.count('ct state untracked'), 3)
        self.assertNotIn('hook input', rules)
        self.assertNotIn('flush', rules)
        self.assertNotIn('counter name utp_syn_candidate drop', rules)
        self.assertNotIn('udp dport 443', rules)
        self.assertNotIn('dport 587', rules)
        self.assertNotIn('dport 465', rules)
        self.assertNotIn(' log ', rules)
        self.assertEqual(rules.count('size 4096;'), 32)
        self.assertEqual(rules.count('goto confirmed_'), 209)
        self.assertEqual(rules.count('update @bt_pending { ct id timeout 3m }'), 19)
        for i in range(16):
            for side in range(2):
                self.assertIn(f'ct id != @cid_{i}_{side} return', rules)
        for dev in ['lo', 'docker0', 'br-test', 'wg0', 'x*', 'en;bad', 'en\nother', '']:
            guard('render-max', dev, ok=False)

    def test_standalone(self):
        src = SCRIPT.read_text()
        self.assertNotRegex(src, r'\bdocker\s+(inspect|top|exec|ps|restart)\b')
        self.assertNotIn('remnanode', src.lower())
        self.assertNotIn('core_running', src)
        self.assertNotIn('Requires=docker', src)
        self.assertNotIn('Wants=docker', src)
        self.assertNotIn('flush ruleset', src)
        self.assertNotIn('systemctl restart', src)

    def test_trackers(self):
        standard = guard('render-max', 'ens3')
        opt_in = guard('render-max', 'ens3', '--tls')
        self.assertNotIn('tls_tracker', standard)
        self.assertNotIn('tcp dport 443', standard)
        self.assertEqual(opt_in.count('add counter inet'), 33)
        self.assertEqual(opt_in.count('counter name tls_tracker drop'), 1200)
        self.assertEqual(opt_in.count('tcp dport 443'), 11)
        self.assertNotIn('udp dport 443', opt_in)
        self.assertNotIn('daddr', opt_in)
        self.assertNotIn('saddr', opt_in)
        self.assertNotIn('hook input', opt_in)
        self.assertEqual(max(map(int, re.findall(r'@th,(\d+),', opt_in)))//8, 255)
        for key, count in [('utp_ext', 37), ('dht_order', 149),
                           ('announce_alt', 4), ('http_query', 26),
                           ('utp_syn_profile', 2), ('tcp_split', 19),
                           ('peer_extension', 120), ('http_private', 198),
                           ('udp_anon', 6), ('bt_metadata', 144),
                           ('peer_exchange', 348), ('http_seed', 462)]:
            self.assertEqual(standard.count('counter name '+key+' drop'), count)
        guard('render-max', 'ens3', '--anything', ok=False)
        guard('trackers', 'bad', ok=False)
        guard('trackers', 'on', 'bad', ok=False)

    def test_export(self):
        rules = json.loads(guard('xray-rules', 'LOCAL-IN'))
        self.assertEqual(rules[0]['protocol'], ['bittorrent'])
        self.assertEqual(rules[1]['port'], '443')
        for r in rules:
            self.assertEqual(r['inboundTag'], ['LOCAL-IN'])
            self.assertEqual(r['outboundTag'], 'BLOCK')
            for d in r.get('domain', []):
                self.assertRegex(d, r'^full:[a-z0-9.-]+$')
        guard('xray-rules', 'in"b', ok=False)
        guard('xray-rules', 'ok', 'BLOCK\n', ok=False)
        guard('xray-rules', ok=False)

    def test_fleet(self):
        # The Bash test replaces ssh with an exported shell function.
        env = {'PATH':'/usr/bin:/bin', 'LC_ALL':'C'}
        result = subprocess.run(['bash','tests/fleet.sh'], cwd=ROOT, env=env,
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
