"""Generate test ClientHellos entirely in memory. No DNS or network."""
from pathlib import Path
import ssl
import sys

hosts = ['tracker.aburaya.live', 'tracker.pmman.tech', 'tracker.nekomi.cn',
         'tracker.gcrenwp.top', 'tracker.7471.top', 'tracker.zhuqiy.com',
         'tracker.foreverpirates.co', 'open.ftorrent.com',
         'tracker.aburaya.live.example', 'sub.tracker.aburaya.live',
         'tracker.aburaya.livf', 'example.com']
out = Path(sys.argv[1])
for version in (12, 13):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = getattr(ssl.TLSVersion, 'TLSv1_'+str(version-10))
    if version == 12:
        ctx.set_ciphers('ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-CHACHA20-POLY1305')
    for i,host in enumerate(hosts):
        data = ssl.MemoryBIO()
        conn = ctx.wrap_bio(ssl.MemoryBIO(), data, server_hostname=host)
        try:
            conn.do_handshake()
        except ssl.SSLWantReadError:
            pass
        packet = data.read()
        p = 44+packet[43]
        length = int.from_bytes(packet[p:p+2], 'big')
        start = p+length+6
        if packet[start:start+5] == bytes.fromhex('ff01000100'):
            start += 5
        if length not in (6,8) or packet.find(host.encode()) != start+9:
            raise RuntimeError('Test requires OpenSSL 3 with a supported initial SNI layout')
        (out/f'hello-{version}-{i}').write_bytes(packet)
