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

# Additional synthetic ClientHello layouts. Rebuild lengths and initial
# extensions; the test receiver checks packet delivery, not TLS negotiation.
def number(value, length=2):
    return value.to_bytes(length, 'big')


def variant(host, suites, session, first):
    name = host.encode()
    sni = (number(0)+number(len(name)+5)+number(len(name)+3)+b'\0'
           +number(len(name))+name)
    ext = bytes.fromhex(first)+sni+number(21)+number(32)+bytes(32)
    body = (b'\x03\x03'+bytes(32)+number(session, 1)+bytes(session)+number(suites)
            +b'\x13\x01'*(suites//2)+b'\x01\x00'+number(len(ext))+ext)
    hs = b'\x01'+number(len(body), 3)+body
    return b'\x16\x03\x01'+number(len(hs))+hs


for v, names in [(12, ('tracker.aburaya.live', 'tracker.aburaya.livf')),
                 (13, ('tracker.foreverpirates.co', 'sub.tracker.aburaya.live'))]:
    for j in range(12):
        msg = variant(names[j//6], [2, 14, 26, 42, 64, 72][j%6], (j%2)*32,
                      ['', '00170000', '002b0003020304', 'ff01000100'][j%4])
        (out/f'hello-{v}-{j+12}').write_bytes(msg)

    for j, first in enumerate(['002b00050403040303', '000500050100000000',
                               'ff0100010000170000', '00170000ff01000100']):
        for k, host in enumerate(names):
            msg = variant(host, 72, 32, first)
            (out/f'hello-{v}-{24+2*j+k}').write_bytes(msg)
        other = variant(names[0], 72, 32, 'fafa0005' + first[8:])
        (out/f'hello-{v}-{32+j}').write_bytes(other)

    # Real SNI name and a near match at the same extension offset.
    layouts = ['000b000403000102','000a00080006001d00170018'] + [
        f'{n:02x}{n:02x}0000' for n in range(10,256,16)]
    for j, first in enumerate(layouts):
        for k, host in enumerate(names):
            msg = variant(host, 40, 32, first)
            (out/f'hello-{v}-{36+2*j+k}').write_bytes(msg)
    for j, first in enumerate(['0a1a0000','fafa0001','000b000403000103','000a00080006001d00170019']):
        (out/f'hello-{v}-{72+j}').write_bytes(variant(names[0],40,32,first))
