"""Loopback peer for Veilpath release comparisons. Never forwards a destination."""
import asyncio
import base64
import collections
import contextlib
import hashlib
import hmac
import json
import ssl
import struct
import threading
import time
import zlib
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID


def b64(value):
    return base64.b64encode(value).decode().rstrip('=')


def pem(tag, data):
    return f'-----BEGIN {tag}-----\n{base64.encodebytes(data).decode()}-----END {tag}-----\n'


def private_rsa(bits=1024):
    return rsa.generate_private_key(65537, bits)


def der(key):
    return key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)


def fingerprint(key):
    return hashlib.sha1(der(key)).hexdigest().upper()


def sign(key, digest):
    private = key.private_numbers()
    size = key.key_size // 8
    block = b'\0\1' + b'\xff' * (size - len(digest) - 3) + b'\0' + digest
    return pow(int.from_bytes(block, 'big'), private.d, private.public_numbers.n).to_bytes(size, 'big')


def make_fixture(folder, count=8192):
    now = datetime.now(timezone.utc)
    stamp = lambda days: (now + timedelta(days=days)).strftime('%Y-%m-%d %H:%M:%S')
    authorities = [(private_rsa(), private_rsa()) for _ in range(9)]
    roots = [fingerprint(i) for i, _ in authorities]
    certs = ''
    header = ('network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 34\n'
              f'valid-after {stamp(-1)}\nfresh-until {stamp(1)}\nvalid-until {stamp(3)}\n')
    for n, (identity, signing) in enumerate(authorities):
        fp = roots[n]
        header += f'dir-source Test{n} {fp} localhost 127.0.0.1 80 443\n'
        body = (f'dir-key-certificate-version 3\nfingerprint {fp}\ndir-key-published {stamp(-2)}\n'
                f'dir-key-expires {stamp(4)}\ndir-identity-key\n' + pem('RSA PUBLIC KEY', der(identity))
                + 'dir-signing-key\n' + pem('RSA PUBLIC KEY', der(signing))
                + 'dir-key-crosscert\n' + pem('ID SIGNATURE', sign(signing, bytes.fromhex(fp)))
                + 'dir-key-certification\n')
        certs += body + pem('SIGNATURE', sign(identity, hashlib.sha1(body.encode()).digest()))
    identity, tls_key = private_rsa(), private_rsa(2048)
    def x509_cert(key):
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Veilpath loopback fixture')])
        return (x509.CertificateBuilder().subject_name(name).issuer_name(name)
                .public_key(key.public_key()).serial_number(1).not_valid_before(now-timedelta(days=2))
                .not_valid_after(now+timedelta(days=4)).sign(key, hashes.SHA256()))
    tls = x509_cert(tls_key)
    (folder/'tls.pem').write_bytes(tls.public_bytes(serialization.Encoding.PEM))
    (folder/'test-key.pem').write_bytes(tls_key.private_bytes(serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    master, signer = ed25519.Ed25519PrivateKey.generate(), ed25519.Ed25519PrivateKey.generate()
    pub = master.public_key().public_bytes_raw()
    expires = struct.pack('>I', int(now.timestamp() + 4*86400)//3600)
    def edcert(kind, key_type, value, private, extensions):
        data = bytes([1, kind]) + expires + bytes([key_type]) + value + bytes([len(extensions)]) + b''.join(extensions)
        return data + private.sign(data)
    cross = pub + expires
    signature = sign(identity, hashlib.sha256(b'Tor TLS RSA/Ed25519 cross-certificate' + cross).digest())
    parts = [(2, x509_cert(identity).public_bytes(serialization.Encoding.DER)),
             (4, edcert(4, 1, signer.public_key().public_bytes_raw(), master, [b'\0\x20\4\0'+pub])),
             (5, edcert(5, 3, tls.fingerprint(hashes.SHA256()), signer, [])),
             (7, cross + bytes([len(signature)]) + signature)]
    link_certs = bytes([len(parts)]) + b''.join(struct.pack('>BH', k, len(v))+v for k,v in parts)
    onion = x25519.X25519PrivateKey.generate()
    routers, desc = {}, {}
    for n in range(count):
        fp = bytes.fromhex(fingerprint(identity)) if n == 0 else hashlib.sha1(f'router{n}'.encode()).digest()
        flags = 'Fast Stable V2Dir ' + ('Guard' if n == 0 else 'Exit' if n == 1 else '')
        descriptor = (f'onion-key\nfixture-index {n}\nntor-onion-key {b64(onion.public_key().public_bytes_raw())}\n'
                      f'id ed25519 {b64(pub)}\np accept 80,443\n')
        digest = b64(hashlib.sha256(descriptor.encode()).digest())
        desc[digest] = descriptor
        address = ['127.0.0.1', '127.1.0.1', '127.2.0.1'][min(2,n)]
        routers[fp] = (f'r Relay{n} {b64(fp)} {stamp(-1)} {address} 9001 80\ns {flags}\n'
                       'pr Cons=1-2 Desc=1-2 DirCache=2 FlowCtrl=1-2 HSDir=2 HSIntro=3-5 HSRend=2 Link=4-5 '
                       'LinkAuth=3 Microdesc=1-3 Padding=2 Relay=1-4\n'
                       f'w Bandwidth={1000+n}\nm {digest}\n')
    header += ''.join(routers[k] for k in sorted(routers)) + 'directory-footer\nbandwidth-weights Wgg=10000\n'
    digest = hashlib.sha256((header+'directory-signature ').encode()).digest()
    consensus = header + ''.join(f'directory-signature sha256 {roots[i]} {fingerprint(s)}\n'
                                 + pem('SIGNATURE', sign(s, digest)) for i, (_,s) in enumerate(authorities))
    fixture = dict(roots=roots, consensus=consensus, certs=certs, desc=desc, link=link_certs.hex(),
                   onion=onion.private_bytes_raw().hex())
    (folder/'fixture.json').write_text(json.dumps(fixture), encoding='utf8')


class Hop:
    def __init__(self, key):
        cipher = lambda material: Cipher(algorithms.AES(material), modes.CTR(bytes(16))).encryptor()
        self.forward, self.backward = cipher(key[40:56]), cipher(key[56:72])
        self.fd, self.bd = hashlib.sha1(key[:20]), hashlib.sha1(key[20:40])


def ntor(hello, onion):
    ident, b, x = hello[:20], hello[20:52], hello[52:84]
    assert onion.public_key().public_bytes_raw() == b
    peer = x25519.X25519PublicKey.from_public_bytes(x)
    y = x25519.X25519PrivateKey.generate()
    public = y.public_key().public_bytes_raw()
    proto = b'ntor-curve25519-sha256-1'
    material = y.exchange(peer) + onion.exchange(peer) + ident + b + x + public + proto
    mac = lambda name, data: hmac.digest(proto+b':'+name, data, 'sha256')
    auth = mac(b'mac', mac(b'verify', material)+ident+b+public+x+proto+b'Server')
    keys = HKDF(hashes.SHA256(), 72, proto+b':key_extract', proto+b':key_expand').derive(material)
    return Hop(keys), b'\0\x40'+public+auth


class Lab:
    def __init__(self, folder):
        fixture = json.loads((folder/'fixture.json').read_text(encoding='utf8'))
        self.roots = fixture['roots']
        self.hash = hashlib.sha256(fixture['consensus'].encode()).hexdigest()
        self.delays = collections.deque()
        self.starts = 0
        self.consensus_delay = 0
        self.descriptor_tail = 0
        self.batch = 0
        self.errors = []
        self.default_delay = .06
        self.link = bytes.fromhex(fixture['link'])
        self.onion = x25519.X25519PrivateKey.from_private_bytes(bytes.fromhex(fixture['onion']))
        self.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.context.load_cert_chain(folder/'tls.pem', folder/'test-key.pem')
        owner = self
        class Directory(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_GET(self):
                if 'consensus-microdesc' in self.path:
                    time.sleep(owner.consensus_delay)
                    body = fixture['consensus']
                    owner.batch = 0
                elif '/keys/' in self.path:
                    body = fixture['certs']
                else:
                    keys = self.path.removeprefix('/tor/micro/d/').removesuffix('.z').split('-')
                    body = ''.join(fixture['desc'][k] for k in keys)
                    owner.batch += 1
                    if owner.batch == (len(fixture['desc'])+63)//64:
                        time.sleep(owner.descriptor_tail)
                payload = zlib.compress(body.encode(), 1)
                self.send_response(200)
                self.send_header('Content-Length', str(len(payload)))
                self.end_headers()
                try:
                    self.wfile.write(payload)
                except OSError:
                    pass
        self.http = ThreadingHTTPServer(('127.0.0.1', 0), Directory)
        self.addr = f'127.0.0.1:{self.http.server_port}'
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.loop = asyncio.new_event_loop()
        self.relay_thread = threading.Thread(target=self.loop.run_forever, daemon=True)
        self.relay_thread.start()
        self.server = asyncio.run_coroutine_threadsafe(asyncio.start_server(
            self.peer, '127.0.0.1', 9001, ssl=self.context), self.loop).result()

    def close(self):
        self.http.shutdown()
        self.http.server_close()
        async def shutdown():
            self.server.close()
            pending = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
            for task in pending:
                task.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
            await self.server.wait_closed()
        try:
            asyncio.run_coroutine_threadsafe(shutdown(), self.loop).result(8)
        finally:
            self.loop.call_soon_threadsafe(self.loop.stop)
            self.relay_thread.join()
            self.loop.close()

    async def peer(self, reader, writer):
        try:
            await self.session(reader, writer)
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        except Exception as error:
            self.errors.append(repr(error))
        finally:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(),1)

    async def session(self, reader, writer):
        self.starts += 1
        delay = self.delays.popleft() if self.delays else self.default_delay
        await reader.readexactly(9)
        await asyncio.sleep(abs(delay))
        if delay < 0:
            return
        writer.write(b'\0\0\7\0\2\0\5' + struct.pack('>IBH',0,129,len(self.link))+self.link
                     + struct.pack('>IB',0,8) + bytes(509))
        hops, circuit = [], 0
        sent, received = 0, 0
        expected = collections.deque()
        streams = {}
        def cell(command, data):
            writer.write(struct.pack('>IB',circuit,command)+data.ljust(509,b'\0'))
        def relay(command, sid, data):
            payload = bytearray(struct.pack('>BHHIH', command,0,sid,0,len(data))+data)
            payload.extend(bytes(509-len(payload)))
            hops[-1].bd.update(payload)
            tag = hops[-1].bd.digest()
            payload[5:9] = tag[:4]
            for hop in reversed(hops):
                payload = hop.backward.update(payload)
            cell(3,payload)
            return tag
        while True:
            packet = await reader.readexactly(514)
            circuit, command = struct.unpack('>IB', packet[:5])
            raw = packet[5:]
            if command == 4:
                return
            if command == 10:
                hop, response = ntor(raw[4:88], self.onion)
                hops.append(hop)
                cell(11,response)
            elif command in (3,9):
                for hop in hops:
                    raw = hop.forward.update(raw)
                op, recog, sid, _, size = struct.unpack('>BHHIH', raw[:11])
                assert not recog and size <= 498
                hops[-1].fd.update(raw[:5]+bytes(4)+raw[9:])
                tag = hops[-1].fd.digest()
                assert tag[:4] == raw[5:9]
                body = raw[11:11+size]
                if op == 14:
                    hop, response = ntor(body[-84:], self.onion)
                    relay(15,0,response)
                    hops.append(hop)
                elif op == 1:
                    streams[sid] = dict(rx=0, credit=500, pending=collections.deque())
                    relay(4,sid,b'\x7f\0\0\1'+bytes(4))
                elif op == 2:
                    received += 1
                    stream = streams[sid]
                    stream['rx'] += 1
                    if received % 100 == 0:
                        relay(5,0,b'\1\0\x14'+tag)
                    if stream['rx'] % 50 == 0:
                        relay(5,sid,b'')
                    stream['pending'].append(body)
                elif op == 5 and sid == 0:
                    assert body == b'\1\0\x14'+expected.popleft()
                elif op == 5 and sid in streams:
                    streams[sid]['credit'] += 50
                elif op == 3:
                    streams.pop(sid,None)
                    relay(3,sid,b'\6')
                for stream_id, stream in streams.items():
                    while stream['pending'] and stream['credit'] and len(expected)<10:
                        tag = relay(2,stream_id,stream['pending'].popleft())
                        stream['credit'] -= 1
                        sent += 1
                        if sent % 100 == 0:
                            expected.append(tag)
            await writer.drain()

