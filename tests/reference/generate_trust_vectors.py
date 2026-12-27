"""Independent public test fixtures for Tor directory and CERTS verification.

Uses Python cryptography, not the Rust implementation. Wire definitions checked
against authcert_parse.c, ns_parse.c, torcert.c and certs_cell.trunnel. RSA private
keys exist only while generating fixtures; output contains public keys/signatures.
"""
import base64
import hashlib
import json
import struct
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ed25519
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent
NOW = int(datetime(2030, 1, 1, 0, 30, tzinfo=timezone.utc).timestamp())
def key():
    return rsa.generate_private_key(65537, 1024)
def der(k):
    return k.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.PKCS1)
def fp(k):
    return hashlib.sha1(der(k)).hexdigest().upper()
def b64(b):
    return base64.b64encode(b).decode().rstrip('=')
def pem(tag, b):
    return f'-----BEGIN {tag}-----\n' + '\n'.join(textwrap.wrap(base64.b64encode(b).decode(), 64)) + f'\n-----END {tag}-----\n'
def raw_sign(k, digest):
    # Historical Tor PKCS#1 block contains the raw digest, without DigestInfo.
    private = k.private_numbers()
    size = k.key_size // 8
    block = b'\x00\x01' + b'\xff' * (size-len(digest)-3) + b'\x00' + digest
    return pow(int.from_bytes(block, 'big'), private.d, private.public_numbers.n).to_bytes(size, 'big')

authorities = [(key(), key()) for _ in range(9)]
certificates = ''
for identity, signing in authorities:
    cert = f'dir-key-certificate-version 3\nfingerprint {fp(identity)}\n'
    cert += 'dir-key-published 2029-01-01 00:00:00\ndir-key-expires 2031-01-01 00:00:00\n'
    cert += 'dir-identity-key\n' + pem('RSA PUBLIC KEY', der(identity))
    cert += 'dir-signing-key\n' + pem('RSA PUBLIC KEY', der(signing))
    cert += 'dir-key-crosscert\n' + pem('ID SIGNATURE', raw_sign(signing, bytes.fromhex(fp(identity))))
    cert += 'dir-key-certification\n'
    certificates += cert + pem('SIGNATURE', raw_sign(identity, hashlib.sha1(cert.encode()).digest()))
header = 'network-status-version 3 microdesc\nvote-status consensus\nconsensus-method 34\n'
header += 'valid-after 2030-01-01 00:00:00\nfresh-until 2030-01-01 01:00:00\nvalid-until 2030-01-01 03:00:00\n'
header += 'required-client-protocols Cons=2 Desc=2 FlowCtrl=1 Link=4 Microdesc=2 Relay=2\n'
for i, (identity, _) in enumerate(authorities):
    header += f'dir-source Test{i} {fp(identity)} authority.invalid 192.0.2.{i+1} 80 443\n'
header += f'r TestRelay {b64(bytes([1])*20)} 2030-01-01 00:00:00 192.0.2.99 9001 80\n'
header += 's Fast Guard Stable\npr Cons=2 Desc=2 FlowCtrl=1 Link=4 Microdesc=2 Relay=2\nw Bandwidth=1000\n'
header += f'm {b64(bytes([2])*32)}\ndirectory-footer\nbandwidth-weights Wgg=10000\n'
signed = (header + 'directory-signature ').encode()
signatures = []
for identity, signing in authorities:
    signatures.append(f'directory-signature sha256 {fp(identity)} {fp(signing)}\n' + pem('SIGNATURE', raw_sign(signing, hashlib.sha256(signed).digest())))

identity = key()
name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, 'Synthetic Tor test fixture')])
id_cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(identity.public_key()).serial_number(1).not_valid_before(datetime(2029,1,1,tzinfo=timezone.utc)).not_valid_after(datetime(2031,1,1,tzinfo=timezone.utc)).sign(identity,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
tls = id_cert  # Valid full-DER binding; real relays normally use a separate TLS key.
ed_id = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([17])*32)
ed_sign = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([18])*32)
ed_pub = ed_id.public_key().public_bytes_raw()
expires = (NOW + 86400) // 3600
def ed_cert(kind, key_type, certified, signer, extensions):
    body = bytes([1,kind]) + struct.pack('>I',expires) + bytes([key_type]) + certified + bytes([len(extensions)]) + b''.join(extensions)
    return body + signer.sign(body)
signing_cert = ed_cert(4,1,ed_sign.public_key().public_bytes_raw(),ed_id,[struct.pack('>HBB',32,4,0)+ed_pub])
link_cert = ed_cert(5,3,hashlib.sha256(tls).digest(),ed_sign,[])
cross_body = ed_pub + struct.pack('>I',expires)
cross_sig = raw_sign(identity,hashlib.sha256(b'Tor TLS RSA/Ed25519 cross-certificate'+cross_body).digest())
cross = cross_body + bytes([len(cross_sig)]) + cross_sig
def cell(parts):
    return bytes([len(parts)]) + b''.join(bytes([kind])+struct.pack('>H',len(body))+body for kind,body in parts)
parts = [(2,id_cert),(4,signing_cert),(5,link_cert),(7,cross)]
bad_critical = ed_cert(4,1,ed_sign.public_key().public_bytes_raw(),ed_id,[struct.pack('>HBB',32,4,0)+ed_pub,struct.pack('>HBB',1,99,1)+b'x'])
fixture = dict(now=NOW, trust=[fp(i) for i,_ in authorities], certificates=certificates,
    consensus_five=header+''.join(signatures[:5]), consensus_four=header+''.join(signatures[:4]),
    consensus_duplicates=header+signatures[0]*9,
    link=dict(identity=fp(identity), ed25519=ed_pub.hex(), tls_der=tls.hex(), certs=cell(parts).hex(),
        duplicate=cell(parts+[parts[0]]).hex(), missing=cell(parts[:-1]).hex(),
        unknown_critical=cell([(2,id_cert),(4,bad_critical),(5,link_cert),(7,cross)]).hex()))
(HERE/'trust_vectors.json').write_text(json.dumps(fixture,indent=2)+'\n',encoding='utf-8')
print('Generated independent directory quorum and link certificate fixtures')
