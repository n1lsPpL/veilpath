"""Generate public test fixtures with the supplied Tor Python reference.

Runs the reference's server() and kdf_ntor() unchanged. Fixed public test keys
replace only its key-generation function. Never use this with application keys.
"""
import sys, json, hashlib
from pathlib import Path
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tor-source/tor-main/src/test'))
import ntor_ref as ref

def fixed(n):
    key = ref.curve25519mod.Private()
    key.private = bytes([n]) * 32
    return key

b, x, y = fixed(17), fixed(34), fixed(51)
identity = bytes(range(20))
hello = identity + b.get_public().serialize() + x.get_public().serialize()
ref.PrivateKey = lambda: y
keys, reply = ref.server(b, identity, hello)
assert ref.client_part2(x, reply, identity, b.get_public()) == keys
fixture = dict(identity=identity.hex(), onion=b.get_public().serialize().hex(),
               secret=x.serialize().hex(), hello=hello.hex(), reply=reply.hex(), keys=keys.hex())

# Independent stateful TOR1 oracle using Python cryptography, guide chapter 28.
hop_keys = [bytes((j + i * 72) % 256 for j in range(72)) for i in range(3)]
fixture['hop_keys'] = [k.hex() for k in hop_keys]
def directions(forward):
    enc, dig = [], []
    for key in hop_keys:
        enc.append(Cipher(algorithms.AES(key[40:56] if forward else key[56:72]),modes.CTR(bytes(16))).encryptor())
        dig.append(hashlib.sha1(key[:20] if forward else key[20:40]))
    return enc, dig
def cases(forward):
    enc, dig = directions(forward)
    result = []
    for index, target in enumerate([0, 1, 2, 2, 1, 2]):
        payload = bytearray((j + index) % 256 for j in range(509))
        payload[0] = 2
        payload[1:3] = bytes(2)
        payload[3:5] = (index + 1).to_bytes(2, 'big')
        payload[5:9] = bytes(4)
        payload[9:11] = (498).to_bytes(2, 'big')
        plain = payload.hex()
        dig[target].update(payload)
        tag = dig[target].digest()
        payload[5:9] = tag[:4]
        for hop in range(target,-1,-1):
            payload = enc[hop].update(payload)
        result.append(dict(target=target,plain=plain,cipher=payload.hex(),tag=tag.hex()))
    return result
fixture['forward'] = cases(True)
fixture['backward'] = cases(False)
(Path(__file__).parent / 'ntor_tor1_vectors.json').write_text(json.dumps(fixture,indent=2))
print('Generated ntor server fixture and 12 independent stateful TOR1 fixtures')
