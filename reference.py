"""Offline tests on public fixtures. Arithmetic is variable time. Never use wallet keys."""
from functools import lru_cache
from hashlib import blake2b, sha256
from pathlib import Path
import json

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305 as AEAD
from zcash_test_vectors.orchard import commitments, sinsemilla
from zcash_test_vectors.orchard.group_hash import group_hash
from zcash_test_vectors.orchard.pallas import Fp, Point, Scalar
from zcash_test_vectors.orchard.utils import to_base, to_scalar
from zcash_test_vectors.utils import leos2bsp

ROOT = Path(__file__).resolve().parent
ZERO = bytes(12)
LAB = b'NU9 decision study / public fixture only / v1 / '


# The reference hash-to-curve map requires inv(0) = 0.
def inverse(a):
    return a.t(pow(a.s, -1, a.m) if a.s else 0)


Fp.inv = inverse
sinsemilla.group_hash = commitments.group_hash = lru_cache(maxsize=1100)(group_hash)


def require(condition, why):
    if not condition:
        raise ValueError(why)


def digest(*parts):
    return sha256(LAB + b''.join(parts)).digest()


def b2(person, data, n=32):
    return blake2b(data, person=person, digest_size=n).digest()


def expand(rseed, selector, message):
    return b2(b'Zcash_ExpandSeed', rseed + bytes([selector]) + message, 64)


def esk_of(rseed, rho):
    return to_scalar(expand(rseed, 4, rho))


def u64(value):
    return value.to_bytes(8, 'little')


@lru_cache(maxsize=4096)
def generator(d):
    require(len(d) == 11, 'diversifier length')
    g = group_hash(b'z.cash:Orchard-gd', d)
    return g if not g.is_identity else group_hash(b'z.cash:Orchard-gd', b'')


def parsed(data):
    require(len(data) == 32, 'invalid Pallas point length')
    p = Point.from_bytes(data)
    require(p is not None and not p.is_identity, 'invalid point')
    return p


def agree(pk, secret):
    return bytes(parsed(pk) * secret)


def commitment(d, pk, value, rho, seed, version=3):
    g = bytes(generator(d))
    psi = to_base(expand(seed, 9, rho))
    if version == 3:
        rcm = to_scalar(expand(seed, 11, g + pk + u64(value) + rho + bytes(psi)))
    elif version == 2:
        rcm = to_scalar(expand(seed, 5, rho))
    else:
        raise ValueError('unknown commitment version')
    c = commitments.note_commit(rcm, leos2bsp(g), leos2bsp(pk), value, Fp.from_bytes(rho), psi)
    return bytes(rcm), bytes(c.extract())


def orchard_key(dh, epk):
    return b2(b'Zcash_OrchardKDF', dh + epk)


def orchard_ock(ovk, cv, cmx, epk):
    return b2(b'Zcash_Orchardock', ovk + cv + cmx + epk)


def vectors():
    source = json.loads((ROOT / 'fixtures/orchard_note_encryption.json').read_text())
    fields = source[1][0].split(', ')
    for row in source[2:]:
        yield {k: bytes.fromhex(v) if isinstance(v, str) else v
               for k, v in zip(fields, row, strict=True)}


def components():
    for row in json.loads((ROOT / 'fixtures/ironwood_components.json').read_text()):
        yield {k: bytes.fromhex(v) if isinstance(v, str) else v for k, v in row.items()}


def check_orchard(v):
    d, pk, rho, seed = (v[k] for k in ['default_d', 'default_pk_d', 'rho', 'rseed'])
    ivk = Scalar.from_bytes(v['incoming_viewing_key'][32:])
    require(bytes(generator(d) * ivk) == pk, 'V2 public key')
    esk = esk_of(seed, rho)
    epk = bytes(generator(d) * esk)
    require(bytes(esk) == v['esk'] and epk == v['ephemeral_key'], 'V2 ephemeral key')
    require(commitment(d, pk, v['v'], rho, seed, 2)[1] == v['cmx'], 'V2 commitment')
    dh = agree(epk, ivk)
    require(dh == agree(pk, esk) == v['shared_secret'], 'V2 key agreement')
    key = orchard_key(dh, epk)
    plain = b'\x02' + d + u64(v['v']) + seed + v['memo']
    require(key == v['k_enc'] and plain == v['p_enc'], 'V2 plaintext and key')
    require(AEAD(key).decrypt(ZERO, v['c_enc'], b'') == plain, 'V2 incoming')
    ock = orchard_ock(v['ovk'], v['cv_net'], v['cmx'], epk)
    require(ock == v['ock'], 'V2 outgoing key')
    op = AEAD(ock).decrypt(ZERO, v['c_out'], b'')
    require(op == v['op'] == pk + bytes(esk), 'V2 outgoing record')
    recovered = orchard_key(agree(op[:32], Scalar.from_bytes(op[32:])), epk)
    require(AEAD(recovered).decrypt(ZERO, v['c_enc'], b'') == plain, 'V2 outgoing')


def check_ironwood(v):
    d, pk, rho, seed = (v[k] for k in ['default_d', 'default_pk_d', 'note_rho', 'note_rseed'])
    require(bytes(generator(d) * Scalar.from_bytes(v['ivk'])) == pk, 'V3 public key')
    require(commitment(d, pk, v['note_v'], rho, seed, 2)[1] == v['note_cmx'], 'component V2')
    qr = commitment(d, pk, v['note_v'], rho, seed)
    require(qr == (v['note_qr_rcm'], v['note_qr_cmx']), 'V3 rcm or cmx')


def verify():
    old, new = list(vectors()), list(components())
    require(len(old) == len(new) == 10, 'fixture count')
    for v in old:
        check_orchard(v)
    for v in new:
        check_ironwood(v)
    return {'Orchard_encryption_and_recovery': len(old), 'Ironwood_rcm_and_cmx': len(new)}


if __name__ == '__main__':
    print(json.dumps(verify(), indent=2))
