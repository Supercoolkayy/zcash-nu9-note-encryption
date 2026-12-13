"""Experimental formats on public test material. Never use for actual notes."""
from dataclasses import dataclass
from hashlib import shake_256

from cryptography.hazmat.primitives.asymmetric.mlkem import MLKEM768PrivateKey

from reference import (
    AEAD, LAB, ZERO, Scalar, agree, commitment, digest, esk_of, generator,
    orchard_key, orchard_ock, parsed, require, to_base, to_scalar, u64,
)

# Local test byte. See the pinned ZIP 231 draft for the open assignment.
LEAD = b'\xf0'
MODES = {'separate': 0, 'hint8': 1, 'hint16': 2, 'shared': 0}
OUTGOING = {'unchanged': 80, 'extended': 112, 'wrapped': 80}


def ivk(account):
    return to_scalar(digest(b'public ivk', u64(account)))


def diversifier(account, index):
    return digest(b'diversifier', u64(account), u64(index))[:11]


def pqkey(account, index):
    # The account scalar and ML-KEM seed use different labels.
    seed = shake_256(LAB + b'kem' + u64(account) + u64(index)).digest(64)
    return MLKEM768PrivateKey.from_seed_bytes(seed)


def public_id(key):
    return digest(b'address', key.public_key().public_bytes_raw())


def xor(a, b):
    return bytes(x ^ y for x, y in zip(a, b, strict=True))


def masked_locator(dh, epk, address_id, width):
    return xor(address_id[:width], digest(b'mask', dh, epk)[:width]) if width else b''


@dataclass(frozen=True)
class Header:
    rho: bytes
    cmx: bytes
    epk: bytes
    ct: bytes
    hint: bytes

    def serialize(self):
        return self.rho + self.cmx + self.epk + self.ct + self.hint


def validate_header(mode, h):
    require(len(h.rho) == len(h.cmx) == len(h.epk) == 32, 'invalid note header')
    require(len(h.ct) == 1088, 'expected a 1088-byte ML-KEM-768 ciphertext')
    require(len(h.hint) == MODES[mode], 'invalid hint length')


def key_for(mode, h, dh, ss):
    # Separate lab domains for comparisons that use the same underlying inputs.
    return digest(b'note/' + mode.encode() + b'/', dh, ss, h.serialize())


def seal(mode, h, dh, ss, plain):
    validate_header(mode, h)
    require(len(plain) == 84, 'plaintext length')
    return AEAD(key_for(mode, h, dh, ss)).encrypt(ZERO, plain, h.serialize())


def open_with_key(h, enc, key):
    require(len(enc) == 100, 'encrypted note length')
    return AEAD(key).decrypt(ZERO, enc, h.serialize())


def open_for(mode, h, enc, dh, key):
    validate_header(mode, h)
    shared = key.decapsulate(h.ct)
    return open_with_key(h, enc, key_for(mode, h, dh, shared))


def fields(plain):
    require(len(plain) == 84 and plain[0:1] == LEAD, 'format')
    return plain[1:12], int.from_bytes(plain[12:20], 'little'), plain[20:52]


def validate_note(h, plain, pk, saved_esk=None):
    parsed(pk)
    d, value, seed = fields(plain)
    esk = esk_of(seed, h.rho)
    require(saved_esk is None or saved_esk == bytes(esk), 'esk mismatch')
    require(bytes(generator(d) * esk) == h.epk, 'ephemeral mismatch')
    require(commitment(d, pk, value, h.rho, seed)[1] == h.cmx, 'commitment mismatch')
    return plain


def test_note(i, account, index):
    d = diversifier(account, index)
    g = generator(d)
    pk = bytes(g * ivk(account))
    seed = digest(b'rseed', u64(i))
    rho = bytes(to_base(digest(b'rho', u64(i))))
    value = 1 + i
    esk = esk_of(seed, rho)
    epk = bytes(g * esk)
    dh = agree(pk, esk)
    cmx = commitment(d, pk, value, rho, seed)[1]
    plaintext = LEAD + d + u64(value) + seed + digest(b'memo key', u64(i))
    return rho, cmx, epk, pk, dh, plaintext


def outgoing_key(kind, ovk, cv, h):
    # Separate the three wrappers even when they wrap the same note.
    return digest(b'out/' + kind.encode() + b'/', orchard_ock(ovk, cv, h.cmx, h.epk), h.serialize())


def wrap(kind, ovk, cv, h, pk, esk, dh, ss):
    validate_header('separate', h)
    body = {
        'unchanged': pk + esk,
        'extended': pk + esk + ss,
        'wrapped': pk + key_for('separate', h, dh, ss),
    }[kind]
    return AEAD(outgoing_key(kind, ovk, cv, h)).encrypt(ZERO, body, h.serialize())


def recover(kind, ovk, cv, h, enc, out):
    validate_header('separate', h)
    require(kind in OUTGOING and len(out) == OUTGOING[kind], 'invalid outgoing record')
    op = AEAD(outgoing_key(kind, ovk, cv, h)).decrypt(ZERO, out, h.serialize())
    pk = op[:32]
    if kind == 'wrapped':
        key, saved = op[32:], None
    else:
        saved = op[32:64]
        dh = agree(pk, Scalar.from_bytes(saved))
        if kind == 'extended':
            key = key_for('separate', h, dh, op[64:])
        else:
            # The old tuple supplies no independent ML-KEM secret.
            key = orchard_key(dh, h.epk)
    return validate_note(h, open_with_key(h, enc, key), pk, saved)
