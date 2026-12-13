"""Measure a transaction with one ML-KEM ciphertext per output or per address."""
from dataclasses import dataclass
import json

from cryptography.exceptions import InvalidTag

from hybrid import Header, ivk, open_for, pqkey, seal, test_note, validate_note
from reference import agree, require

KEM_BYTES = 1088
# Each body carries rho, cmx, epk and the encrypted note, in that order.
BODY_BYTES = 32 + 32 + 32 + 100
CASES = {
    "two_to_one": (0, 0),
    "two_to_two": (0, 1),
    "four_to_one": (0, 0, 0, 0),
    "four_to_two": (0, 1, 0, 1),
    "four_to_four": (0, 1, 2, 3),
}


@dataclass(frozen=True)
class Output:
    address: int
    header: Header
    pk: bytes
    dh: bytes
    plain: bytes


def examples(addresses, start):
    notes = []
    for i, address in enumerate(addresses, start):
        rho, cmx, epk, pk, dh, plain = test_note(i, 0, address)
        notes.append(Output(address, Header(rho, cmx, epk, b"", b""), pk, dh, plain))
    return notes


def pack(notes, grouped):
    """Both encodings start with one byte each for output and slot counts."""
    require(1 <= len(notes) <= 255, "expected 1 to 255 outputs")
    slots, table, indices, bodies = {}, [], [], []
    for i, note in enumerate(notes):
        identity = note.address if grouped else i
        if identity not in slots:
            slots[identity] = len(table)
            key = pqkey(0, note.address).public_key()
            table.append(key.encapsulate())
        slot = slots[identity]
        if grouped:
            indices.append(slot)
        secret, ct = table[slot]
        h = note.header
        header = Header(h.rho, h.cmx, h.epk, ct, b"")
        enc = seal("separate", header, note.dh, secret, note.plain)
        bodies.append(h.rho + h.cmx + h.epk + enc)
    counts = bytes([len(notes), len(table)])
    return counts + bytes(indices) + b"".join(ct for _, ct in table) + b"".join(bodies)


def unpack(data, grouped):
    require(len(data) >= 2, "missing counts")
    count, slots = data[:2]
    require(1 <= slots <= count, "invalid slot count")
    require(grouped or count == slots, "missing per-output ciphertext")
    start = 2 + (count if grouped else 0)
    body_start = start + KEM_BYTES * slots
    require(len(data) == body_start + count * BODY_BYTES, "invalid packet length")
    indices = data[2:start] if grouped else range(count)
    require(set(indices) == set(range(slots)), "invalid slot mapping")
    rows = []
    for i, slot in enumerate(indices):
        offset = start + slot * KEM_BYTES
        ct = data[offset:offset + KEM_BYTES]
        pos = body_start + i * BODY_BYTES
        body = data[pos:pos + BODY_BYTES]
        header = Header(body[:32], body[32:64], body[64:96], ct, b"")
        rows.append((header, body[96:]))
    return rows


def check(notes, packet, grouped):
    """Use every distinct address key and require exactly the intended receipts."""
    rows = unpack(packet, grouped)
    keys = {j: pqkey(0, j) for j in {note.address for note in notes}}
    for i, ((header, enc), note) in enumerate(zip(rows, notes, strict=True)):
        dh = agree(header.epk, ivk(0))
        hits = []
        for address, key in keys.items():
            try:
                plain = open_for("separate", header, enc, dh, key)
            except InvalidTag:
                continue
            hits.append((address, validate_note(header, plain, note.pk)))
        require(hits == [(note.address, note.plain)], f"wrong receipt at output {i}")
    return len(rows)


def measure():
    cases = {}
    for n, (name, addresses) in enumerate(CASES.items()):
        notes = examples(addresses, 3000 + 10 * n)
        separate = pack(notes, grouped=False)
        grouped = pack(notes, grouped=True)
        count = check(notes, separate, False)
        require(check(notes, grouped, True) == count, "missing grouped output")
        slots = grouped[1]
        require(slots == len(set(addresses)), "wrong number of encapsulations")
        saved = len(separate) - len(grouped)
        require(saved == (count - slots) * KEM_BYTES - count, "packet size mismatch")
        cases[name] = dict(
            outputs=count, distinct_addresses=slots,
            per_output_bytes=len(separate), grouped_bytes=len(grouped),
            kem_bytes_saved=(count - slots) * KEM_BYTES, index_bytes=count,
            net_bytes_saved=saved, visible_slot_indices=list(grouped[2:2 + count]),
            recovered_per_layout=count,
        )
    return cases


if __name__ == "__main__":
    print(json.dumps(measure(), indent=2))
