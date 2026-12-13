"""Replay the four incoming layouts and three outgoing records on a public dataset."""
import argparse
from collections import defaultdict
from hashlib import sha256
import json
from pathlib import Path
import platform
from statistics import median
import sys
from time import perf_counter

import cryptography
from cryptography.exceptions import InvalidTag

from generate import SHARED_SLOT, SIZE, WIDTH, arrangement
from hybrid import (
    LEAD, MODES, OUTGOING, Header, diversifier, fields, ivk, masked_locator,
    open_for, pqkey, public_id, recover, validate_note,
)
from reference import ROOT, agree, digest, generator, require, u64, verify

ROUNDS = 3
LIST_SIZES = (1, 8, WIDTH, 128)
FIXTURES = ROOT / "fixtures"
INCOMING_FIELDS = {"rho", "cmx", "epk", "ct", "shared_ct", *MODES}


def source(directory=FIXTURES):
    content = (directory / "corpus.jsonl").read_bytes()
    rows = []
    for i, line in enumerate(content.splitlines()):
        row = json.loads(line)
        require(row.keys() == INCOMING_FIELDS, f"unexpected fields at record {i}")
        rows.append({name: bytes.fromhex(value) for name, value in row.items()})
    require(len(rows) == SIZE, f"expected {SIZE} records")
    require(len({r["epk"] for r in rows}) == SIZE, "duplicate ephemeral key")
    return rows, sha256(content).hexdigest()


def outgoing_source(directory=FIXTURES):
    content = (directory / "outgoing.json").read_bytes()
    records = {}
    for i, row in json.loads(content).items():
        require(row.keys() == OUTGOING.keys(), f"invalid outgoing layouts at record {i}")
        records[int(i)] = {kind: bytes.fromhex(value) for kind, value in row.items()}
    require(len(records) == WIDTH, "missing outgoing records")
    return records, sha256(content).hexdigest()


def incoming(rows, mode):
    """Expose only the fields that the selected layout would transmit."""
    size = MODES[mode]
    ct = "shared_ct" if mode == "shared" else "ct"
    batch = []
    for r in rows:
        header = Header(r["rho"], r["cmx"], r["epk"], r[ct], r[mode][:size])
        batch.append((header, r[mode][size:]))
    return batch


def book(count, mode):
    slots = [SHARED_SLOT] if mode == "shared" else range(count)
    table = defaultdict(list)
    for j in slots:
        key = pqkey(0, j)
        table[public_id(key)[:MODES[mode]]].append((j, key))
    return table


def trial(batch, dhs, table, mode, trace=None):
    """Try every key in a matching bucket, including collisions after a success."""
    hits, tries = [], 0
    for i, ((header, enc), dh) in enumerate(zip(batch, dhs, strict=True)):
        locator = masked_locator(dh, header.epk, header.hint, MODES[mode])
        for j, key in table.get(locator, ()):
            if trace is not None:
                trace.add((i, j))
            tries += 1
            try:
                plain = open_for(mode, header, enc, dh, key)
            except InvalidTag:
                continue
            hits.append((i, j, plain))
    return tries, hits


def verify_hits(batch, hits):
    final = {}
    for i, j, plain in hits:
        d, _, _ = fields(plain)
        pk = bytes(generator(d) * ivk(0))
        require(j == SHARED_SLOT or d == diversifier(0, j), "wrong key for diversifier")
        validate_note(batch[i][0], plain, pk)
        require(i not in final, "duplicate receipt")
        final[i] = plain
    return final


def truth(count, mode):
    """Expected plaintexts used only for scoring, including partial key lists."""
    return {
        i: LEAD + diversifier(0, j) + u64(i + 1) + digest(b"rseed", u64(i))
        + digest(b"memo key", u64(i))
        for i, account, j in arrangement()
        if account == 0 and (j < count or mode == "shared")
    }


def predict(observations, identifiers, width):
    """Given exposed classical values and public fingerprints, score the hints."""
    return {
        (i, j)
        for i, (epk, hint, dh) in enumerate(observations)
        for j, pid in enumerate(identifiers)
        if masked_locator(dh, epk, pid, width) == hint
    }


def recognition(batch, exposed, mode):
    width = MODES[mode]
    observations = [(h.epk, h.hint, dh) for (h, _), dh in zip(batch, exposed, strict=True)]
    identifiers = [public_id(pqkey(0, j)) for j in range(WIDTH)]
    matches = predict(observations, identifiers, width)

    # Compare the exact pairs, outside the benchmark. Equal counts are insufficient.
    trace = set()
    attempts, _ = trial(batch, exposed, book(WIDTH, mode), mode, trace)
    require(matches == trace and len(trace) == attempts, "candidate sets differ")
    correct = {(i, j) for i, account, j in arrangement() if account == 0}
    tp, fp = len(matches & correct), len(matches - correct)
    pairs = len(observations) * len(identifiers)
    return dict(
        total_pairs=pairs,
        target_pairs=len(correct),
        matching_pairs=len(matches),
        wallet_pairs_only=len(trace - matches),
        observer_pairs_only=len(matches - trace),
        true_matches=tp,
        false_matches=fp,
        missed=len(correct - matches),
        precision=tp / len(matches) if matches else None,
        false_match_rate=fp / (pairs - len(correct)),
        distinct_prefixes=len({pid[:width] for pid in identifiers}),
    )


def sender(rows, outgoing, final):
    counts = {}
    for kind, size in OUTGOING.items():
        success = wrong_key_rejected = 0
        for i, expected in final.items():
            row = rows[i]
            header = Header(row["rho"], row["cmx"], row["epk"], row["ct"], b"")
            ctx = digest(b"cv context", u64(i))
            out = outgoing[i][kind]
            require(len(out) == size, f"wrong size for {kind}")
            args = (ctx, header, row["separate"], out)
            try:
                got = recover(kind, digest(b"public outgoing viewer"), *args)
            except InvalidTag:
                require(kind == "unchanged", f"unexpected {kind} recovery failure at {i}")
            else:
                require(got == expected, "incoming and outgoing plaintexts differ")
                success += 1
            try:
                recover(kind, bytes(32), *args)
            except InvalidTag:
                wrong_key_rejected += 1
        require(success == (0 if kind == "unchanged" else len(final)), "sender control failed")
        require(wrong_key_rejected == len(final), "accepted a wrong viewing key")
        counts[kind] = dict(
            eligible=len(final), recovered=success, wrong_ovk_rejected=wrong_key_rejected, bytes=size
        )
    return counts


def benchmark(batches, dhs, count):
    tables = {mode: book(count, mode) for mode in MODES}
    runs = {mode: [] for mode in MODES}
    outcome = {}
    order = list(MODES)
    for run in range(ROUNDS):
        for mode in order[run:] + order[:run]:
            start = perf_counter()
            observed = trial(batches[mode], dhs, tables[mode], mode)
            runs[mode].append(perf_counter() - start)
            require(mode not in outcome or outcome[mode] == observed, "unstable scan")
            outcome[mode] = observed

    stats, checked = {}, {}
    for mode, (attempts, hits) in outcome.items():
        target = truth(count, mode)
        require({i: plain for i, _, plain in hits} == target and len(hits) == len(target),
                f"{mode} recovered the wrong receipts at {count} addresses")
        require(all(j == SHARED_SLOT or fields(p)[0] == diversifier(0, j) for _, j, p in hits),
                "wrong key index")
        h, enc = batches[mode][0]
        stats[mode] = dict(
            mlkem_trials=attempts,
            recovered=len(hits),
            missed_if_only_listed=WIDTH - len(hits),
            address_keys=sum(map(len, tables[mode].values())),
            epk_kem_hint_note_bytes=len(h.epk) + len(h.ct) + len(h.hint) + len(enc),
            seconds=runs[mode],
            median_seconds=median(runs[mode]),
        )
        if count == WIDTH:
            start = perf_counter()
            checked[mode] = verify_hits(batches[mode], hits)
            require(checked[mode] == target, "full note validation failed")
            stats[mode]["commitment_checks"] = len(checked[mode])
            stats[mode]["validation_seconds"] = perf_counter() - start
    return stats, checked


def compare(directory=FIXTURES):
    rows, fingerprint = source(directory)
    result = dict(
        input_sha256=fingerprint,
        records=len(rows),
        addresses_per_wallet=WIDTH,
        distinct_receivers=len({(a, j) for _, a, j in arrangement()}),
        rounds=ROUNDS,
        environment=[platform.python_version(), cryptography.__version__,
                     platform.system(), platform.machine()],
        controls=verify(),
    )
    print("Computing Pallas agreements", file=sys.stderr)
    start = perf_counter()
    scalar = ivk(0)
    dhs = [agree(row["epk"], scalar) for row in rows]
    result["common_python_pallas_seconds"] = perf_counter() - start
    batches = {mode: incoming(rows, mode) for mode in MODES}
    result["pair_tests"] = {
        mode: recognition(batches[mode], dhs, mode) for mode, width in MODES.items() if width
    }
    result["scan"] = {}
    for count in LIST_SIZES:
        stats, checked = benchmark(batches, dhs, count)
        result["scan"][str(count)] = stats
        if count == WIDTH:
            outgoing, result["outgoing_sha256"] = outgoing_source(directory)
            full = checked["separate"]
            require(full.keys() == outgoing.keys(), "outgoing record positions differ")
            result["outgoing"] = sender(rows, outgoing, full)
            by_d = {diversifier(0, j): j for j in range(WIDTH)}
            result["record_and_address_pairs"] = [
                [i, by_d[fields(plain)[0]]] for i, plain in sorted(full.items())
            ]
        print(f"Checked address list of size {count}", file=sys.stderr)
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fixtures", type=Path, default=FIXTURES, help="directory of generated records")
    print(json.dumps(compare(parser.parse_args().fixtures), indent=2))
