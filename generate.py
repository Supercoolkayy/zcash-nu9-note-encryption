"""Generate new test ciphertexts without modifying the checked-in fixtures."""
import argparse
from concurrent.futures import ProcessPoolExecutor
from hashlib import sha256
import json
from pathlib import Path
import random

from hybrid import (
    MODES, OUTGOING, Header, ivk, masked_locator, pqkey, public_id, seal,
    test_note, wrap,
)
from reference import agree, digest, esk_of, require, u64

SHARED_SLOT = 2**64 - 1
SIZE = 1024
WIDTH = 32


def arrangement():
    """Each (account, address) receives one note in a reproducible order."""
    order = list(range(SIZE))
    random.Random(320231).shuffle(order)
    return [(i, slot // WIDTH, slot % WIDTH) for i, slot in enumerate(order)]


def encapsulate(key):
    secret, ciphertext = key.public_key().encapsulate()
    require(secret == key.decapsulate(ciphertext), "ML-KEM round trip failed")
    return secret, ciphertext


def example(job):
    i, account, index = job
    rho, cmx, epk, pk, dh, plain = test_note(i, account, index)
    require(agree(epk, ivk(account)) == dh, "Pallas shared secrets differ")
    key = pqkey(account, index)
    fingerprint = public_id(key)
    secret, ct = encapsulate(key)
    account_secret, account_ct = encapsulate(pqkey(account, SHARED_SLOT))
    row = dict(rho=rho, cmx=cmx, epk=epk, ct=ct, shared_ct=account_ct)
    for mode, width in MODES.items():
        hint = masked_locator(dh, epk, fingerprint, width)
        shared = mode == "shared"
        header = Header(rho, cmx, epk, account_ct if shared else ct, hint)
        row[mode] = hint + seal(mode, header, dh, account_secret if shared else secret, plain)

    # Only the sender tests use these records. Keep the scan input uniform.
    outgoing = {}
    if account == 0:
        header = Header(rho, cmx, epk, ct, b"")
        cv = digest(b"cv context", u64(i))
        ovk = digest(b"public outgoing viewer")
        esk = bytes(esk_of(plain[20:52], rho))
        for kind in OUTGOING:
            outgoing[kind] = wrap(kind, ovk, cv, header, pk, esk, dh, secret).hex()
    return {name: value.hex() for name, value in row.items()}, outgoing


def write_dataset(destination, records):
    lines, senders = [], {}
    for i, (row, outgoing) in enumerate(records):
        lines.append(json.dumps(row, separators=(",", ":")))
        if outgoing:
            senders[str(i)] = outgoing
    require(len(lines) == SIZE and len(senders) == WIDTH, "incomplete dataset")

    files = {
        "corpus.jsonl": ("\n".join(lines) + "\n").encode("ascii"),
        "outgoing.json": (json.dumps(senders, indent=2) + "\n").encode("ascii"),
    }
    for name, content in files.items():
        with (destination / name).open("xb") as stream:
            stream.write(content)
    return {name: sha256(content).hexdigest() for name, content in files.items()}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output-dir", type=Path, default=Path("generated"),
                        help="new directory, defaults to generated/")
    parser.add_argument("--workers", type=int, default=4, help="worker processes (default 4)")
    args = parser.parse_args()
    if args.workers < 1:
        parser.error("--workers must be positive")
    try:
        args.output_dir.mkdir(parents=True, exist_ok=False)
    except FileExistsError:
        parser.error(f"{args.output_dir} exists. Choose a new --output-dir.")
    with ProcessPoolExecutor(max_workers=args.workers) as pool:
        hashes = write_dataset(args.output_dir, pool.map(example, arrangement(), chunksize=8))
    print(json.dumps(hashes, indent=2))


if __name__ == "__main__":
    main()
