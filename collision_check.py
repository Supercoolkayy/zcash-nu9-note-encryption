"""Count accidental matches in repeatable batches of uniform fingerprints."""
from collections import Counter
from hashlib import sha256
import json
from statistics import median

from reference import LAB, u64

ROUNDS = 1024
KNOWN = 32
FOREIGN = 992


def simulate():
    # The first 32 words identify known addresses with one true match each.
    # For all other records, model the unmasked result as a uniform word.
    runs = {8: [], 16: []}
    for batch in range(ROUNDS):
        prefix = LAB + b"collision control" + u64(batch)
        values = [
            int.from_bytes(sha256(prefix + u64(j)).digest()[:2], "big")
            for j in range(KNOWN + FOREIGN)
        ]
        for bits in runs:
            words = [v >> (16 - bits) for v in values]
            targets = Counter(words[:KNOWN])
            false_matches = sum(targets[word] for word in words) - KNOWN
            runs[bits].append(false_matches)

    results = {}
    true = ROUNDS * KNOWN
    negative = ROUNDS * (KNOWN + FOREIGN - 1) * KNOWN
    for bits, counts in runs.items():
        false = sum(counts)
        results[str(bits)] = dict(
            true_pairs=true,
            negative_pairs=negative,
            false_matches=false,
            ideal_expected_false=negative / (2**bits),
            batches_with_zero_false=counts.count(0),
            batches=ROUNDS,
            median_false=median(counts),
            false_rate=false / negative,
            sample_precision=true / (true + false),
            ideal_precision_if_one_true_in_1000000=1 / (1 + 999999 / 2**bits),
        )
    return results


if __name__ == "__main__":
    print(json.dumps(simulate(), indent=2))
