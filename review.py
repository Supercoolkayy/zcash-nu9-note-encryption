"""Check saved reports, or rerun both scanners and compare their results."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import subprocess

from compare import FIXTURES, LIST_SIZES, compare
from generate import SIZE, WIDTH, arrangement
from hybrid import MODES, OUTGOING
from reference import ROOT, require


def review(report, node, fixtures=FIXTURES):
    for filename, field in [("corpus.jsonl", "input_sha256"), ("outgoing.json", "outgoing_sha256")]:
        actual = sha256((fixtures / filename).read_bytes()).hexdigest()
        require(actual == report[field], f"{filename} differs from the Python run")
    require(node["input_sha256"] == report["input_sha256"], "scanners used different inputs")
    require(report["records"] == report["distinct_receivers"] == SIZE, "wrong population")
    require(report["addresses_per_wallet"] == WIDTH, "unexpected number of addresses")
    require(node["agreement_controls"] == 10, "missing Pallas checks")
    require(report["controls"] == {"Orchard_encryption_and_recovery": 10, "Ironwood_rcm_and_cmx": 10},
            "missing reference checks")
    expected = [[i, j] for i, account, j in arrangement() if account == 0]
    require(report["record_and_address_pairs"] == node["record_and_address_pairs"] == expected,
            "wrong record or address positions")

    for count in LIST_SIZES:
        scan = report["scan"][str(count)]
        require(scan.keys() == MODES.keys(), "unexpected incoming layouts")
        for mode, item in scan.items():
            paid = WIDTH if mode == "shared" else min(WIDTH, count)
            keys = 1 if mode == "shared" else count
            require(item["address_keys"] == keys, f"{mode} used the wrong number of keys")
            require(item["recovered"] == paid and item["missed_if_only_listed"] == WIDTH - paid,
                    f"{mode} coverage differs at {count} addresses")
            require(item["epk_kem_hint_note_bytes"] == 1220 + MODES[mode], "field size differs")
            if MODES[mode] == 0:
                require(item["mlkem_trials"] == SIZE * keys, "wrong unfiltered trial count")

    full = report["scan"][str(WIDTH)]
    for mode, item in full.items():
        require(item["commitment_checks"] == WIDTH, "a commitment check is missing")
        for field in ("mlkem_trials", "recovered"):
            require(item[field] == node["scan"][mode][field], f"{field} differs for {mode}")

    for mode in ("hint8", "hint16"):
        obs = report["pair_tests"][mode]
        require(obs["total_pairs"] == SIZE * WIDTH and obs["target_pairs"] == WIDTH,
                "wrong number of address and record pairs")
        require(obs["wallet_pairs_only"] == obs["observer_pairs_only"] == 0,
                "wallet and observer chose different candidates")
        require(obs["matching_pairs"] == full[mode]["mlkem_trials"], "trial count differs")
        require(obs["true_matches"] == WIDTH and obs["missed"] == 0, "missed a payment")
        require(obs["false_matches"] == obs["matching_pairs"] - WIDTH, "false matches differ")

    for kind, size in OUTGOING.items():
        item = report["outgoing"][kind]
        expected_count = 0 if kind == "unchanged" else WIDTH
        require(item["eligible"] == item["wrong_ovk_rejected"] == WIDTH, "wrong viewer accepted")
        require(item["bytes"] == size and item["recovered"] == expected_count,
                f"outgoing result differs for {kind}")

    return {
        "input_sha256": report["input_sha256"],
        "matched_receipts": len(expected),
        "trials": {mode: stats["mlkem_trials"] for mode, stats in full.items()},
        "false_matches": {k: v["false_matches"] for k, v in report["pair_tests"].items()},
        "sender_recovered": {k: v["recovered"] for k, v in report["outgoing"].items()},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, nargs="?", help="Python report from compare.py")
    parser.add_argument("--node", type=Path, help="Node report from replay.cjs --json")
    parser.add_argument("--fixtures", type=Path, default=FIXTURES, help="dataset directory")
    parser.add_argument("--replay", action="store_true", help="run both scanners from scratch")
    args = parser.parse_args()
    if args.replay:
        if args.report or args.node:
            parser.error("--replay generates both reports in memory. Omit the report paths.")
        node = json.loads(subprocess.check_output(
            ["node", str(ROOT / "replay.cjs"), "--json", "--fixtures", str(args.fixtures)]
        ))
        report = compare(args.fixtures)
    else:
        py_path = args.report or ROOT / "evidence/run.json"
        node_path = args.node or ROOT / "evidence/node.json"
        report = json.loads(py_path.read_text(encoding="utf-8-sig"))
        node = json.loads(node_path.read_text(encoding="utf-8-sig"))
    print(json.dumps(review(report, node, args.fixtures), indent=2))


if __name__ == "__main__":
    main()
