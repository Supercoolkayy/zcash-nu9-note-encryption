"""Check the public fixtures, the scanner and the deliberate failure cases."""
from dataclasses import replace
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from cryptography.exceptions import InvalidTag

from collision_check import simulate
from compare import (
    INCOMING_FIELDS, book, incoming, outgoing_source, recognition, sender,
    source, trial, truth, verify_hits,
)
from generate import arrangement
from grouping import check, examples, measure, pack, unpack
from hybrid import (
    MODES, ivk, key_for, masked_locator, open_for, open_with_key, pqkey, public_id,
    recover, seal, test_note as make_note, validate_note, wrap,
)
from reference import ROOT, agree, digest, esk_of, u64, verify
from review import review


def change(data):
    return bytes([data[0] ^ 1]) + data[1:]


def saved(name):
    return json.loads((ROOT / "evidence" / name).read_text(encoding="utf-8"))


class Receipts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows, _ = source()
        cls.outgoing, _ = outgoing_source()
        cls.cases = [(i, j) for i, account, j in arrangement() if account == 0]
        cls.i, cls.j = cls.cases[0]
        cls.h, cls.enc = incoming(cls.rows, "separate")[cls.i]
        cls.dh = agree(cls.h.epk, ivk(0))
        cls.key = pqkey(0, cls.j)
        cls.ss = cls.key.decapsulate(cls.h.ct)
        cls.plain = truth(32, "separate")[cls.i]
        cls.cv = digest(b"cv context", u64(cls.i))
        cls.ovk = digest(b"public outgoing viewer")

    def test_published_vectors(self):
        self.assertEqual(list(verify().values()), [10, 10])

    def test_first_contacts(self):
        self.assertEqual(len({(a, j) for _, a, j in arrangement()}), 1024)
        self.assertEqual(len(self.cases), 32)
        self.assertEqual(len({r["ct"] for r in self.rows}), 1024)
        self.assertEqual(len({r["cmx"] for r in self.rows}), 1024)
        self.assertEqual(len({public_id(pqkey(0, j)) for _, j in self.cases}), 32)

    def test_uniform_input_fields(self):
        self.assertTrue(all(row.keys() == INCOMING_FIELDS for row in self.rows))
        self.assertEqual(set(self.outgoing), {i for i, _ in self.cases})
        self.assertTrue(INCOMING_FIELDS.isdisjoint(self.outgoing[self.i]))

    def test_ciphertext_sizes_and_authentication(self):
        self.assertEqual(open_for("separate", self.h, self.enc, self.dh, self.key), self.plain)
        self.assertEqual(len(self.h.ct), 1088)
        self.assertEqual(len(self.enc), 100)
        self.assertEqual(len(self.key.public_key().public_bytes_raw()), 1184)

    def test_memo_key_is_in_note(self):
        plain = open_for("separate", self.h, self.enc, self.dh, self.key)
        self.assertEqual(plain[-32:], digest(b"memo key", u64(self.i)))
        with self.assertRaises(ValueError):
            open_for("separate", replace(self.h, ct=b""), self.enc, self.dh, self.key)

    def test_header_and_note_corruption(self):
        for field in ["epk", "rho", "ct", "cmx"]:
            with self.subTest(field=field), self.assertRaises(InvalidTag):
                h = replace(self.h, **{field: change(getattr(self.h, field))})
                open_for("separate", h, self.enc, self.dh, self.key)
        with self.assertRaises(InvalidTag):
            open_for("separate", self.h, change(self.enc), self.dh, self.key)
        with self.assertRaises(ValueError):
            open_for("separate", self.h, self.enc[:-1], self.dh, self.key)

    def test_wrong_component_is_rejected(self):
        for dh, ss in [(bytes(32), self.ss), (self.dh, bytes(32))]:
            with self.assertRaises(InvalidTag):
                open_with_key(self.h, self.enc, key_for("separate", self.h, dh, ss))
        with self.assertRaises(InvalidTag):
            open_for("separate", self.h, self.enc, self.dh, pqkey(1, self.j))

    def test_tampered_hint(self):
        h, enc = incoming(self.rows, "hint16")[self.i]
        with self.assertRaises(InvalidTag):
            open_for("hint16", replace(h, hint=change(h.hint)), enc, self.dh, self.key)
        with self.assertRaises(ValueError):
            open_for("hint16", replace(h, hint=h.hint[:-1]), enc, self.dh, self.key)

    def test_colliding_hints_keep_all_receipts(self):
        table = book(32, "hint8")
        self.assertLess(len(table), 32)
        batch = incoming([self.rows[i] for i, _ in self.cases], "hint8")
        dhs = [agree(h.epk, ivk(0)) for h, _ in batch]
        attempts, hits = trial(batch, dhs, table, "hint8")
        self.assertGreater(attempts, 32)
        self.assertEqual([j for _, j, _ in hits], [j for _, j in self.cases])

    def test_observer_and_scanner_predicate(self):
        identifiers = [public_id(pqkey(0, j)) for j in range(32)]
        for mode in ["hint8", "hint16"]:
            width = MODES[mode]
            batch = incoming([self.rows[i] for i, _ in self.cases], mode)
            for h, _ in batch:
                dh = agree(h.epk, ivk(0))
                decoded = masked_locator(dh, h.epk, h.hint, width)
                for pid in identifiers:
                    self.assertEqual(pid[:width] == decoded,
                                     masked_locator(dh, h.epk, pid, width) == h.hint)

    def test_measured_shortlists(self):
        dhs = [agree(r["epk"], ivk(0)) for r in self.rows]
        for mode, expected in [("hint8", 177), ("hint16", 32)]:
            result = recognition(incoming(self.rows, mode), dhs, mode)
            self.assertEqual(result["matching_pairs"], expected)
            self.assertEqual(result["false_matches"], expected - 32)
            self.assertEqual(result, saved("run.json")["pair_tests"][mode])

    def test_roster_gap_and_retry(self):
        index = next(i for i, j in self.cases if j == 31)
        batch = incoming([self.rows[index]], "separate")
        dhs = [agree(batch[0][0].epk, ivk(0))]
        self.assertEqual(trial(batch, dhs, book(8, "separate"), "separate")[1], [])
        hits = trial(batch, dhs, book(32, "separate"), "separate")[1]
        self.assertEqual(verify_hits(batch, hits)[0], truth(32, "separate")[index])

    def test_recovery_layouts_and_wrong_viewer(self):
        results = sender(self.rows, self.outgoing, truth(32, "separate"))
        self.assertEqual(results, saved("run.json")["outgoing"])
        for kind, item in results.items():
            self.assertEqual(item["wrong_ovk_rejected"], 32)
            self.assertEqual(item["recovered"], 0 if kind == "unchanged" else 32)
            with self.assertRaises(InvalidTag):
                out = change(self.outgoing[self.i][kind])
                recover(kind, self.ovk, self.cv, self.h, self.enc, out)

    def test_esk_and_commitment_checked(self):
        pk = make_note(self.i, 0, self.j)[3]
        with self.assertRaisesRegex(ValueError, "esk mismatch"):
            validate_note(self.h, self.plain, pk, bytes(32))
        with self.assertRaisesRegex(ValueError, "commitment mismatch"):
            validate_note(replace(self.h, cmx=change(self.h.cmx)), self.plain, pk)
        with self.assertRaisesRegex(ValueError, "ephemeral mismatch"):
            validate_note(replace(self.h, epk=change(self.h.epk)), self.plain, pk)

    def test_sender_recovery_can_succeed_for_mismatched_recipient_keys(self):
        # Use the intended Pallas key with a different account's ML-KEM key.
        rho, cmx, epk, pk, dh, plain = make_note(2048, 0, self.j)
        ss, ct = pqkey(1, self.j).public_key().encapsulate()
        h = replace(self.h, rho=rho, cmx=cmx, epk=epk, ct=ct)
        enc = seal("separate", h, dh, ss, plain)
        with self.assertRaises(InvalidTag):
            open_for("separate", h, enc, dh, self.key)
        for kind in ["extended", "wrapped"]:
            esk = bytes(esk_of(plain[20:52], rho))
            out = wrap(kind, self.ovk, self.cv, h, pk, esk, dh, ss)
            self.assertEqual(recover(kind, self.ovk, self.cv, h, enc, out), plain)


class Grouping(unittest.TestCase):
    def test_all_five_batches(self):
        results = measure()
        self.assertEqual(results, saved("grouping.json"))
        self.assertEqual(results["two_to_one"]["net_bytes_saved"], 1086)
        self.assertEqual(results["two_to_two"]["net_bytes_saved"], -2)

    def test_packet_lengths_and_slot_mapping(self):
        notes = examples([0, 1], 4000)
        packet = pack(notes, grouped=True)
        for bad in (packet[:1], packet[:-1], packet + b"0", packet[:2] + b"XX" + packet[4:]):
            with self.assertRaises(ValueError):
                unpack(bad, True)
        switched = packet[:2] + packet[2:4][::-1] + packet[4:]
        with self.assertRaisesRegex(ValueError, "wrong receipt"):
            check(notes, switched, True)


class Reports(unittest.TestCase):
    def test_collision_model(self):
        self.assertEqual(simulate(), saved("collisions.json"))

    def test_saved_cross_language_comparison(self):
        self.assertEqual(review(saved("run.json"), saved("node.json")), saved("decision.json"))

    def test_reject_different_records_even_when_counts_match(self):
        node = saved("node.json")
        node["record_and_address_pairs"][0][0] += 1
        with self.assertRaisesRegex(ValueError, "positions"):
            review(saved("run.json"), node)

    def test_reject_inconsistent_measurements(self):
        report = saved("run.json")
        report["pair_tests"]["hint8"]["false_matches"] -= 1
        with self.assertRaisesRegex(ValueError, "false matches"):
            review(report, saved("node.json"))

    def test_reject_mixed_datasets(self):
        node = saved("node.json")
        node["input_sha256"] = "0" * 64
        with self.assertRaisesRegex(ValueError, "different inputs"):
            review(saved("run.json"), node)

    def test_generator_preserves_existing_directory(self):
        with TemporaryDirectory() as temp:
            target = Path(temp) / "corpus.jsonl"
            target.write_bytes(b"unchanged")
            result = subprocess.run(
                [sys.executable, "-B", str(ROOT / "generate.py"), "--output-dir", temp],
                text=True, capture_output=True,
            )
            self.assertEqual(result.returncode, 2)
            self.assertIn("exists", result.stderr)
            self.assertEqual(target.read_bytes(), b"unchanged")


if __name__ == "__main__":
    unittest.main()
