# How to read the results

The [design question in pqzcash#32](https://github.com/zcash/pqzcash/issues/32) covers known addresses, diversification, ciphertext size and the work required to find notes after a restore. This experiment isolates key selection and receipt recovery. A separate [batch experiment](#multiple-outputs) covers the per-recipient option discussed in [zcash/zips#1133](https://github.com/zcash/zips/issues/1133#issuecomment-3550450735).

## Dataset

[generate.py](../generate.py) shuffles 1,024 distinct addresses using a fixed seed. Each of 32 accounts has 32 addresses, with one note per address. Only account zero is scanned. All addresses in an account share a Pallas incoming scalar and have different diversifiers. The account and address numbers determine the test keys. Nothing depends on previous payments.

Each line of [corpus.jsonl](../fixtures/corpus.jsonl) stores the same fields for all four alternatives. The first three alternatives use the same ML-KEM encapsulation and different note key derivation labels. The account-wide alternative uses its own encapsulation. Each scanner receives one layout at a time. [outgoing.json](../fixtures/outgoing.json) is a separate sender fixture indexed by record number. The scanner never uses that index to select notes.

### Record sizes

| Field | Bytes | Use |
| --- | ---: | --- |
| `rho` | 32 | Input to the note commitment and ephemeral secret derivation |
| `cmx` | 32 | Extracted note commitment |
| `epk` | 32 | Ephemeral Pallas public key |
| `ct` or `shared_ct` | 1,088 | ML-KEM-768 ciphertext |
| Hint | 0, 1 or 2 | Optional masked prefix |
| Encrypted note | 100 | 84 bytes of plaintext and a 16-byte authentication tag |

The complete fields shown above total 1,284, 1,285 or 1,286 bytes. The report field `epk_kem_hint_note_bytes` excludes the first 64 bytes, which are present in every layout. A full ML-KEM public key occupies another 1,184 bytes in an address that carries one. No address encoding is included.

The plaintext holds a local version byte (`0xf0`), an 11-byte diversifier, an 8-byte value, a 32-byte random seed and a 32-byte memo key. The memo-key size follows the [pinned ZIP 231 draft](https://github.com/zcash/zips/blob/22db6bef93e20ac7863da424ae08a020a546978b/zips/zip-0231.md). There is no memo body. The version byte, key derivation and record format are local experiments.

[hybrid.py](../hybrid.py) combines a Pallas agreement result and an ML-KEM secret with SHA-256, binding the header and a layout label. Each note uses ChaCha20-Poly1305 with the header as associated data. The fixed nonce relies on a distinct key for each test encryption. All seeds are public, the arithmetic is variable time, and the construction has no security proof.

## First payments

The wallet computes one Pallas agreement per record. For the two hint layouts it calculates a mask from that result and the ephemeral public key. XOR with the hint recovers a short prefix of the public key fingerprint. Every ML-KEM key with that prefix gets a trial, including collisions after a successful decryption.

The observer experiment supplies the classical agreement result for each record under the tested account, along with the known public fingerprints, hints and ephemeral keys. It does not supply ML-KEM private keys, note plaintexts or expected positions to the matching function. The script compares the complete set of candidate pairs against a separate trace of the scanner. It then scores the pairs against the fixture assignments. An observed match is a candidate, not an authenticated receipt.

This models one exposure condition. It does not simulate breaking Pallas, establish anonymity for the untagged layout, or show that knowing an address today reveals the same information. Both implementations use OpenSSL for ML-KEM and ChaCha20-Poly1305. Node checks authenticated plaintext and receipt positions. Python also checks the ephemeral public key and the Ironwood V3 commitment for all recovered notes on the full 32-address run.

### Partial address lists

| Listed addresses | Separate trials | One-byte trials | Two-byte trials | Recovered with per-address keys |
| ---: | ---: | ---: | ---: | ---: |
| 1 | 1,024 | 3 | 1 | 1 of 32 |
| 8 | 8,192 | 44 | 8 | 8 of 32 |
| 32 | 32,768 | 177 | 32 | 32 of 32 |
| 128 | 131,072 | 587 | 34 | 32 of 32 |

The first two lists omit paid addresses. The last adds 96 unused keys. With a shared account key, the wallet can recover the diversifier from a note, so all four list sizes took 1,024 trials and recovered 32 receipts. The tradeoff is the repeated public key visible in those addresses. This test does not measure how a deployed wallet reconstructs its address list from a seed.

The [Python report](../evidence/run.json) records three runs in rotating order. Medians cover lookups, decapsulation, note-key derivation and authenticated decryption. They exclude key generation, table construction, input parsing, the shared Pallas pass and commitment checks. Candidate tracing runs outside the timer.

### False matches

[collision_check.py](../collision_check.py) models 1,024 batches of 32 known addresses and 992 unrelated records using uniform fingerprint values. The 32 known addresses each have one real match. Across 33,521,664 negative pairs, the one-byte check produced 130,964 false matches and the two-byte check produced 532. This is a statistical model, separate from the 1,024 encrypted notes. It gives no estimate of live payment frequency.

## Sender recovery

For 32 receipts, the [sender test](../compare.py) uses an outgoing viewing key and a synthetic value-commitment context. All three cases use a local wrapper. The control preserves the fields of the [Orchard outgoing plaintext](https://github.com/zcash/orchard/blob/02fdc586271ee0f96b2df39d79913d3a38657e68/src/note_encryption.rs).

| Contents | Encrypted size | Recovered |
| --- | ---: | ---: |
| Diversified public key and ephemeral secret | 80 B | 0 of 32 |
| Both fields plus the ML-KEM shared secret | 112 B | 32 of 32 |
| Diversified public key and final note key | 80 B | 32 of 32 |

The original pair of fields can reconstruct the classical secret. The hybrid test also requires an independently generated ML-KEM secret. That explains the control failure. It says nothing about recovery of ordinary Orchard notes. The wrapped-key variant can recheck the ephemeral public key and commitment but lacks a transmitted ephemeral secret to compare with the derived one.

A negative test combines one address's classical key with a different account's ML-KEM key. The intended recipient fails authentication even though both replacement wrappers let the sender recover the note. A sender-side recovery check alone cannot establish delivery. The test makes no recommendation about what an outgoing viewer should be allowed to learn.

## Multiple outputs

[grouping.py](../grouping.py) generates fresh test packets. Each packet begins with a one-byte output count and a one-byte slot count. Each slot carries one 1,088-byte ML-KEM ciphertext. Each output has a 196-byte body consisting of `rho`, `cmx`, `epk` and the encrypted note.

The baseline gives every output a slot in order. The grouped variant gives each distinct address one slot per packet and adds a visible one-byte slot index per output. It saves 1,088 bytes for each repeated address occurrence, then spends one byte for every output. For four outputs to addresses A, B, A, B the visible indices are 0, 1, 0, 1. Two addresses might belong to the same person.

| Outputs | Distinct addresses | Per output | Grouped | Bytes saved |
| ---: | ---: | ---: | ---: | ---: |
| 2 | 1 | 2,570 | 1,484 | 1,086 |
| 2 | 2 | 2,570 | 2,572 | −2 |
| 4 | 1 | 5,138 | 1,878 | 3,260 |
| 4 | 2 | 5,138 | 2,966 | 2,172 |
| 4 | 4 | 5,138 | 5,142 | −4 |

The decoder tries every address in that batch and checks each recovered note against the expected output. The shared slot is confined to one packet. This differs from placing the same account-wide key in multiple addresses. The index table is one example encoding. It exposes group membership as well as the slot count. Padding, transaction-level authentication, proofs, signatures, sender records and memo bodies are outside this comparison.

## Regenerating the data

Run these commands in the Python environment described in the [README](../README.md). Choose a directory that does not exist. The generator refuses to overwrite a directory.

```sh
python generate.py --output-dir generated
python review.py --replay --fixtures generated
```

ML-KEM encapsulation uses fresh randomness, so input hashes vary. Receipt positions, hint counts and packet lengths are reproducible because the test keys, placement and classical inputs are fixed. To save separate reports in a POSIX shell, run the following from the repository root.

```sh
python compare.py --fixtures generated > local-python.json
node replay.cjs --fixtures generated --json > local-node.json
python review.py local-python.json --node local-node.json --fixtures generated
```

## Reference sources

- [Orchard note encryption vectors](https://github.com/zcash/zcash-test-vectors/blob/6fe718fb64a26cfb78fd13324bcca545dec26fd9/test-vectors/json/orchard_note_encryption.json). The reference checks cover public key derivation, shared secrets, commitments, decryption and sender recovery.
- [Orchard key fixtures](https://github.com/zcash/orchard/blob/02fdc586271ee0f96b2df39d79913d3a38657e68/src/test_vectors/keys.rs). The reduced JSON keeps the fields used to reproduce the old commitment, V3 trapdoor and V3 commitment. These are component checks. The hybrid notes have no upstream expected answers.
- [Pinned upstream revisions](../source-pins.json). The arithmetic subset in [zcash_test_vectors](../zcash_test_vectors) omits upstream command-line generators and an unrelated value-commitment test. [reference.py](../reference.py) caches group hashes and uses Python's modular inverse with zero mapped to zero. The upstream MIT notices are in [licenses](../licenses).
