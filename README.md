# Zcash NU9 note encryption experiments

How much work can a wallet skip when scanning for payments to many addresses? If the wallet uses a short hint, who else can use it?

This repository compares four ways to scan 1,024 synthetic notes. Each note goes to a different address. The test wallet owns 32 of those addresses. A second experiment measures the cost of sending multiple outputs to the same address.

The experiments address questions in [zcash/pqzcash#32](https://github.com/zcash/pqzcash/issues/32). The formats here are experimental. **All keys are public test data. Never use this code with a real wallet.**

## Run the incoming scan

From the repository root, use Node.js with ML-KEM support. The recorded run used Node 24.24.0. No npm packages or network access are needed.

```sh
node replay.cjs
```

The command checks 10 published Pallas key agreements, scans the notes and exits with an error if the four layouts disagree on the recovered records or addresses.

| Layout | What the wallet tries | ML-KEM decapsulations | Notes recovered |
| --- | --- | ---: | ---: |
| `separate` | All 32 address keys for each note | 32,768 | 32 |
| `hint8` | Keys matching a one-byte hint | 177 | 32 |
| `hint16` | Keys matching a two-byte hint | 32 | 32 |
| `shared` | One key for the entire account | 1,024 | 32 |

One trial means one ML-KEM decapsulation. Every layout still requires a classical key agreement for each record. The table measures work in one part of the scan. It cannot predict how long a phone will take to sync.

### Who can use the hint?

The sender masks a short fingerprint of the address's ML-KEM public key using a secret from classical key agreement. We gave a simulated observer the 32 public fingerprints **and** the corresponding classical agreement values for the records. Knowing a public address alone does not supply those values.

With that extra information, the observer selected exactly the same candidate pairs as the wallet. The one-byte hint left 145 false matches. The two-byte hint left none in this batch. [Larger simulations](evidence/collisions.json) produced false matches at both widths. A match cannot prove receipt or reveal the note contents on its own.

The shared-key layout has a different cost. Anyone comparing addresses that contain the same ML-KEM public key can see the reuse.

## Run the full comparison

Python checks the commitments, repeats the scan with lists of 1, 8, 32 and 128 addresses, and tests sender recovery. The final command runs both scanners and compares their results. Allow a few minutes. Python 3.12 and Node 24.24.0 were tested on Linux x86-64.

**Linux or macOS**

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest -v
python review.py --replay
```

**Windows PowerShell**

```powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m unittest -v
.\.venv\Scripts\python.exe review.py --replay
```

A successful replay reports `"matched_receipts": 32`, the four trial counts above, and sender recovery counts of 0, 32 and 32. The zero is the expected result for the control that omits the independent ML-KEM secret. [Why the sender tests matter](docs/method.md#sender-recovery).

## What else can I run?

Use the Python interpreter from the virtual environment for the commands below.

| Command | What it checks | Saved result |
| --- | --- | --- |
| `python reference.py` | 10 Orchard encryption examples and 10 Ironwood commitment examples | [Reference checks](evidence/run.json) |
| `python compare.py` | Incoming scans, observer matches, incomplete address lists, sender recovery and timings | [Python results](evidence/run.json) |
| `node replay.cjs --json` | The 32 record and address positions in the incoming scan | [Node results](evidence/node.json) |
| `python review.py` | The saved reports and dataset hashes, without running either scanner | [Summary](evidence/decision.json) |
| `python grouping.py` | One encapsulation per output versus one per distinct address in a batch | [Five batches](evidence/grouping.json) |
| `python collision_check.py` | False matches under a uniform fingerprint model | [1,024 simulated batches](evidence/collisions.json) |

In the two-output example, grouping saved 1,086 bytes when both outputs went to one address. It added two bytes when the addresses differed. The grouped format also exposed which outputs used the same slot. These numbers cover the [experimental packet](docs/method.md#multiple-outputs), excluding proofs, signatures and other transaction fields.

See [how the fixtures and checks work](docs/method.md), [the test log](evidence/tests.txt) and [the pinned sources](source-pins.json). To explore how payment frequency affects false matches, open [docs/results.html](docs/results.html) locally in a browser.

## Scope and license

The code runs offline on public fixtures. It does not connect to Zcash, construct valid transactions, restore a wallet from a seed or measure mobile performance. The experimental encryption formats have no security audit or protocol approval.

[MIT](LICENSE). The [reference arithmetic and Orchard vectors](licenses/zcash-test-vectors-MIT.txt) and [Orchard crate fixtures](licenses/orchard-MIT.txt) retain their upstream licenses.
