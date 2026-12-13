// Cross-check the incoming records with Node's crypto module.
// Variable-time Pallas arithmetic for the public fixtures only.
'use strict';

const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const { parseArgs } = require('node:util');

const label = 'NU9 decision study / public fixture only / v1 / ';
const fixtures = path.join(__dirname, 'fixtures');
const widths = { separate: 0, hint8: 1, hint16: 2, shared: 0 };
const raw = hex => Buffer.from(hex, 'hex');
const join = (...xs) => Buffer.concat(xs.map(x => typeof x === 'string' ? Buffer.from(x) : x));
const hash = (...xs) => crypto.createHash('sha256').update(join(label, ...xs)).digest();
const number = buf => BigInt('0x' + Buffer.from(buf).reverse().toString('hex'));
const bytes = n => raw(n.toString(16).padStart(64, '0')).reverse();

function u64(n) {
  const v = Buffer.alloc(8);
  v.writeBigUInt64LE(BigInt(n));
  return v;
}

const P = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001n;
const Q = 0x40000000000000000000000000000000224698fc0994a8dd8c46eb2100000001n;
const mod = n => (n % P + P) % P;

function pow(x, n) {
  let y = 1n;
  for (; n; n >>= 1n) {
    if (n & 1n) y = y * x % P;
    x = x * x % P;
  }
  return y;
}

// Tonelli-Shanks for the Pallas base field, where P - 1 = 2^32 * odd.
function sqrt(n) {
  if (n === 0n) return 0n;
  const odd = (P - 1n) >> 32n;
  let z = pow(5n, odd);
  let t = pow(n, odd);
  let r = pow(n, (odd + 1n) / 2n);
  let m = 32n;
  while (t !== 1n) {
    let i = 0n;
    let t2 = t;
    while (t2 !== 1n && i < m) {
      t2 = t2 * t2 % P;
      i++;
    }
    assert(i < m, 'invalid Pallas point');
    const b = pow(z, 1n << (m - i - 1n));
    z = b * b % P;
    t = t * z % P;
    r = r * b % P;
    m = i;
  }
  return r;
}

// Jacobian accumulator with a fixed affine addend, a = 0.
function twice([x, y, z]) {
  const s = mod(4n * x * y * y);
  const m = mod(3n * x * x);
  const xx = mod(m * m - 2n * s);
  return [xx, mod(m * (s - xx) - 8n * y ** 4n), mod(2n * y * z)];
}

function add([x, y, z], a, b) {
  if (!z) return [a, b, 1n];
  const h = mod(a * z * z - x);
  const r = mod(b * z * z * z - y);
  if (!h) return r ? [0n, 1n, 0n] : twice([x, y, z]);
  const v = mod(x * h * h);
  const xx = mod(r * r - h ** 3n - 2n * v);
  return [xx, mod(r * (v - xx) - y * h ** 3n), mod(h * z)];
}

function dh(epk, scalar) {
  const encoded = number(epk);
  const a = encoded & ((1n << 255n) - 1n);
  assert(epk.length === 32 && encoded && a < P && scalar && scalar < Q);
  let b = sqrt(mod(a * a * a + 5n));
  if ((b & 1n) !== (encoded >> 255n)) b = P - b;
  let p = [0n, 1n, 0n];
  for (const bit of scalar.toString(2)) {
    p = twice(p);
    if (bit === '1') p = add(p, a, b);
  }
  const [x, y, z] = p;
  assert(z);
  const iz = pow(z, P - 2n);
  return bytes(mod(x * iz * iz) | ((mod(y * iz * iz * iz) & 1n) << 255n));
}

function key(slot) {
  const seed = crypto.createHash('shake256', { outputLength: 64 })
    .update(join(label, 'kem', u64(0), u64(slot))).digest();
  // PKCS#8 ML-KEM-768 seed form. The public test seed is 64 bytes.
  const secret = crypto.createPrivateKey({
    key: join(raw('3054020100300b060960864801650304040204428040'), seed),
    type: 'pkcs8',
    format: 'der',
  });
  const pk = crypto.createPublicKey(secret).export({ type: 'spki', format: 'der' });
  return { slot, secret, id: hash('address', pk.subarray(-1184)) };
}

function decipher(k, header, body) {
  assert.equal(body.length, 100);
  const a = crypto.createDecipheriv('chacha20-poly1305', k, Buffer.alloc(12), {
    authTagLength: 16,
  });
  a.setAAD(header);
  a.setAuthTag(body.subarray(-16));
  const plaintext = a.update(body.subarray(0, -16));
  try {
    return join(plaintext, a.final());
  } catch {
    return null;
  }
}

function checkVectors() {
  const file = path.join(fixtures, 'orchard_note_encryption.json');
  const [, [names], ...controls] = JSON.parse(fs.readFileSync(file, 'utf8'));
  assert.equal(controls.length, 10);
  const fields = names.split(', ');
  for (const row of controls) {
    const field = name => raw(row[fields.indexOf(name)]);
    const scalar = number(field('incoming_viewing_key').subarray(32));
    assert.deepEqual(dh(field('ephemeral_key'), scalar), field('shared_secret'));
  }
  return controls.length;
}

function parseRow(line) {
  const sizes = {
    epk: 32, rho: 32, cmx: 32, ct: 1088, shared_ct: 1088,
    separate: 100, hint8: 101, hint16: 102, shared: 100,
  };
  const row = JSON.parse(line);
  assert.deepEqual(Object.keys(row).sort(), Object.keys(sizes).sort());
  for (const [name, size] of Object.entries(sizes)) {
    assert.equal(row[name].length, size * 2, name);
    row[name] = raw(row[name]);
    assert.equal(row[name].length, size, name);
  }
  return row;
}

function scan(rows, agreements, mode, keys, expectedByD) {
  const width = widths[mode];
  const hits = [];
  const seen = new Set();
  let tried = 0;
  rows.forEach((row, i) => {
    const ct = mode === 'shared' ? row.shared_ct : row.ct;
    const hint = row[mode].subarray(0, width);
    const header = join(row.rho, row.cmx, row.epk, ct, hint);
    const mask = hash('mask', agreements[i], row.epk);
    for (const { slot, secret, id } of keys) {
      if (!hint.every((x, j) => (x ^ mask[j]) === id[j])) continue;
      tried++;
      const ss = crypto.decapsulate(secret, ct);
      const k = hash('note/' + mode + '/', agreements[i], ss, header);
      const pt = decipher(k, header, row[mode].subarray(width));
      if (pt === null) continue;
      const d = pt.subarray(1, 12);
      const index = expectedByD.get(d.toString('hex'));
      assert(index !== undefined && !seen.has(index), 'unknown or duplicate diversifier');
      if (mode !== 'shared') assert.equal(slot, index);
      assert.deepEqual(pt, join(
        raw('f0'), d, u64(i + 1), hash('rseed', u64(i)), hash('memo key', u64(i)),
      ));
      hits.push([i, index]);
      seen.add(index);
    }
  });
  assert.equal(seen.size, 32, mode + ' did not recover all 32 receipts');
  return { tried, hits };
}

function replay(directory) {
  if (typeof crypto.decapsulate !== 'function') {
    throw new Error('This replay needs Node with ML-KEM support. Tested with Node 24.24.0.');
  }
  const controls = checkVectors();
  const input = fs.readFileSync(path.join(directory, 'corpus.jsonl'));
  const rows = input.toString('utf8').trim().split(/\r?\n/).map(parseRow);
  assert.equal(rows.length, 1024);
  const scalar = number(hash('public ivk', u64(0))) % Q;
  const agreements = rows.map(r => dh(r.epk, scalar));
  const keys = Array.from({ length: 32 }, (_, j) => key(j));
  const expectedByD = new Map(keys.map(({ slot }) => [
    hash('diversifier', u64(0), u64(slot)).subarray(0, 11).toString('hex'), slot,
  ]));
  const shared = [key(2n ** 64n - 1n)];
  const result = {
    node: process.version,
    openssl: process.versions.openssl,
    agreement_controls: controls,
    input_sha256: crypto.createHash('sha256').update(input).digest('hex'),
    scan: {},
  };
  for (const mode of Object.keys(widths)) {
    const candidates = mode === 'shared' ? shared : keys;
    const { tried, hits } = scan(rows, agreements, mode, candidates, expectedByD);
    result.record_and_address_pairs ??= hits;
    assert.deepEqual(hits, result.record_and_address_pairs);
    result.scan[mode] = { mlkem_trials: tried, recovered: hits.length };
  }
  return result;
}

const { values } = parseArgs({
  options: { fixtures: { type: 'string' }, json: { type: 'boolean' }, help: { type: 'boolean' } },
});
if (values.help) {
  console.log('node replay.cjs [--fixtures DIRECTORY] [--json]');
} else {
  const result = replay(values.fixtures || fixtures);
  if (values.json) {
    console.log(JSON.stringify(result, null, 2));
  } else {
    console.log('Verified %d Pallas agreements. Scanned 1024 synthetic notes.', result.agreement_controls);
    for (const [mode, stats] of Object.entries(result.scan)) {
      console.log('%s  %d ML-KEM trials, %d receipts', mode, stats.mlkem_trials, stats.recovered);
    }
    console.log('All four layouts recovered the same 32 record and address pairs.');
  }
}
