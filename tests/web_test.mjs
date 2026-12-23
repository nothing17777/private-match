// Checks the browser version of the protocol. Run with: node --test tests/web_test.mjs
import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { add, BASE, decode, encode, fromHex, hashToPoint, mul, toNumber } from '../docs/ristretto.js';
import { match } from '../docs/protocol.js';
import { guesses, GUESSES, sha256 } from '../docs/guess.js';

test('group operations give the same bytes as libsodium', async () => {
  const v = JSON.parse(readFileSync(new URL('web_vectors.json', import.meta.url), 'utf8'));
  assert.equal(v.rows.length, 40);
  for (const [i, r] of v.rows.entries()) {
    const h = await hashToPoint(fromHex(v.session), r.id), m = mul(toNumber(fromHex(r.k)), h);
    assert.equal(encode(h), r.hash); assert.equal(encode(m), r.mul); assert.equal(encode(add(h, m)), r.sum);
    assert.equal(encode(mul(BigInt(i * 997), BASE)), r.base);
    assert.equal(encode(decode(r.mul)), r.mul);
  }
  assert.throws(() => decode('ff'.repeat(32))); assert.throws(() => decode('01' + '00'.repeat(31)));
});

test('count and total are right on random lists, and nothing repeats between runs', async () => {
  const seen = new Set();
  for (let run = 0; run < 12; run++) {
    const platform = [], store = []; let count = 0, cents = 0;
    for (let i = 0; i < 9; i++) {
      const side = Math.floor(Math.random() * 3), email = `p${i}@example.com`, spent = Math.floor(Math.random() * 60000);
      if (side !== 1) platform.push(` ${email.toUpperCase()}`);
      if (side !== 0) store.push({ email, cents: spent });
      if (side === 2) { count += 1; cents += Math.min(spent, 50000); }
    }
    const out = await match(platform, store);
    assert.equal(out.count, count); assert.equal(out.cents, cents);
    const sent = [...out.wire.masked, ...out.wire.doubled, ...out.wire.items.flatMap((x) => [x.id, x.a, x.b])];
    for (const value of sent) { assert.ok(!seen.has(value)); seen.add(value); }
  }
});

test('the guessing attack reads hashed emails', () => {
  for (const s of ['', 'abc', 'yuki.kumar54@example.com', 'x'.repeat(55)]) assert.equal(sha256(s), createHash('sha256').update(s).digest('hex'));
  let n = 0, found = false; const target = sha256('yuki.kumar54@example.com');
  for (const g of guesses()) { n += 1; if (n % 50 === 0 || g === 'yuki.kumar54@example.com') found ||= sha256(g) === target; }
  assert.equal(n, GUESSES); assert.ok(found);
});
