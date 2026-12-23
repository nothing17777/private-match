// The matching protocol from src/protocol.cpp, with both sides in one page.
// Only values in `wire` cross between the two sides. This version adds no noise.
import { add, BASE, decode, encode, hashToPoint, mul, negate, randomScalar, ZERO } from './ristretto.js';

export const CAP = 50000; // cents counted per customer
export const normalize = (email) => email.trim().toLowerCase();

function shuffle(list) {
  for (let i = list.length - 1; i > 0; i--) {
    const limit = 2 ** 32 - (2 ** 32 % (i + 1));
    let x; do x = crypto.getRandomValues(new Uint32Array(1))[0]; while (x >= limit);
    const j = x % (i + 1); [list[i], list[j]] = [list[j], list[i]];
  }
  return list;
}
function encrypt(publicKey, value) {
  const r = randomScalar();
  return { a: mul(r, BASE), b: add(mul(BigInt(value), BASE), mul(r, publicKey)) };
}
// The amount is hidden in an exponent, so search for it in about 2 * sqrt(most) steps.
function decrypt(secret, a, b, most) {
  const step = Math.ceil(Math.sqrt(most + 1)), baby = new Map();
  let point = ZERO, target = add(b, negate(mul(secret, a)));
  for (let j = 0; j < step; j++) { baby.set(encode(point), j); point = add(point, BASE); }
  const giant = negate(mul(BigInt(step), BASE));
  for (let i = 0; i <= step; i++) { const j = baby.get(encode(target)); if (j !== undefined) return i * step + j; target = add(target, giant); }
  throw new Error('total out of range');
}

export async function match(platformList, storeRows, onStep = async () => {}) {
  const emails = [...new Set(platformList.map(normalize))], totals = new Map();
  for (const { email, cents } of storeRows) totals.set(normalize(email), Math.min(CAP, (totals.get(normalize(email)) ?? 0) + Math.min(cents, CAP)));
  const session = crypto.getRandomValues(new Uint8Array(32)), wire = { session };
  const platformKey = randomScalar(), storeKey = randomScalar(), secret = randomScalar();

  // 1. The platform hides its emails with a key only it has, then shuffles.
  wire.masked = shuffle(await Promise.all(emails.map(async (e) => encode(mul(platformKey, await hashToPoint(session, e))))));
  await onStep(1, wire);
  // 2. The store hides them again with its own key and shuffles again.
  wire.publicKey = encode(mul(secret, BASE));
  wire.doubled = shuffle(wire.masked.map((m) => encode(mul(storeKey, decode(m)))));
  await onStep(2, wire);
  // 3. The store sends its own list the same way, with encrypted amounts.
  wire.items = shuffle(await Promise.all([...totals].map(async ([email, cents]) => {
    const { a, b } = encrypt(decode(wire.publicKey), cents);
    return { id: encode(mul(storeKey, await hashToPoint(session, email))), a: encode(a), b: encode(b) };
  })));
  await onStep(3, wire);
  // 4. The platform adds its key. Shared emails now carry both keys and look the same.
  const both = new Set(wire.doubled), matched = wire.items.map((item) => both.has(encode(mul(platformKey, decode(item.id)))));
  await onStep(4, wire, matched);
  // 5. It adds the matching amounts without opening them, starting from a fresh encrypted zero.
  let sum = encrypt(decode(wire.publicKey), 0);
  wire.items.forEach((item, i) => { if (matched[i]) sum = { a: add(sum.a, decode(item.a)), b: add(sum.b, decode(item.b)) }; });
  wire.total = { a: encode(sum.a), b: encode(sum.b) }; wire.count = matched.filter(Boolean).length;
  await onStep(5, wire, matched);
  // 6. The store opens only the total.
  wire.cents = decrypt(secret, decode(wire.total.a), decode(wire.total.b), totals.size * CAP);
  return { wire, matched, count: wire.count, cents: wire.cents };
}
