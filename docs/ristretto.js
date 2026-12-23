// The ristretto255 group (RFC 9496) in plain BigInt, for the demo page only.
// It is not constant time, so secret keys could leak through timing. The C++ version uses libsodium.
const P = 2n ** 255n - 19n;
export const L = 2n ** 252n + 27742317777372353535851937790883648493n;
const mod = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r; };
function pow(b, e) { let r = 1n; for (b = mod(b); e; e >>= 1n) { if (e & 1n) r = (r * b) % P; b = (b * b) % P; } return r; }
const D = mod(-121665n * pow(121666n, P - 2n)), I = pow(2n, (P - 1n) / 4n);
const INVSQRT_A_MINUS_D = 54469307008909316920995813868745141605393597292927456921205312896311721017578n;
const SQRT_AD_MINUS_ONE = 25063068953384623474111414158702152701244531502492656460079210482610430750235n;
const negative = (x) => (x & 1n) === 1n, abs = (x) => (negative(x) ? P - x : x);

// Square root of u/v, and whether it exists.
function sqrtRatio(u, v) {
  const v3 = mod(v * v * v), v7 = mod(v3 * v3 * v);
  let r = mod(u * v3 * pow(u * v7, (P - 5n) / 8n));
  const check = mod(v * r * r), minus = mod(-u);
  if (check === minus || check === mod(minus * I)) r = mod(r * I);
  return [check === mod(u) || check === minus, abs(r)];
}

// Points are [X, Y, Z, T] on the twisted Edwards curve.
export const ZERO = [0n, 1n, 1n, 0n];
export function add([x1, y1, z1, t1], [x2, y2, z2, t2]) {
  const a = (y1 - x1) * (y2 - x2) % P, b = (y1 + x1) * (y2 + x2) % P, c = 2n * D * t1 % P * t2 % P, d = 2n * z1 * z2 % P;
  const e = b - a, f = d - c, g = d + c, h = b + a;
  return [mod(e * f), mod(g * h), mod(f * g), mod(e * h)];
}
export const negate = ([x, y, z, t]) => [mod(-x), y, z, mod(-t)];
export function mul(k, point) {
  let out = ZERO;
  for (k = mod(k, L); k; k >>= 1n) { if (k & 1n) out = add(out, point); point = add(point, point); }
  return out;
}

export const toNumber = (bytes) => bytes.reduceRight((n, b) => (n << 8n) | BigInt(b), 0n);
export const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
export const fromHex = (text) => Uint8Array.from(text.match(/../g), (h) => parseInt(h, 16));

// Every point has exactly one 32-byte encoding, so equal points have equal text.
export function encode([x0, y0, z0, t0]) {
  const u1 = mod((z0 + y0) * (z0 - y0)), u2 = mod(x0 * y0), [, root] = sqrtRatio(1n, mod(u1 * u2 * u2));
  const den1 = mod(root * u1), den2 = mod(root * u2), zInv = mod(den1 * den2 * t0), rotate = negative(mod(t0 * zInv));
  const x = rotate ? mod(y0 * I) : x0, den = rotate ? mod(den1 * INVSQRT_A_MINUS_D) : den2;
  let y = rotate ? mod(x0 * I) : y0;
  if (negative(mod(x * zInv))) y = mod(-y);
  const s = abs(mod(den * (z0 - y)));
  return s.toString(16).padStart(64, '0').match(/../g).reverse().join('');
}
export function decode(text) {
  const s = toNumber(fromHex(text)), ss = mod(s * s), u1 = mod(1n - ss), u2 = mod(1n + ss), u2s = mod(u2 * u2), v = mod(-D * u1 * u1 - u2s);
  const [ok, root] = sqrtRatio(1n, mod(v * u2s)), denX = mod(root * u2), denY = mod(root * denX * v);
  const x = abs(mod(2n * s * denX)), y = mod(u1 * denY), t = mod(x * y);
  if (text.length !== 64 || s >= P || negative(s) || !ok || negative(t) || y === 0n) throw new Error('invalid group element');
  return [x, y, 1n, t];
}

// Elligator: turns 32 random bytes into a point whose secret number nobody knows.
function map(bytes) {
  const t = mod(toNumber(bytes) & (2n ** 255n - 1n)), r = mod(I * t * t), u = mod((r + 1n) * (1n - D * D)), v = mod((-1n - r * D) * (r + D));
  let [square, s] = sqrtRatio(u, v);
  if (!square) s = mod(-abs(mod(s * t)));
  const n = mod((square ? -1n : r) * (r - 1n) * (D - 1n) * (D - 1n) - v), w0 = mod(2n * s * v), w1 = mod(n * SQRT_AD_MINUS_ONE), w2 = mod(1n - s * s), w3 = mod(1n + s * s);
  return [mod(w0 * w3), mod(w2 * w1), mod(w1 * w3), mod(w0 * w2)];
}
export async function hashToPoint(session, id) {
  const text = new TextEncoder(), domain = text.encode('private-match/v1/id\0'), name = text.encode(id);
  const input = new Uint8Array(domain.length + session.length + name.length);
  input.set(domain); input.set(session, domain.length); input.set(name, domain.length + session.length);
  const wide = new Uint8Array(await crypto.subtle.digest('SHA-512', input));
  return add(map(wide.slice(0, 32)), map(wide.slice(32)));
}
export const randomScalar = () => mod(toNumber(crypto.getRandomValues(new Uint8Array(64))), L - 1n) + 1n;
export const BASE = decode('e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76');
