// The attack on ordinary hashing: hash every likely email and look it up.
const FIRST = 'ada alan alice amir ana ben bo carla chen cleo dana dev elif emma eric eva farah finn gabe gita hana hugo ian ines ivan jack jade jin joan kai kira lars lena leo lina luca maya mei mila nia noah nora omar otto paul petra priya quinn rafa rina rosa sam sara sofia tara theo tomas uma vera wei yara yuki zane zoe'.split(' ');
const LAST = 'abara adler ali baker bauer bose brown castro chan chavez cohen cruz das diaz dubois evans farah fischer garcia gill gomez gupta haas hall ito jain jones kaya khan kim kowal kumar lee li lopez mann mehta moreno mori nair nguyen novak okafor ortiz park patel perez popov rao reyes rossi roy ruiz sato shah silva singh smith tanaka torres tran wang weber zhang'.split(' ');
const DOMAINS = ['example.com', 'example.net', 'example.org', 'mail.example', 'post.example'];
export const GUESSES = FIRST.length * LAST.length * DOMAINS.length * 101; // no number, or 00 to 99

export function* guesses() {
  for (const first of FIRST) for (const last of LAST) for (const domain of DOMAINS) {
    yield `${first}.${last}@${domain}`;
    for (let n = 0; n < 100; n++) yield `${first}.${last}${n < 10 ? '0' : ''}${n}@${domain}`;
  }
}

const primes = []; for (let n = 2; primes.length < 64; n++) if (primes.every((p) => n % p)) primes.push(n);
const fraction = (x) => ((x - Math.floor(x)) * 2 ** 32) | 0;
const K = Int32Array.from(primes, (p) => fraction(Math.cbrt(p))), START = Int32Array.from(primes.slice(0, 8), (p) => fraction(Math.sqrt(p))), W = new Int32Array(64);
// SHA-256 of a short ASCII text (up to 55 characters). The browser's own version is too slow to call millions of times.
export function sha256(text) {
  if (text.length > 55) return '';
  W.fill(0, 0, 16);
  for (let i = 0; i < text.length; i++) W[i >> 2] |= text.charCodeAt(i) << (24 - (i & 3) * 8);
  W[text.length >> 2] |= 0x80 << (24 - (text.length & 3) * 8); W[15] = text.length * 8;
  for (let i = 16; i < 64; i++) {
    const a = W[i - 15], b = W[i - 2];
    W[i] = (W[i - 16] + W[i - 7] + (((a >>> 7) | (a << 25)) ^ ((a >>> 18) | (a << 14)) ^ (a >>> 3)) + (((b >>> 17) | (b << 15)) ^ ((b >>> 19) | (b << 13)) ^ (b >>> 10))) | 0;
  }
  let [a, b, c, d, e, f, g, h] = START;
  for (let i = 0; i < 64; i++) {
    const t = (h + (((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7))) + ((e & f) ^ (~e & g)) + K[i] + W[i]) | 0;
    const u = ((((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10))) + ((a & b) ^ (a & c) ^ (b & c))) | 0;
    h = g; g = f; f = e; e = (d + t) | 0; d = c; c = b; b = a; a = (t + u) | 0;
  }
  return [a, b, c, d, e, f, g, h].map((x, i) => ((x + START[i]) >>> 0).toString(16).padStart(8, '0')).join('');
}
