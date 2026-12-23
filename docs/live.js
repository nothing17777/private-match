import { match, normalize } from './protocol.js';
import { encode, hashToPoint } from './ristretto.js';
import { guesses, GUESSES, sha256 } from './guess.js';

const $ = (id) => document.getElementById(id), LIMIT = 10;
const wait = (ms) => new Promise((done) => setTimeout(done, matchMedia('(prefers-reduced-motion: reduce)').matches ? 0 : ms));
const dollars = (cents) => `$${(cents / 100).toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
const START = {
  platform: ['yuki.kumar54@example.com', 'sofia.bauer14@example.net', 'ivan.torres90@mail.example', 'sam.evans46@post.example', 'rina.torres79@example.net', 'lena.popov81@example.com'],
  store: [['nora.bauer28@post.example', '42.09'], ['yuki.kumar54@example.com', '99.30'], ['sam.evans46@post.example', '51.17'], ['lina.ortiz27@example.net', '61.82'], ['sofia.bauer14@example.net', '66.91']],
};
let hashing = false, last = null, busy = false;

function person(side, email = '', amount = '') {
  const row = document.createElement('div'); row.className = side === 'store' ? 'person sale' : 'person';
  const input = document.createElement('input'); Object.assign(input, { value: email, placeholder: 'name@example.com', maxLength: 54, spellcheck: false, autocomplete: 'off', inputMode: 'email' }); input.setAttribute('aria-label', 'Email');
  row.append(input);
  if (side === 'store') { const spent = document.createElement('input'); Object.assign(spent, { value: amount, placeholder: '0.00', inputMode: 'decimal', maxLength: 7, autocomplete: 'off' }); spent.setAttribute('aria-label', 'Dollars spent'); row.append(spent); }
  const remove = document.createElement('button'); remove.textContent = '×'; remove.setAttribute('aria-label', 'Remove');
  remove.addEventListener('click', () => { if (busy) return; row.remove(); changed(); });
  row.append(remove); row.addEventListener('input', changed); $(side).append(row);
  return input;
}
function changed() {
  last = null; $('attack').disabled = true;
  for (const id of ['n-count', 'n-total', 'n-read', 'n-tries']) $(id).textContent = '–';
  $('read-box').className = ''; document.querySelectorAll('.hit').forEach((n) => n.classList.remove('hit'));
  list('to-store', [['Nothing yet', '', 'empty']]); list('to-platform', [['Nothing yet', '', 'empty']]);
  for (const side of ['platform', 'store']) $(`add-${side}`).disabled = $(side).children.length >= LIMIT;
  $('status').textContent = 'Edit either list if you like, then match them.';
  $('explain').textContent = hashing ? 'Many companies swap hashed emails. A hash looks like nonsense, but the same email always gives the same hash.' : 'Both sides scramble every email with their own secret key. The scrambled values can be compared but not read.';
  $('run').textContent = hashing ? 'Send the hashed emails' : 'Match the lists';
}
function list(id, rows) {
  $(id).replaceChildren(...rows.map(([left, right, kind]) => { const li = document.createElement('li'), a = document.createElement('span'), b = document.createElement('span'); li.className = kind ?? ''; a.textContent = left; b.textContent = right; li.append(a, b); return li; }));
}
function read() {
  let ok = true;
  const email = (input) => { const e = normalize(input.value), good = /^[^\s@]+@[^\s@]+$/.test(e) && /^[\x21-\x7e]+$/.test(e); input.classList.toggle('bad', !good); ok &&= good; return e; };
  const platform = [...$('platform').children].map((r) => email(r.children[0]));
  const store = [...$('store').children].map((r) => { const spent = Number(r.children[1].value), good = r.children[1].value.trim() !== '' && spent >= 0 && spent <= 500; r.children[1].classList.toggle('bad', !good); ok &&= good; return { email: email(r.children[0]), cents: Math.round(spent * 100) }; });
  if (!ok) $('status').textContent = 'Fix the boxes in red. Amounts go up to $500.';
  else if (!platform.length || !store.length) { $('status').textContent = 'Each list needs at least one person.'; ok = false; }
  return ok ? { platform: [...new Set(platform)], store } : null;
}
function working(on) { busy = on; for (const id of ['run', 'attack', 'use-hash', 'use-protocol', 'add-platform', 'add-store']) $(id).disabled = on; document.querySelectorAll('.list input, .list button').forEach((n) => { n.disabled = on; }); if (!on) { $('attack').disabled = !last; for (const side of ['platform', 'store']) $(`add-${side}`).disabled = $(side).children.length >= LIMIT; } }

const short = (value) => `${value.slice(0, 22)}…`;
async function run() {
  const lists = read(); if (!lists) return;
  document.activeElement?.blur(); changed(); working(true);
  try {
    if (hashing) {
      const sent = lists.platform.map(sha256).sort();
      const mine = new Map(); for (const s of lists.store) mine.set(sha256(s.email), (mine.get(sha256(s.email)) ?? 0) + s.cents);
      const shared = sent.filter((h) => mine.has(h));
      list('to-store', sent.map((h) => [short(h), mine.has(h) ? 'known customer' : 'someone else', mine.has(h) ? 'match' : '']));
      list('to-platform', [['Only the final answer', '', 'empty']]);
      $('n-count').textContent = shared.length; $('n-total').textContent = dollars(shared.reduce((s, h) => s + mine.get(h), 0));
      last = { hashing, values: sent };
      $('status').textContent = 'It works, but the store can already see exactly which customers matched. Now steal the rest.';
    } else {
      const say = ['', 'The platform scrambles its emails with a secret key and shuffles them.', 'The store scrambles them again with its own key and sends them back.', 'The store sends its own list scrambled, with every amount encrypted.', 'The platform adds its key. Shared people now look the same on both lists.', 'The platform adds up the matching amounts without opening them.'];
      const out = await match(lists.platform, lists.store, async (step, wire, matched) => {
        $('status').textContent = say[step];
        if (step >= 1) list('to-store', [...wire.masked.map((m) => [short(m), '']), ...(step >= 5 ? [[short(wire.total.a), 'encrypted total', 'match']] : [])]);
        if (step >= 3) list('to-platform', wire.items.map((it, i) => [short(it.id), step >= 4 && matched[i] ? 'match, $ hidden' : '$ hidden', step >= 4 && matched[i] ? 'match' : '']));
        else if (step === 2) list('to-platform', wire.doubled.map((d) => [short(d), 'own list back']));
        await wait(1100);
      });
      $('n-count').textContent = out.count; $('n-total').textContent = dollars(out.cents);
      last = { hashing, values: out.wire.masked, session: out.wire.session, emails: lists.platform };
      $('status').textContent = out.count === 1 ? 'One person matched, so the total is exactly what they spent. The C++ version can add noise to hide that.' : `${out.count} shared ${out.count === 1 ? 'customer' : 'customers'} spent ${dollars(out.cents)}. Neither side saw who they are. Now try to steal the emails.`;
    }
  } catch (error) { console.error(error); $('status').textContent = 'Something went wrong. Please try again.'; }
  working(false);
}

async function attack() {
  if (!last || busy) return;
  working(true);
  const { values } = last, total = values.length, found = new Map();
  const show = (tries) => { $('n-tries').textContent = tries.toLocaleString('en-US'); $('n-read').textContent = `${found.size} of ${total}`; $('read-box').className = found.size ? 'leak' : 'safe'; };
  const start = performance.now(); let tries = 0;
  if (last.hashing) {
    const wanted = new Set(values); $('status').textContent = 'Hashing every likely name and looking for the same result…';
    let turn = performance.now();
    for (const g of guesses()) {
      tries += 1; const h = sha256(g);
      if (wanted.has(h)) { found.set(h, g); list('to-store', values.map((v) => (found.has(v) ? [found.get(v), 'stolen', 'read'] : [short(v), '']))); }
      if (tries % 2000 === 0 && performance.now() - turn > 24) { show(tries); await new Promise(requestAnimationFrame); turn = performance.now(); }
      if (found.size === total) break;
    }
    show(tries);
    const time = ((performance.now() - start) / 1000).toFixed(1);
    $('status').textContent = found.size === total ? `Every email was stolen in ${time} seconds. Hashing did not hide them.` : `${found.size} of ${total} emails stolen in ${time} seconds. Names outside my ${(GUESSES / 1e6).toFixed(0)} million guesses survived this time.`;
    $('explain').textContent = 'The attack hashes likely emails, like yuki.kumar54, until one gives the same result. This tab does it with one processor core.';
  } else {
    // The attacker gets the real list as guesses, which is better than any real attacker could do.
    const wanted = new Set(values); $('status').textContent = 'Giving the attacker every real email as a guess…';
    for (const email of last.emails) { tries += 1; const h = encode(await hashToPoint(last.session, email)); if (wanted.has(h)) found.set(h, email); show(tries); await wait(180); }
    $('status').textContent = found.size ? 'An email was read. That should never happen.' : 'Nothing was stolen, even though the attacker was handed the real emails as guesses.';
    $('explain').textContent = 'A guess can only be checked with the platform’s secret key, which never leaves its side. Switch to plain hashing and try the same attack.';
  }
  working(false);
}

function choose(plain) { hashing = plain; $('use-hash').setAttribute('aria-pressed', String(plain)); $('use-protocol').setAttribute('aria-pressed', String(!plain)); changed(); }
$('use-hash').addEventListener('click', () => choose(true)); $('use-protocol').addEventListener('click', () => choose(false));
$('run').addEventListener('click', run); $('attack').addEventListener('click', attack);
for (const side of ['platform', 'store']) $(`add-${side}`).addEventListener('click', () => { const input = person(side); changed(); input.focus(); });
START.platform.forEach((e) => person('platform', e)); START.store.forEach(([e, a]) => person('store', e, a));
changed();
