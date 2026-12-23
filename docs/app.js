'use strict';
const T = window.TRANSCRIPT;
const money = c => '$' + (c / 100).toFixed(2);
const code = v => '<code>' + v + '</code>';
const block = (title, rows) => '<h4>' + title + '</h4><ul>' + rows.join('') + '</ul>';
const li = (left, right = '', hit = false) =>
  '<li' + (hit ? ' class="hit"' : '') + '><span>' + left + '</span><span>' + right + '</span></li>';

const ownP = () => block('Its own list', T.platform.map(r => li(r.email)));
const ownS = () => block('Its own purchases', T.store.map(r => li(r.email, money(r.cents))));
const matchRows = () => T.items.map((it, i) => li('row ' + (i + 1) + ' ' + code(T.finished[i]),
  T.matches[i] ? 'match' : '', T.matches[i]));

const steps = [
  { title: 'Two private lists', text: 'Neither list will be sent.',
    platform: ownP, store: ownS, hidden: 'Everything on the other side.' },
  { title: '1. The platform masks its list',
    text: 'It hashes each email to a curve point, raises it to a secret key only it knows, and shuffles.',
    platform: () => block('Email, then masked value', T.platform.map(r => li(r.email, code(r.masked)))),
    store: () => ownS() + block('Received', T.masked.map(v => li(code(v)))),
    hidden: 'The store cannot test a guessed email against these without the platform key.' },
  { title: '2. The store masks them again',
    text: 'The store applies its own secret key and shuffles again. It also sends a fresh public key.',
    platform: () => block('Got back, order unknown', T.doubled.map(v => li(code(v)))),
    store: () => block('Sent back', T.doubled.map(v => li(code(v)))) + block('Public key', [li(code(T.publicKey))]),
    hidden: 'The platform cannot tell which returned value belongs to which of its emails.' },
  { title: '3. The store sends its list, masked, with encrypted amounts',
    text: 'Each row is a masked email and the amount encrypted so that encryptions can be added.',
    platform: () => block('Received: id, and amount as two points',
      T.items.map(it => li(code(it.id), code(it.a) + ' ' + code(it.b)))),
    store: () => block('Sent', T.store.slice().sort((a, b) => a.sentAt - b.sentAt)
      .map(r => li(r.email + ' as ' + code(r.masked), money(r.cents)))),
    hidden: 'The platform cannot read any amount: it has no decryption key.' },
  { title: '4. The platform finds the matches',
    text: 'It applies its key to the store rows. Shared emails now have identical double-masked values.',
    platform: () => block('Store rows, masked twice', matchRows()) + '<p class="answer">' + T.count + ' matches</p>',
    store: () => '<p>Nothing new yet.</p>' + ownS(),
    hidden: 'The platform knows which shuffled rows matched, but not whose they are.' },
  { title: '5. Add the amounts without reading them',
    text: 'The platform adds the matching ciphertexts, adds a fresh encryption of zero so the store cannot work out which rows it used, and sends the result with the count.',
    platform: () => block('Encrypted total', [li(code(T.total.a), code(T.total.b))]),
    store: () => block('Received', [li('count', T.count), li(code(T.total.a), code(T.total.b))]),
    hidden: 'The store does not learn which of its customers were counted.' },
  { title: '6. The store decrypts the total', text: 'Only the total is ever decrypted. The store sends it back.',
    platform: () => '<p class="answer">' + T.count + ' shared customers<br>' + money(T.sum) + ' spent</p>',
    store: () => '<p class="answer">' + T.count + ' shared customers<br>' + money(T.sum) + ' spent</p>',
    hidden: 'Who the shared customers are (though very small sets or repeated runs can give this away).' }
];

let at = 0;
function show() {
  const s = steps[at], set = (id, html) => { document.getElementById(id).innerHTML = html; };
  set('title', s.title); set('text', s.text); set('hidden', s.hidden);
  set('platform', s.platform()); set('store', s.store());
  set('where', 'Step ' + at + ' of ' + (steps.length - 1));
  document.getElementById('back').disabled = at === 0;
  document.getElementById('next').disabled = at === steps.length - 1;
}
function go(by) { at = Math.max(0, Math.min(steps.length - 1, at + by)); show(); }
document.getElementById('back').onclick = () => go(-1);
document.getElementById('next').onclick = () => go(1);
document.addEventListener('keydown', e => {
  if (e.key === 'ArrowRight') go(1);
  if (e.key === 'ArrowLeft') go(-1);
});
show();
