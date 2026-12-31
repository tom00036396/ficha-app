// Oberfläche der Web-App. Entschlüsselte Karten bleiben im Arbeitsspeicher,
// im Browser gespeichert wird nur die (verschlüsselte) Box-Datei.
import * as core from './core.js';

const $ = (s) => document.querySelector(s);
const ROW = 48;
const LOCK_AFTER = 10 * 60e3;          // nach so langer Pause Passwort neu eingeben
const STALE_AFTER = 60 * 60e3;

let box = null;                        // { name, cards, key, clock, … }
let dirty = false;
let openedAt = 0;
let current = 0;                       // Index der gewählten Karte, 0 = keine
let hits = [];
let query = '';
let atEnd = false;                     // Tagebücher zeigen zuerst das Ende

const DEVICE = /iPhone/.test(navigator.userAgent) ? 'iPhone'
  : /iPad/.test(navigator.userAgent) || (/Mac/.test(navigator.platform) && navigator.maxTouchPoints > 1) ? 'iPad'
  : 'Web-App';

// --- Speicher im Browser ---------------------------------------------------

function db(mode, action) {
  return new Promise((resolve, reject) => {
    const req = indexedDB.open('ficha', 1);
    req.onupgradeneeded = () => {
      req.result.createObjectStore('boxes', { keyPath: 'name' });
      req.result.createObjectStore('meta');
    };
    req.onerror = () => reject(req.error);
    req.onsuccess = () => {
      const tx = req.result.transaction(['boxes', 'meta'], mode);
      const result = action(tx);
      tx.oncomplete = () => { req.result.close(); resolve(result?.result); };
      tx.onerror = tx.onabort = () => { req.result.close(); reject(tx.error); };
    };
  });
}
const copies = {
  all: () => db('readonly', (t) => t.objectStore('boxes').getAll()),
  get: (name) => db('readonly', (t) => t.objectStore('boxes').get(name)),
  put: (rec) => db('readwrite', (t) => t.objectStore('boxes').put(rec)),
  drop: (name) => db('readwrite', (t) => t.objectStore('boxes').delete(name)),
};

/** Kennung dieses Geräts und fortlaufende Nummer, wie sync.tick in Python. */
async function tick() {
  let meta = await db('readonly', (t) => t.objectStore('meta').get('device'));
  meta ??= { id: [...crypto.getRandomValues(new Uint8Array(6))].map((b) => b.toString(16).padStart(2, '0')).join(''), n: 0 };
  meta.n++;
  await db('readwrite', (t) => t.objectStore('meta').put(meta, 'device'));
  return [meta.id, meta.n];
}

// --- Meldungen und Dialoge ---------------------------------------------------

let toastTimer;
function toast(text, label, action) {
  const [span, button] = $('#toast').children;
  span.textContent = text;
  button.hidden = !label;
  button.textContent = label ?? '';
  button.onclick = () => { $('#toast').hidden = true; action?.(); };
  $('#toast').hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { $('#toast').hidden = true; }, label ? 8000 : 4000);
}

/** Frage mit Schaltflächen. choices: [[Wert, Text, hervorgehoben], …] */
function ask(title, text, choices) {
  const d = $('#ask');
  d.querySelector('h2').textContent = title;
  d.querySelector('p').textContent = text;
  return new Promise((resolve) => {
    d.querySelector('.buttons').replaceChildren(...choices.map(([value, label, primary]) => {
      const b = document.createElement('button');
      b.textContent = label;
      if (primary) b.className = 'primary';
      b.onclick = () => { d.close(); resolve(value); };
      return b;
    }));
    d.oncancel = () => resolve(null);
    d.showModal();
  });
}
const tell = (title, text) => ask(title, text, [[true, 'OK', true]]);

/** Fragt ein Passwort ab und ruft work(passwort, fortschritt) auf, bis es klappt. */
function withPassword({ title, why, twice }, work) {
  const d = $('#password');
  const [a, b, show, bar] = ['#pw1', '#pw2', '#pw-show', '#pw-progress'].map($);
  const error = d.querySelector('.error');
  const [cancel, ok] = d.querySelectorAll('.buttons button');
  d.querySelector('h2').textContent = title;
  d.querySelector('.why').textContent = why;
  a.value = b.value = error.textContent = '';
  b.hidden = !twice;
  show.checked = false;
  const reveal = () => { a.type = b.type = show.checked ? 'text' : 'password'; };
  reveal();
  show.onchange = reveal;
  let busy = false;
  const setBusy = (on) => {
    busy = on;
    ok.disabled = cancel.disabled = a.disabled = b.disabled = on;
    bar.hidden = !on;
    bar.value = 0;
  };
  setBusy(false);
  return new Promise((resolve, reject) => {
    const done = (fn, value) => { a.value = b.value = ''; setBusy(false); d.close(); fn(value); };
    cancel.onclick = () => done(resolve, null);
    d.oncancel = (e) => { e.preventDefault(); if (!busy) done(resolve, null); };
    d.querySelector('form').onsubmit = async (e) => {
      e.preventDefault();
      if (busy) return;
      if (!a.value) return;
      if (twice && a.value !== b.value) {
        error.textContent = 'Die beiden Eingaben stimmen nicht überein.';
        return;
      }
      error.textContent = '';
      setBusy(true);
      try {
        done(resolve, await work(a.value, (p) => { bar.value = p; }));
      } catch (e2) {
        if (!(e2 instanceof core.WrongPassword)) return done(reject, e2);
        setBusy(false);
        error.textContent = 'Das Passwort stimmt nicht, oder die Datei ist noch nicht vollständig geladen.';
        a.select();
      }
    };
    d.showModal();
  });
}

// --- Öffnen ----------------------------------------------------------------

function decode(data, name) {
  if (!core.isSealed(data)) return core.openBox(data, name);
  return withPassword({ title: 'Passwort', why: `„${name}“ ist geschützt. Gemeint ist das FICHA-Passwort dieser Box.` },
    (pw, progress) => core.openBox(data, name, pw, progress));
}

async function openFile(file) {
  const name = file.name;
  try {
    if (file.size > 50e6) throw new Error('Diese Datei ist zu groß für eine Box.');
    const data = new Uint8Array(await file.arrayBuffer());
    const kept = await copies.get(name).catch(() => null);
    const opened = await decode(data, name);
    if (!opened) return;
    if (kept?.dirty) {
      const pick = await ask('Ungesicherte Änderungen',
        `Von „${name}“ gibt es auf diesem Gerät noch Änderungen vom ${when(kept.at)}, die nicht gesichert wurden. `
        + 'Womit möchtest du weiterarbeiten?',
        [['kept', 'Mit den ungesicherten Änderungen', true], ['file', 'Mit der gewählten Datei (Änderungen verwerfen)'],
          [null, 'Abbrechen']]);
      if (!pick) return;
      if (pick === 'kept') return await openCopy(name);
    }
    show(opened, false, Date.now());
    await keep();
  } catch (e) {
    await tell('Die Box lässt sich nicht öffnen', e.message);
  }
}

async function openCopy(name) {
  try {
    const rec = await copies.get(name);
    if (!rec) return;
    const opened = await decode(rec.data, name);
    if (opened) show(opened, rec.dirty, rec.openedAt);
  } catch (e) {
    await tell('Die Kopie lässt sich nicht öffnen', e.message);
  }
}

function show(opened, isDirty, at) {
  box = opened;
  openedAt = at;
  query = $('#search').value = '';
  setDirty(isDirty);
  $('#name').textContent = box.name.replace(/\.box$/i, '');
  const slot = core.dateSlot(box.cards);
  atEnd = slot !== null && box.cards.length > 2
    && core.parseDate(box.cards.at(-1)[slot]) >= core.parseDate(box.cards[1][slot]);
  setNotice();
  document.body.dataset.view = 'list';
  filter();
  // Tagebücher beginnen am Ende, dort steht das Neueste.
  select(wide() ? (atEnd ? box.cards.length - 1 : 1) : 0);
  reveal(atEnd ? hits.length - 1 : 0);
}

function setNotice() {
  const dos = box.kind === 'dos';
  $('#notice').hidden = !dos;
  $('#notice span').textContent = 'Alte verschlüsselte Box, nur zum Lesen.';
  $('#notice-button').textContent = 'Neues Passwort festlegen und bearbeiten';
  $('#add').disabled = $('#delete').disabled = dos;
  document.querySelectorAll('[data-save]').forEach((b) => { b.disabled = dos; });
}

async function protect() {
  const key = await withPassword({ title: 'Neues Passwort', twice: true,
    why: 'Ohne dieses Passwort lässt sich die Box nicht mehr öffnen. Bewahre es gut auf.' },
  (pw, progress) => core.deriveKey(pw, undefined, undefined, progress));
  if (!key) return;
  box = { ...box, key, kind: 'sealed', name: box.name.replace(/^\$+/, '') || 'NEU.BOX' };
  $('#name').textContent = box.name.replace(/\.box$/i, '');
  setNotice();
  changed();
  select(current);
}

// --- Entwurf ---------------------------------------------------------------

let keepTimer;
let keeping = Promise.resolve();
function setDirty(on) {
  dirty = on;
  document.body.classList.toggle('dirty', on);
}
function changed() {
  setDirty(true);
  clearTimeout(keepTimer);
  keepTimer = setTimeout(keep, 700);
}

/** Legt den aktuellen Stand im Browser ab, geschützte Boxen verschlüsselt. */
function keep() {
  clearTimeout(keepTimer);
  const b = box;
  const state = { dirty, openedAt };
  if (!b || b.kind === 'dos') return keeping;
  keeping = keeping.then(async () => {
    const { bytes } = await core.writeBox(b, null, DEVICE);
    await copies.put({ name: b.name, data: bytes, at: Date.now(), ...state });
    const old = (await copies.all()).filter((r) => !r.dirty).sort((x, y) => y.at - x.at).slice(5);
    for (const r of old) await copies.drop(r.name);
  }).catch(() => toast('Der Zwischenstand lässt sich nicht speichern. Bitte bald sichern.'));
  return keeping;
}

// --- Sichern ---------------------------------------------------------------

async function startSaving() {
  if (!box || box.kind === 'dos') return;
  document.activeElement?.blur?.();
  const target = box;
  try {
    const { bytes, clock } = await core.writeBox(target, await tick(), DEVICE);
    const file = new File([bytes], target.name, { type: 'application/octet-stream' });
    const d = $('#saving');
    const lost = target.key ? [] : core.lost850(target.cards.flat().join(''));
    const hours = Math.floor((Date.now() - openedAt) / 36e5);
    $('#old-warning').textContent = [
      Date.now() - openedAt > STALE_AFTER
        ? `Du hast die Box vor ${hours === 1 ? 'einer Stunde' : hours < 48 ? `${hours} Stunden` : `${Math.floor(hours / 24)} Tagen`} geöffnet. `
          + 'Hast du sie seitdem auf einem anderen Gerät geändert? Dann wähle „Beide behalten“ statt „Ersetzen“ und gleiche am Mac oder PC mit „Mit Kopie abgleichen“ ab.' : '',
      lost.length ? `Ohne Passwortschutz gehen diese Zeichen verloren: ${lost.slice(0, 8).join(' ')}` : '',
    ].filter(Boolean).join(' ');
    const canShare = navigator.canShare?.({ files: [file] }) ?? false;
    const link = $('#download');
    $('#share').hidden = !canShare;
    link.hidden = canShare;
    const url = URL.createObjectURL(file);
    link.href = url;
    link.download = target.name;
    const finish = async () => {
      d.close();
      target.clock = clock;
      if (box !== target) return;
      openedAt = Date.now();
      setDirty(false);
      await keep();
      toast('Gesichert. iCloud überträgt die Box an deine anderen Geräte.');
    };
    link.onclick = () => setTimeout(finish, 300);
    $('#share').onclick = async () => {
      try {
        await navigator.share({ files: [file] });
        await finish();
      } catch (e) {
        if (e.name !== 'AbortError') {      // Teilen geht hier nicht: Herunterladen anbieten
          $('#share').hidden = true;
          link.hidden = false;
        }
      }
    };
    $('#saving-close').onclick = () => d.close();
    d.onclose = () => setTimeout(() => URL.revokeObjectURL(url), 60e3);
    d.showModal();
  } catch (e) {
    await tell('Sichern hat nicht geklappt', e.message);
  }
}

async function closeBox() {
  if (dirty) {
    const pick = await ask('Box schließen?', 'Deine Änderungen sind noch nicht in iCloud. Sie bleiben auf diesem Gerät '
      + 'erhalten, aber Mac und PC sehen sie erst nach dem Sichern.',
    [['save', 'Jetzt sichern', true], ['later', 'Später sichern'], [null, 'Abbrechen']]);
    if (pick === 'save') return startSaving();
    if (!pick) return;
  }
  await lock();
}

/** Verwirft die entschlüsselten Karten sofort, der Zwischenstand bleibt verschlüsselt. */
async function lock() {
  const kept = keep();
  document.querySelectorAll('dialog[open]').forEach((d) => d.close());
  box = null;
  current = 0;
  hits = [];
  query = '';
  setDirty(false);
  $('#rows').replaceChildren();
  $('#paper').replaceChildren();
  $('#toast').hidden = true;
  document.body.dataset.view = 'start';
  await kept;
  if (!box) await showStart();
}

const when = (t) => new Date(t).toLocaleString('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit' });

async function showStart() {
  document.body.dataset.view = 'start';
  const all = (await copies.all().catch(() => [])).sort((a, b) => b.dirty - a.dirty || b.at - a.at);
  $('#copies').hidden = !all.length;
  $('#copy-list').replaceChildren(...all.map((r) => {
    const li = document.createElement('li');
    const go = document.createElement('button');
    go.className = 'go';
    const note = document.createElement('small');
    note.textContent = r.dirty ? `Noch nicht gesichert, geändert ${when(r.at)}` : `Kopie vom ${when(r.openedAt)}`;
    note.classList.toggle('dirty', r.dirty);
    go.append(r.name.replace(/\.box$/i, ''), note);
    go.onclick = async () => {
      if (!r.dirty) {
        const pick = await ask('Kopie öffnen?', 'Diese Kopie enthält vielleicht nicht die neuesten Änderungen von Mac '
          + 'und PC. Zum Bearbeiten öffne besser die Datei aus iCloud Drive.',
        [['file', 'Aus iCloud Drive öffnen …', true], ['copy', 'Kopie öffnen'], [null, 'Abbrechen']]);
        if (pick === 'file') return $('#file').click();
        if (!pick) return;
      }
      await openCopy(r.name);
    };
    const drop = document.createElement('button');
    drop.textContent = 'Entfernen';
    drop.onclick = async () => {
      const sure = !r.dirty || await ask('Änderungen verwerfen?',
        `Die ungesicherten Änderungen an „${r.name}“ gehen verloren.`, [[true, 'Verwerfen'], [null, 'Abbrechen', true]]);
      if (sure) { await copies.drop(r.name); await showStart(); }
    };
    li.append(go, drop);
    return li;
  }));
  const standalone = navigator.standalone || matchMedia('(display-mode: standalone)').matches;
  $('#install').hidden = standalone || DEVICE === 'Web-App';
}

// --- Liste -----------------------------------------------------------------

const wide = () => matchMedia('(min-width: 740px)').matches;

function filter() {
  hits = core.search(box.cards, query, box.cards[0]);
  $('#rows').style.height = `${hits.length * ROW}px`;
  $('#none').hidden = hits.length > 0;
  $('#none').textContent = query ? 'Keine Treffer' : 'Keine Karten';
  const total = box.cards.length - 1;
  $('#count').textContent = query ? `${hits.length} von ${total} Karten` : total === 1 ? '1 Karte' : `${total} Karten`;
  drawRows();
}

/** Zeichnet nur die sichtbaren Zeilen, daher schnell auch bei Tausenden Karten. */
function drawRows() {
  if (!box) return;
  const area = $('#scroll');
  const from = Math.max(0, Math.floor(area.scrollTop / ROW) - 8);
  const to = Math.min(hits.length, Math.ceil((area.scrollTop + area.clientHeight) / ROW) + 8);
  $('#rows').replaceChildren(...hits.slice(from, to).map((index, n) => {
    const b = document.createElement('button');
    b.style.top = `${(from + n) * ROW}px`;
    b.setAttribute('role', 'listitem');
    if (index === current) b.setAttribute('aria-current', 'true');
    const s = document.createElement('span');
    s.textContent = box.cards[index][0].trim() || '(leer)';
    b.append(s);
    b.onclick = () => { select(index); document.body.dataset.view = 'card'; };
    return b;
  }));
}

function reveal(row) {
  const area = $('#scroll');
  if (row < 0 || !area.clientHeight) return;
  const top = row * ROW;
  if (top < area.scrollTop || top + ROW > area.scrollTop + area.clientHeight) {
    area.scrollTop = top - area.clientHeight / 2;
  }
  drawRows();
}

// --- Karte -----------------------------------------------------------------

function select(index) {
  current = index;
  const card = box.cards[index];
  const has = index > 0 && card;
  $('#paper').hidden = $('#delete').hidden = !has;
  $('#empty').hidden = has;
  const at = hits.indexOf(index);
  $('#where').textContent = !has ? '' : at >= 0 ? `${at + 1} von ${hits.length}` : 'nicht im Suchergebnis';
  $('#prev').disabled = !has || at <= 0;
  $('#next').disabled = !has || at < 0 || at >= hits.length - 1;
  drawRows();
  if (!has) return;
  $('#paper-area').scrollTop = 0;
  $('#paper').replaceChildren(...core.regions(box.cards[0]).map((r) => field(card, r)));
  document.querySelectorAll('#paper textarea').forEach(grow);
}

function grow(t) {
  t.style.height = 'auto';
  t.style.height = `${t.scrollHeight}px`;
}

function field(card, { slot, span, label }) {
  const wrapper = document.createElement('label');
  if (label) {
    const b = document.createElement('b');
    b.textContent = label;
    wrapper.append(b);
  }
  const t = document.createElement('textarea');
  t.rows = slot ? Math.min(span, 5) : 1;
  t.readOnly = box.kind === 'dos';
  t.setAttribute('aria-label', label || (slot ? 'Text' : 'Kopfzeile'));
  const stored = () => card.slice(slot, slot + span).join('\n').replace(/\n+$/, '');
  t.value = stored();
  // Alte, überlange Zeilen bleiben erlaubt, bis sie geändert werden.
  const cap = Math.max(core.MAX_CHARS, ...card.slice(slot, slot + span).map((l) => l.length));
  let good = t.value;
  let composing = false;
  const take = () => {
    if (composing) return;
    let value = t.value;
    if (slot === 0 && /\n/.test(value)) {       // Return im Kopf: weiter zum Text
      const pos = t.selectionStart;
      value = t.value = value.replace(/\n+$/, '').replace(/\n+/g, ' ');
      t.setSelectionRange(Math.min(pos, value.length), Math.min(pos, value.length));
      if (value === good) $('#paper').querySelectorAll('textarea')[1]?.focus();
    }
    const lines = core.fit(value, span, cap);
    if (!lines) {                               // passt nicht: nichts stillschweigend verlieren
      const pos = Math.max(0, t.selectionStart - (value.length - good.length));
      t.value = good;
      t.setSelectionRange(pos, pos);
      toast(span === 1 ? `In diese Zeile passen ${cap} Zeichen.` : `Kein Platz mehr: Das Feld hat ${span} Zeilen zu ${cap} Zeichen.`);
    } else {
      good = value;
      if (lines.some((l, i) => l !== card[slot + i])) {
        card.splice(slot, span, ...lines);
        changed();
        if (slot === 0) drawRows();
      }
    }
    grow(t);
  };
  t.addEventListener('compositionstart', () => { composing = true; });
  t.addEventListener('compositionend', () => { composing = false; take(); });
  t.addEventListener('input', take);
  t.addEventListener('blur', () => { good = t.value = stored(); grow(t); });
  wrapper.append(t);
  return wrapper;
}

function step(delta) {
  const next = hits[hits.indexOf(current) + delta];
  if (next) { select(next); reveal(hits.indexOf(next)); }
}

async function addCard() {
  const slot = core.dateSlot(box.cards);
  const now = new Date();
  const today = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  let pick = 'blank';
  if (slot !== null) {
    pick = await ask('Neue Karte', '', [['today', `Mit Datum: ${core.dateText(now)}`, true], ['blank', 'Leere Karte'], [null, 'Abbrechen']]);
    if (!pick) return;
  }
  const card = Array(core.LINES).fill('');
  let at = current ? current + 1 : box.cards.length;
  if (pick === 'today') {
    const existing = box.cards.findIndex((c, i) => i && core.parseDate(c[slot]) === today);
    if (existing > 0 && await ask('Für heute gibt es schon eine Karte', box.cards[existing][slot],
      [['open', 'Diese Karte öffnen', true], ['new', 'Trotzdem eine neue anlegen']]) !== 'new') {
      return openCard(existing);
    }
    card[slot] = core.dateText(now);
    at = core.insertPosition(box.cards, slot, today);
  }
  box.cards.splice(at, 0, card);
  changed();
  openCard(at);
  $('#paper').querySelectorAll('textarea')[pick === 'today' ? 1 : 0]?.focus();
}

function openCard(index) {
  query = $('#search').value = '';
  filter();
  document.body.dataset.view = 'card';
  select(index);
  reveal(hits.indexOf(index));
}

function deleteCard() {
  if (!current || box.kind === 'dos') return;
  const owner = box;
  const at = current;
  const [card] = box.cards.splice(at, 1);
  let filler = null;
  if (box.cards.length < 2) box.cards.push(filler = Array(core.LINES).fill(''));
  changed();
  filter();
  if (wide()) select(Math.min(at, box.cards.length - 1));
  else { document.body.dataset.view = 'list'; select(0); reveal(Math.min(at, hits.length) - 1); }
  toast('Karte gelöscht.', 'Rückgängig', () => {
    if (box !== owner) return;
    if (filler && filler.every((l) => !l)) box.cards.splice(box.cards.indexOf(filler), 1);
    box.cards.splice(at, 0, card);
    changed();
    openCard(at);
  });
}

// --- Verdrahtung -------------------------------------------------------------

$('#open').onclick = () => $('#file').click();
$('#file').onchange = (e) => {
  const file = e.target.files[0];
  if (file) openFile(file).finally(() => { e.target.value = ''; });
};
$('#close').onclick = closeBox;
$('#add').onclick = addCard;
$('#back').onclick = () => { document.body.dataset.view = 'list'; filter(); reveal(hits.indexOf(current)); };
$('#prev').onclick = () => step(-1);
$('#next').onclick = () => step(1);
$('#delete').onclick = deleteCard;
$('#notice-button').onclick = () => protect().catch((e) => tell('Das hat nicht geklappt', e.message));
document.querySelectorAll('[data-save]').forEach((b) => { b.onclick = startSaving; });
$('#search').oninput = (e) => {
  query = e.target.value;
  $('#scroll').scrollTop = 0;
  filter();
  if (!query) reveal(current ? hits.indexOf(current) : atEnd ? hits.length - 1 : 0);
  if (current) select(current);
};
$('#search').onkeydown = (e) => { if (e.key === 'Enter') e.target.blur(); };
$('#scroll').addEventListener('scroll', drawRows, { passive: true });
addEventListener('resize', () => { drawRows(); document.querySelectorAll('#paper textarea').forEach(grow); });

let hiddenAt = 0;
document.addEventListener('visibilitychange', () => {
  if (document.hidden) {
    hiddenAt = Date.now();
    if (box && dirty) keep();
  } else if (box && hiddenAt && Date.now() - hiddenAt > LOCK_AFTER) {
    lock();
  }
});
addEventListener('beforeunload', (e) => { if (box && dirty) { keep(); e.preventDefault(); } });

if ('serviceWorker' in navigator) navigator.serviceWorker.register('sw.js').catch(() => {});
navigator.storage?.persist?.().catch(() => {});
showStart();
