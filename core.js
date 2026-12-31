// Dateiformate und Logik der Web-App, ohne Oberfläche.
// Muss zu ficha/core der Python-Fassung passen (vault.py, cipher.py, box.py).
import { scryptAsync } from './scrypt.js';

export const LINES = 10;
export const MAX_CHARS = 60;
const MAGIC = new TextEncoder().encode('FICHA-BOX2\n');
const HEAD = MAGIC.length + 3 + 16 + 12;

export class PasswordRequired extends Error {}
export class WrongPassword extends Error {}

// --- CP850 ---------------------------------------------------------------

const HIGH = "\u00c7\u00fc\u00e9\u00e2\u00e4\u00e0\u00e5\u00e7\u00ea\u00eb\u00e8\u00ef\u00ee\u00ec\u00c4\u00c5\u00c9\u00e6\u00c6\u00f4\u00f6\u00f2\u00fb\u00f9\u00ff\u00d6\u00dc\u00f8\u00a3\u00d8\u00d7\u0192\u00e1\u00ed\u00f3\u00fa\u00f1\u00d1\u00aa\u00ba\u00bf\u00ae\u00ac\u00bd\u00bc\u00a1\u00ab\u00bb\u2591\u2592\u2593\u2502\u2524\u00c1\u00c2\u00c0\u00a9\u2563\u2551\u2557\u255d\u00a2\u00a5\u2510\u2514\u2534\u252c\u251c\u2500\u253c\u00e3\u00c3\u255a\u2554\u2569\u2566\u2560\u2550\u256c\u00a4\u00f0\u00d0\u00ca\u00cb\u00c8\u0131\u00cd\u00ce\u00cf\u2518\u250c\u2588\u2584\u00a6\u00cc\u2580\u00d3\u00df\u00d4\u00d2\u00f5\u00d5\u00b5\u00fe\u00de\u00da\u00db\u00d9\u00fd\u00dd\u00af\u00b4\u00ad\u00b1\u2017\u00be\u00b6\u00a7\u00f7\u00b8\u00b0\u00a8\u00b7\u00b9\u00b3\u00b2\u25a0\u00a0";
const TO_BYTE = new Map([...HIGH].map((c, i) => [c, i + 128]));
const SUBSTITUTES = {
  '„': '"', '“': '"', '”': '"', '‚': "'", '‘': "'", '’': "'", '–': '-', '—': '-', '−': '-',
  '…': '...', '•': '*', '€': 'EUR', '\u202f': ' ', '\u2009': ' ', '\u200b': '', '\ufeff': '',
};

export function decode850(bytes) {
  let s = '';
  for (const b of bytes) s += b < 128 ? String.fromCharCode(b) : HIGH[b - 128];
  return s;
}

export function normalize850(text) {
  return [...text.normalize('NFC')].map((c) => SUBSTITUTES[c] ?? c).join('');
}

export function encode850(text) {
  return Uint8Array.from([...normalize850(text)], (c) => {
    const n = c.codePointAt(0);
    return n < 128 ? n : TO_BYTE.get(c) ?? 63;
  });
}

export function lost850(text) {
  return [...new Set(normalize850(text))].filter((c) => c.codePointAt(0) > 127 && !TO_BYTE.has(c));
}

// --- Karten --------------------------------------------------------------

const pad = (lines) => Array.from({ length: LINES }, (_, i) => String(lines[i] ?? ''));

function fromPlain(bytes) {
  const text = decode850(bytes);
  const lines = text.split(text.includes('\r\n') ? '\r\n' : '\n');
  if (lines.at(-1) === '') lines.pop();
  const cards = [];
  for (let i = 0; i < Math.max(lines.length, 1); i += LINES) cards.push(pad(lines.slice(i, i + LINES)));
  return cards;
}

export function toPlain(cards) {
  return encode850(cards.map((c) => c.map((l) => l + '\r\n').join('')).join(''));
}

// --- FICHA 1.1, verschlüsselt ($NAME.BOX), nur lesen ----------------------

function splitCrlf(data) {
  const out = [];
  let start = 0;
  for (let i = 0; i + 1 < data.length; i++) {
    if (data[i] === 13 && data[i + 1] === 10) {
      out.push(data.subarray(start, i));
      start = i + 2;
      i++;
    }
  }
  if (start < data.length) out.push(data.subarray(start));
  return out;
}

function readField(line, pos) {
  if (pos + 1 >= line.length) return [[], line.length];
  const length = Math.max(0, line[pos + 1] - 0x3c) * 10 + Math.max(0, line[pos] - 0x46);
  pos += 2;
  const raw = [];
  while (raw.length < length && pos < line.length) {
    let b = line[pos];
    if (b === 0) {
      pos++;
      if (pos >= line.length) break;
      b = (line[pos] - 0xb4) & 0xff;
    }
    raw.push(b);
    pos++;
  }
  if (raw.length < length) throw new Error('Die Box ist beschädigt oder unvollständig.');
  return [raw, pos];
}

export function decryptDos(data) {
  const lines = splitCrlf(data);
  const body = lines.slice(1);
  if (!lines.length || lines[0].length < 10 || !body.length || body.length % 5) {
    throw new Error('Diese verschlüsselte Box ist beschädigt oder unvollständig.');
  }
  const k1 = (lines[0][4] - 0x17) & 0xff;
  const k2 = (lines[0][6] - 0x44) & 0xff;
  const count = body.length / 5;
  const cards = Array.from({ length: count }, () => Array(LINES).fill(''));
  const reduce = (v) => ((((v - 1) % 10) + 10) % 10) + 1;
  for (let p = 0; p < 5; p++) {
    let v = reduce(k2 + p * 14);
    for (let i = 0; i < count; i++) {
      const line = body[p * count + i];
      const [raw1, pos] = readField(line, 0);
      const [raw2] = readField(line, pos);
      const n = raw1.length;
      cards[i][v - 1] = decode850(raw1.map((c, j) => (c - k1 - (n - j) * v) & 0xff).reverse());
      v = reduce(v + 7);
      cards[i][v - 1] = decode850(raw2.map((c, j) => (c - k1 - (j + 1) * v) & 0xff));
      v = reduce(v + 7);
    }
  }
  return cards;
}

// --- Neues Format mit Passwort -------------------------------------------

async function pipe(bytes, stream) {
  return new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(stream)).arrayBuffer());
}

export async function deriveKey(password, salt, params = [17, 8, 1], onProgress) {
  salt ??= crypto.getRandomValues(new Uint8Array(16));
  const [n, r, p] = params;
  const secret = new TextEncoder().encode(password.normalize('NFC'));
  const raw = await scryptAsync(secret, salt, { N: 2 ** n, r, p, dkLen: 32, onProgress });
  const aes = await crypto.subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt']);
  raw.fill(0);
  return { aes, salt, params };
}

export async function seal(content, key) {
  const head = new Uint8Array(HEAD);
  head.set(MAGIC);
  head.set(key.params, MAGIC.length);
  head.set(key.salt, MAGIC.length + 3);
  const nonce = crypto.getRandomValues(new Uint8Array(12));
  head.set(nonce, HEAD - 12);
  const packed = await pipe(new TextEncoder().encode(JSON.stringify(content)), new CompressionStream('deflate'));
  const body = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv: nonce, additionalData: head }, key.aes, packed));
  const out = new Uint8Array(HEAD + body.length);
  out.set(head);
  out.set(body, HEAD);
  return out;
}

export const isSealed = (data) => MAGIC.every((b, i) => data[i] === b);

async function unseal(data, password, onProgress) {
  const head = data.slice(0, HEAD);
  const params = [...head.slice(MAGIC.length, MAGIC.length + 3)];
  if (data.length < HEAD + 16 || params[0] < 10 || params[0] > 20 || params[1] < 1 || params[1] > 16
      || params[2] < 1 || params[2] > 4) {
    throw new Error('Die Datei ist beschädigt oder noch nicht vollständig geladen.');
  }
  if (password == null) throw new PasswordRequired();
  const key = await deriveKey(password, head.slice(MAGIC.length + 3, HEAD - 12), params, onProgress);
  let packed;
  try {
    packed = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: head.slice(HEAD - 12), additionalData: head },
      key.aes, data.slice(HEAD));
  } catch {
    throw new WrongPassword();
  }
  const content = JSON.parse(new TextDecoder().decode(await pipe(packed, new DecompressionStream('deflate'))));
  return { content, key };
}

/** Liest jede Art von .BOX-Datei. kind: sealed, plain oder dos ($-Box, nur lesen). */
export async function openBox(data, name, password, onProgress) {
  let box;
  if (isSealed(data)) {
    const { content, key } = await unseal(data, password, onProgress);
    if (!Array.isArray(content.cards)) throw new Error('Die Box hat einen unbekannten Aufbau.');
    const clock = {};
    for (const [k, v] of Object.entries(content.clock ?? {})) if (Number.isInteger(v) && v > 0) clock[k] = v;
    box = { kind: 'sealed', cards: content.cards.map(pad), key, clock, sort: content.sort ?? null,
      saved: String(content.saved ?? ''), device: String(content.device ?? '') };
  } else if (name.startsWith('$')) {
    box = { kind: 'dos', cards: decryptDos(data) };
  } else {
    box = { kind: 'plain', cards: fromPlain(data) };
  }
  while (box.cards.length < 2) box.cards.push(pad([]));
  return { clock: {}, sort: null, key: null, saved: '', device: '', name, ...box };
}

/** Vergleicht Versionszähler: wie steht b zu a? */
export function compareClocks(a, b) {
  const ahead = Object.entries(b).some(([k, n]) => n > (a[k] ?? 0));
  const behind = Object.entries(a).some(([k, n]) => n > (b[k] ?? 0));
  return ahead && behind ? 'diverged' : ahead ? 'newer' : behind ? 'older' : 'same';
}

export function localIso(d = new Date()) {
  const p = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}

/** Dateiinhalt. tick = [Kennung, Nummer] zählt eine neue Fassung. */
export async function writeBox(box, tick, device) {
  if (box.kind === 'dos') throw new Error('Alte verschlüsselte Boxen lassen sich nur lesen.');
  if (!box.key) return { bytes: toPlain(box.cards), clock: {} };
  const clock = { ...box.clock };
  if (tick) clock[tick[0]] = Math.max(clock[tick[0]] ?? 0, tick[1]);
  const bytes = await seal({ cards: box.cards, sort: box.sort, clock, saved: localIso(), device }, box.key);
  return { bytes, clock };
}

// --- Beschriftungen ------------------------------------------------------

const MARKERS = new Set(['..', '↪', '→']);

/** Bereiche der Karte: Kopfzeile, danach je Beschriftung ein Feld samt den
 *  Zeilen darunter bis zur nächsten Beschriftung. */
export function regions(labelLines) {
  const labels = labelLines.map((s) => s.trim());
  const out = [{ slot: 0, span: 1, label: MARKERS.has(labels[0]) ? '' : labels[0] }];
  for (let i = 1; i < LINES; i++) {
    const head = labels[i] && !MARKERS.has(labels[i]);
    if (head || i === 1) out.push({ slot: i, span: 1, label: head ? labels[i] : '' });
    else out.at(-1).span++;
  }
  return out;
}

// --- Zeilenumbruch -------------------------------------------------------

export function wrap(text, cap = MAX_CHARS) {
  const out = [];
  while (text.length > cap) {
    const cut = text.slice(0, cap + 1).lastIndexOf(' ');
    if (cut > 0 && text.slice(0, cut).trim()) {
      out.push(text.slice(0, cut));
      text = text.slice(cut + 1);
    } else {
      out.push(text.slice(0, cap));
      text = text.slice(cap);
    }
  }
  out.push(text);
  return out;
}

/** Bricht Text auf span Zeilen um. null, wenn er nicht hineinpasst. */
export function fit(text, span, cap = MAX_CHARS) {
  const clean = text.replace(/\r\n?|\u2028|\u2029/g, '\n').replace(/\t/g, '    ')
    .replace(/[\x00-\x08\x0b-\x1f\x7f]/g, '');
  const lines = clean.split('\n').flatMap((l) => wrap(l, cap));
  while (lines.length > span && lines.at(-1) === '') lines.pop();
  if (lines.length > span) return null;
  while (lines.length < span) lines.push('');
  return lines;
}

// --- Suche ---------------------------------------------------------------

export const fold = (s) => s.toLowerCase().replaceAll('ß', 'ss').normalize('NFD').replace(/\p{M}/gu, '');

export function search(cards, query, labels) {
  const terms = [...query.matchAll(/(?:[^\s"]|"[^"]*"?)+/g)].map((m) => m[0].replaceAll('"', '')).filter(Boolean);
  const areas = regions(labels);
  const tests = terms.map((t) => {
    const at = t.indexOf(':');
    const prefix = fold(t.slice(0, at).trim());
    const area = at > 0 && prefix && (areas.find((r) => r.label && fold(r.label) === prefix)
      ?? areas.find((r) => r.label && fold(r.label).startsWith(prefix)));
    return area ? { from: area.slot, to: area.slot + area.span, term: fold(t.slice(at + 1)) }
      : { from: 0, to: LINES, term: fold(t) };
  });
  const hits = [];
  for (let i = 1; i < cards.length; i++) {
    if (tests.every(({ from, to, term }) => cards[i].slice(from, to).some((l) => fold(l).includes(term)))) hits.push(i);
  }
  return hits;
}

// --- Datum ---------------------------------------------------------------

const DAYS = ['So', 'Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa'];

export function parseDate(text) {
  const token = text.trim();
  let m = /^(\d{1,2})\.(\d{1,2})\.(\d{4}|\d{2})(?!\d)/.exec(token);
  let y, mo, d;
  if (m) {
    [d, mo, y] = [+m[1], +m[2], +m[3]];
    if (m[3].length === 2) y += y <= (new Date().getFullYear() % 100) + 20 ? 2000 : 1900;
  } else if ((m = /^(\d{4})-(\d{1,2})-(\d{1,2})(?!\d)/.exec(token))) {
    [y, mo, d] = [+m[1], +m[2], +m[3]];
  } else return null;
  const t = new Date(Date.UTC(y, mo - 1, d));
  return t.getUTCMonth() === mo - 1 && t.getUTCDate() === d ? t.getTime() : null;
}

export function isoWeek(utc) {
  const d = new Date(utc);
  d.setUTCDate(d.getUTCDate() + 4 - (d.getUTCDay() || 7));
  return Math.ceil(((d - Date.UTC(d.getUTCFullYear(), 0, 1)) / 864e5 + 1) / 7);
}

/** Heute als "30.12.2026 Mi Wo53", Ortszeit. */
export function dateText(now = new Date()) {
  const utc = Date.UTC(now.getFullYear(), now.getMonth(), now.getDate());
  const p = (n) => String(n).padStart(2, '0');
  return `${p(now.getDate())}.${p(now.getMonth() + 1)}.${now.getFullYear()} ${DAYS[now.getDay()]} Wo${p(isoWeek(utc))}`;
}

/** Zeile, in der die Karten ihr Datum tragen, sonst null. */
export function dateSlot(cards) {
  const mostly = (slot) => {
    const v = cards.slice(1).map((c) => c[slot]).filter((s) => s.trim());
    return v.filter((s) => parseDate(s) !== null).length * 2 > v.length;
  };
  const slot = cards[0].findIndex((l) => /^(datum|date|tag$|day$)/i.test(l.trim()));
  if (slot >= 0 && (mostly(slot) || cards.slice(1).every((c) => !c[slot].trim()))) return slot;
  return mostly(0) ? 0 : null;
}

/** Position für eine neue Karte mit diesem Datum: hinter der letzten, die nicht später ist. */
export function insertPosition(cards, slot, utc) {
  for (let i = cards.length - 1; i > 0; i--) {
    const d = parseDate(cards[i][slot]);
    if (d !== null && d <= utc) return i + 1;
  }
  const later = cards.findIndex((c, i) => i && parseDate(c[slot]) !== null);
  return later > 0 ? later : cards.length;
}
