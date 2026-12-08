/**
 * パスワードの生成と使い回しの検出を行う純粋関数。DOMに触れないので単体テストできる。
 */

/** 見間違えやすい文字（0 O 1 l I）を除いた文字の種類。 */
const UPPER = 'ABCDEFGHJKLMNPQRSTUVWXYZ';
const LOWER = 'abcdefghijkmnopqrstuvwxyz';
const DIGITS = '23456789';
const SYMBOLS = '!@#$%&*+-_';
/** 暗証番号はサイトの指定に合わせるため 0〜9 をすべて使う。 */
const PIN_DIGITS = '0123456789';

export const DEFAULT_GENERATOR_OPTIONS = Object.freeze({ length: 20, symbols: true, digitsOnly: false });
export const MIN_LENGTH = 4;
export const MAX_LENGTH = 64;
/** 変更前のパスワードを残す日数。 */
export const PREVIOUS_PASSWORD_DAYS = 30;
/** 使い回しの一覧で先に並べるカテゴリ（前ほど優先）。 */
export const REUSE_PRIORITY_CATEGORIES = ['金融', '保険', '通販', 'ショッピング', '行政', '公共料金', '通信'];

/**
 * 生成の条件を、使える範囲の値にそろえる。
 * @param {{length?:number,symbols?:boolean,digitsOnly?:boolean}|null|undefined} options
 * @returns {{length:number,symbols:boolean,digitsOnly:boolean}}
 */
export function normalizeGeneratorOptions(options) {
  const o = options || {};
  const raw = Number(o.length);
  const length = Number.isFinite(raw) ? Math.min(MAX_LENGTH, Math.max(MIN_LENGTH, Math.round(raw))) : DEFAULT_GENERATOR_OPTIONS.length;
  return { length, symbols: o.symbols !== false, digitsOnly: o.digitsOnly === true };
}

/**
 * 0以上 n 未満の偏りのない整数を返す関数を作る。剰余の偏りは棄却法で避ける。
 * @param {(array:Uint32Array)=>Uint32Array} fill crypto.getRandomValues 相当
 */
function makeRandomInt(fill) {
  const buf = new Uint32Array(1);
  return n => {
    const limit = Math.floor(0x100000000 / n) * n;
    let x;
    do { fill(buf); x = buf[0]; } while (x >= limit);
    return x % n;
  };
}

/**
 * ランダムなパスワードを作る。数字だけでなければ、英大文字・英小文字・数字（記号ありなら記号も）を最低1文字ずつ含める。
 * @param {{length?:number,symbols?:boolean,digitsOnly?:boolean}} [options]
 * @param {(array:Uint32Array)=>Uint32Array} [fill] テスト用に差し替えられる乱数源
 * @returns {string}
 */
export function generatePassword(options, fill = a => crypto.getRandomValues(a)) {
  const { length, symbols, digitsOnly } = normalizeGeneratorOptions(options);
  const randomInt = makeRandomInt(fill);
  const pick = set => set[randomInt(set.length)];
  if (digitsOnly) return Array.from({ length }, () => pick(PIN_DIGITS)).join('');
  const groups = symbols ? [UPPER, LOWER, DIGITS, SYMBOLS] : [UPPER, LOWER, DIGITS];
  const all = groups.join('');
  const chars = groups.map(pick);
  while (chars.length < length) chars.push(pick(all));
  for (let i = chars.length - 1; i > 0; i--) {
    const j = randomInt(i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join('');
}

/** カテゴリの優先順位（小さいほど先）。 */
function categoryRank(category) {
  const i = REUSE_PRIORITY_CATEGORIES.indexOf(category);
  return i < 0 ? REUSE_PRIORITY_CATEGORIES.length : i;
}

/**
 * 同じパスワードを使っている登録をまとめる。2件以上のまとまりだけを返す。
 * 並び順: 金融・通販などを含むまとまりが先、同じ優先度なら件数の多い順。まとまりの中も優先カテゴリ順。
 * @template {{password?:string,category?:string,serviceName?:string}} T
 * @param {T[]} records
 * @returns {T[][]}
 */
export function findReusedGroups(records) {
  const byPassword = new Map();
  for (const r of records) {
    if (!r.password) continue;
    if (!byPassword.has(r.password)) byPassword.set(r.password, []);
    byPassword.get(r.password).push(r);
  }
  const byRank = (a, b) => categoryRank(a.category) - categoryRank(b.category) || String(a.serviceName || '').localeCompare(String(b.serviceName || ''), 'ja');
  const groups = [...byPassword.values()].filter(g => g.length > 1).map(g => [...g].sort(byRank));
  const groupRank = g => Math.min(...g.map(r => categoryRank(r.category)));
  return groups.sort((a, b) => groupRank(a) - groupRank(b) || b.length - a.length);
}

/**
 * 変更前のパスワードが保存期限を過ぎているか。
 * @param {{previousPassword?:string|null,passwordChangedAt?:string|null}} record
 * @param {Date} [now]
 */
export function isPreviousPasswordExpired(record, now = new Date()) {
  if (!record.previousPassword) return false;
  const changed = Date.parse(record.passwordChangedAt || '');
  if (!Number.isFinite(changed)) return true;
  return now.getTime() - changed >= PREVIOUS_PASSWORD_DAYS * 24 * 60 * 60 * 1000;
}
